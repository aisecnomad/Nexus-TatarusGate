//! Calls admitted at `ext_authz` and waiting for their `ext_proc` stream.
//!
//! `Check` runs on one gRPC call and `Process` on another; the only thing
//! Envoy carries between them is the request itself, with the headers
//! `Check` set. The server sets one header, the call tag, and keeps the
//! admitted call here under that tag until the stream presents it. A tag
//! is 128 random bits from the operating system's secure source, so it
//! cannot be guessed, and it is valid once: the stream that presents it
//! takes the call, and a second stream with the same tag finds nothing.
//!
//! A call Envoy never comes back for (the request was cut between the two
//! filters, or a filter in between answered it) would otherwise hold its
//! gate 3 reservation forever. The table has a bound on how many calls it
//! holds and each entry has a deadline; what expires is handed back to its
//! owner through [`PendingCalls::expire`], which the server runs
//! periodically, so that the reservation is released and the abandonment
//! counted.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tatarus_crypto::random::random_array;

/// The tag `Check` gives a call and `Process` presents.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct CallTag([u8; 16]);

impl std::fmt::Debug for CallTag {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Half the tag is enough to correlate a log line and not enough
        // to present the tag.
        write!(f, "CallTag({}…)", &self.to_hex()[..8])
    }
}

impl CallTag {
    /// The header the tag travels in.
    pub const HEADER: &'static str = "x-tatarus-call";

    /// A fresh random tag.
    ///
    /// # Errors
    /// The operating system's random source failed.
    pub fn mint() -> Result<Self, tatarus_crypto::random::RandomError> {
        random_array::<16>().map(Self)
    }

    /// 32 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        let mut s = String::with_capacity(32);
        for b in self.0 {
            s.push_str(&format!("{b:02x}"));
        }
        s
    }

    /// Reads a tag as it travels in the header.
    #[must_use]
    pub fn from_hex(text: &[u8]) -> Option<Self> {
        if text.len() != 32 {
            return None;
        }
        let mut out = [0_u8; 16];
        for (slot, pair) in out.iter_mut().zip(text.as_chunks::<2>().0) {
            *slot = hex_value(pair[0])? << 4 | hex_value(pair[1])?;
        }
        Some(Self(out))
    }
}

const fn hex_value(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Some(b.wrapping_sub(b'a').wrapping_add(10)),
        _ => None,
    }
}

/// Why a call could not be registered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The table holds as many calls as it may.
    #[error("too many calls are waiting for their processing stream")]
    Full,
    /// The random source failed.
    #[error("no random tag could be minted")]
    NoRandomness,
}

struct Entry<T> {
    call: T,
    deadline: Instant,
}

struct Table<T> {
    entries: BTreeMap<CallTag, Entry<T>>,
    by_deadline: BTreeSet<(Instant, CallTag)>,
}

/// The calls waiting between `Check` and `Process`.
pub struct PendingCalls<T> {
    table: Mutex<Table<T>>,
    capacity: usize,
    lifetime: Duration,
}

impl<T> std::fmt::Debug for PendingCalls<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let held = self.table.lock().map_or(0, |t| t.entries.len());
        f.debug_struct("PendingCalls")
            .field("held", &held)
            .field("capacity", &self.capacity)
            .field("lifetime", &self.lifetime)
            .finish()
    }
}

impl<T> PendingCalls<T> {
    /// A table that holds at most `capacity` calls for at most `lifetime`
    /// each.
    #[must_use]
    pub const fn new(capacity: usize, lifetime: Duration) -> Self {
        Self {
            table: Mutex::new(Table {
                entries: BTreeMap::new(),
                by_deadline: BTreeSet::new(),
            }),
            capacity,
            lifetime,
        }
    }

    /// Keeps `call` under a fresh tag until `now + lifetime`.
    ///
    /// # Errors
    /// The table is full, or no tag could be minted. The call is handed
    /// back inside the error so that its owner can settle it.
    pub fn register(&self, call: T, now: Instant) -> Result<CallTag, (RegisterError, T)> {
        let tag = match CallTag::mint() {
            Ok(tag) => tag,
            Err(_) => return Err((RegisterError::NoRandomness, call)),
        };
        let mut table = lock(&self.table);
        if table.entries.len() >= self.capacity {
            return Err((RegisterError::Full, call));
        }
        let deadline = now.checked_add(self.lifetime).unwrap_or(now);
        // A collision of two 128-bit random tags is not a case to handle;
        // it is checked so that an entry is never silently replaced.
        if table.entries.contains_key(&tag) {
            return Err((RegisterError::NoRandomness, call));
        }
        table.entries.insert(tag, Entry { call, deadline });
        table.by_deadline.insert((deadline, tag));
        Ok(tag)
    }

    /// Takes the call under `tag`, if one is waiting and not expired.
    pub fn take(&self, tag: &CallTag, now: Instant) -> Option<T> {
        let mut table = lock(&self.table);
        let entry = table.entries.remove(tag)?;
        table.by_deadline.remove(&(entry.deadline, *tag));
        if entry.deadline <= now {
            // Expired but not yet swept: hand it to the sweeper's caller
            // rather than to a stream that arrived too late.
            table.by_deadline.insert((entry.deadline, *tag));
            table.entries.insert(*tag, entry);
            return None;
        }
        Some(entry.call)
    }

    /// Removes and returns every call whose deadline has passed.
    pub fn expire(&self, now: Instant) -> Vec<T> {
        let mut table = lock(&self.table);
        let mut expired = Vec::new();
        while let Some(&(deadline, tag)) = table.by_deadline.first() {
            if deadline > now {
                break;
            }
            table.by_deadline.pop_first();
            if let Some(entry) = table.entries.remove(&tag) {
                expired.push(entry.call);
            }
        }
        expired
    }

    /// How many calls are waiting.
    pub fn len(&self) -> usize {
        lock(&self.table).entries.len()
    }

    /// Whether no call is waiting.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Takes every waiting call, for shutdown.
    pub fn drain(&self) -> Vec<T> {
        let mut table = lock(&self.table);
        table.by_deadline.clear();
        std::mem::take(&mut table.entries)
            .into_values()
            .map(|entry| entry.call)
            .collect()
    }
}

/// A poisoned lock is recovered: the table's two indexes are updated
/// together under the lock, and a panic between the two would leave an
/// entry only in one, where `expire` and `take` each tolerate it.
fn lock<T>(table: &Mutex<Table<T>>) -> std::sync::MutexGuard<'_, Table<T>> {
    table
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tag_round_trips_through_hex_and_rejects_other_lengths() {
        let tag = CallTag([0xab; 16]);
        let hex = tag.to_hex();
        assert_eq!(hex.len(), 32);
        assert_eq!(CallTag::from_hex(hex.as_bytes()), Some(tag));
        assert_eq!(CallTag::from_hex(b"0707"), None);
        assert_eq!(CallTag::from_hex(hex.to_ascii_uppercase().as_bytes()), None);
    }

    #[test]
    fn a_registered_call_is_taken_once() {
        let table = PendingCalls::new(2, Duration::from_secs(10));
        let now = Instant::now();
        let tag = table
            .register("a", now)
            .unwrap_or_else(|(e, _)| panic!("{e}"));
        assert_eq!(table.take(&tag, now), Some("a"));
        assert_eq!(table.take(&tag, now), None);
        assert!(table.is_empty());
    }

    #[test]
    fn an_expired_call_goes_to_the_sweeper_not_to_a_late_stream() {
        let table = PendingCalls::new(2, Duration::from_secs(10));
        let now = Instant::now();
        let tag = table
            .register("a", now)
            .unwrap_or_else(|(e, _)| panic!("{e}"));
        let later = now + Duration::from_secs(10);
        assert_eq!(table.take(&tag, later), None);
        assert_eq!(table.expire(later), vec!["a"]);
        assert!(table.is_empty());
    }

    #[test]
    fn the_table_refuses_past_its_capacity_and_hands_the_call_back() {
        let table = PendingCalls::new(1, Duration::from_secs(10));
        let now = Instant::now();
        let _first = table
            .register("a", now)
            .unwrap_or_else(|(e, _)| panic!("{e}"));
        assert_eq!(
            table.register("b", now).err(),
            Some((RegisterError::Full, "b"))
        );
    }

    #[test]
    fn expiry_takes_only_what_is_due() {
        let table = PendingCalls::new(4, Duration::from_secs(10));
        let now = Instant::now();
        let _a = table
            .register("a", now)
            .unwrap_or_else(|(e, _)| panic!("{e}"));
        let b = table
            .register("b", now + Duration::from_secs(5))
            .unwrap_or_else(|(e, _)| panic!("{e}"));
        assert_eq!(table.expire(now + Duration::from_secs(10)), vec!["a"]);
        assert_eq!(table.take(&b, now + Duration::from_secs(10)), Some("b"));
    }
}
