//! What the receiver remembers of the tokens it accepted.
//!
//! RFC 8935 delivery retries: a transmitter that does not see the `202`
//! sends the same token again. The receiver answers a repeat with `202` and
//! writes nothing new. A `jti` that comes back with different signed bytes
//! is processed like a new token and reported (`Accepted::jti_reused`): the
//! token is authentic, and accepting it can only revoke, so refusing it would
//! only lose a revocation.
//!
//! # Why the store is consulted twice
//!
//! The receiver asks [`ReplayStore::seen`] before it writes the revocation
//! and calls [`ReplayStore::remember`] only after the write is durable. If
//! the write fails, nothing is remembered, so the transmitter's retry is
//! processed in full. A store that remembered first would answer that retry
//! with "already seen" and leave the user running.
//!
//! # What a full store costs
//!
//! Only tokens that passed every check reach the store, so only the pinned
//! issuers can fill it, and the in-memory store gives each issuer its own
//! share: one issuer cannot evict another's memory. If an issuer's share is
//! full, the revocation has already been written and the receiver still
//! answers `202`. The cost is that a repeat of that token inside its window
//! is processed again. Writing a user entry twice is harmless, because the
//! list keeps one entry per user. The one harm is when the entry was lifted
//! in between: the repeat then revokes the user again. That needs a lift and
//! a replay inside the issuer's window, and it fails toward revoking.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::{frame_fields, sha256};

/// The default number of tokens [`MemoryReplayStore`] remembers per issuer.
pub const DEFAULT_CAPACITY: usize = 100_000;

/// The identity of a token for the replay check: its issuer and its `jti`,
/// hashed with their boundaries framed, so the store holds digests and
/// nothing a reader could use. The issuer alone, hashed, names the share of
/// the store the token counts against.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ReplayKey {
    issuer: Sha256Digest,
    token: Sha256Digest,
}

impl ReplayKey {
    /// The key of the token with this issuer and this `jti`.
    #[must_use]
    pub fn new(issuer: &str, jti: &str) -> Self {
        Self {
            issuer: sha256(&frame_fields(&[
                b"tatarusgate/idp-events/replay-issuer/v1",
                issuer.as_bytes(),
            ])),
            token: sha256(&frame_fields(&[
                b"tatarusgate/idp-events/replay-key/v1",
                issuer.as_bytes(),
                jti.as_bytes(),
            ])),
        }
    }

    /// The digest that identifies the token: an event identifier for logs
    /// that carries no claim of the token.
    #[must_use]
    pub fn token_digest(&self) -> &Sha256Digest {
        &self.token
    }
}

impl fmt::Debug for ReplayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ReplayKey({})", self.token)
    }
}

/// What the store knows of a token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Seen {
    /// Not seen inside its window.
    New,
    /// Seen with the same signed bytes: a repeat delivery.
    Same,
    /// Seen with other signed bytes under the same issuer and `jti`.
    Different,
}

/// Why the store could not answer or could not remember.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ReplayStoreError {
    /// The issuer's share of the store is full of tokens still inside their
    /// windows.
    #[error("the replay store is full for this issuer")]
    Full,
    /// The store cannot be reached.
    #[error("the replay store is unavailable")]
    Unavailable,
}

/// The receiver's memory of accepted tokens.
pub trait ReplayStore: Send + Sync {
    /// What the store knows of the token with `key` and these signed bytes,
    /// at `now`.
    ///
    /// # Errors
    /// [`ReplayStoreError::Unavailable`] when the store cannot answer; the
    /// receiver then answers `503` and writes nothing.
    fn seen(
        &self,
        key: &ReplayKey,
        signed_digest: &Sha256Digest,
        now: UnixMillis,
    ) -> Result<Seen, ReplayStoreError>;

    /// Remembers an accepted token until `until`, after which its `iat` is
    /// outside the window and the age check refuses it anyway. A token
    /// already held under the same key is replaced.
    ///
    /// # Errors
    /// [`ReplayStoreError::Full`] or [`ReplayStoreError::Unavailable`]. The
    /// revocation is already durable when this is called, so the receiver
    /// still answers `202`.
    fn remember(
        &self,
        key: ReplayKey,
        signed_digest: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), ReplayStoreError>;
}

impl<T: ReplayStore + ?Sized> ReplayStore for &T {
    fn seen(
        &self,
        key: &ReplayKey,
        signed_digest: &Sha256Digest,
        now: UnixMillis,
    ) -> Result<Seen, ReplayStoreError> {
        (**self).seen(key, signed_digest, now)
    }

    fn remember(
        &self,
        key: ReplayKey,
        signed_digest: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), ReplayStoreError> {
        (**self).remember(key, signed_digest, until, now)
    }
}

impl<T: ReplayStore + ?Sized> ReplayStore for Arc<T> {
    fn seen(
        &self,
        key: &ReplayKey,
        signed_digest: &Sha256Digest,
        now: UnixMillis,
    ) -> Result<Seen, ReplayStoreError> {
        (**self).seen(key, signed_digest, now)
    }

    fn remember(
        &self,
        key: ReplayKey,
        signed_digest: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), ReplayStoreError> {
        (**self).remember(key, signed_digest, until, now)
    }
}

#[derive(Debug, Clone, Copy)]
struct Entry {
    signed_digest: Sha256Digest,
    until: UnixMillis,
}

type Share = HashMap<Sha256Digest, Entry>;

/// A replay store in memory, with a bounded share for each issuer.
///
/// It forgets on restart and is not shared between replicas, so a repeat
/// that reaches another replica, or this one after a restart, is processed
/// again. For a receiver that only revokes that is the harmless case
/// described in the [module documentation](self). A deployment that wants
/// the repeat answered from memory everywhere puts a shared store behind
/// [`ReplayStore`].
#[derive(Debug)]
pub struct MemoryReplayStore {
    shares: Mutex<HashMap<Sha256Digest, Share>>,
    capacity_per_issuer: usize,
}

impl MemoryReplayStore {
    /// A store that holds at most `capacity_per_issuer` tokens of each
    /// issuer. Only tokens that passed every check reach it, so the number
    /// of shares is at most the number of configured issuers.
    #[must_use]
    pub fn new(capacity_per_issuer: usize) -> Self {
        Self {
            shares: Mutex::new(HashMap::new()),
            capacity_per_issuer,
        }
    }

    /// How many tokens the store holds now across issuers, expired ones
    /// included until the next sweep.
    #[must_use]
    pub fn len(&self) -> usize {
        self.shares
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .values()
            .map(HashMap::len)
            .sum()
    }

    /// Whether the store holds no token.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl Default for MemoryReplayStore {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

impl ReplayStore for MemoryReplayStore {
    fn seen(
        &self,
        key: &ReplayKey,
        signed_digest: &Sha256Digest,
        now: UnixMillis,
    ) -> Result<Seen, ReplayStoreError> {
        // A poisoned lock means a panic elsewhere while it was held; the map
        // is a cache of digests and stays usable.
        let shares = self.shares.lock().unwrap_or_else(PoisonError::into_inner);
        let entry = shares
            .get(&key.issuer)
            .and_then(|share| share.get(&key.token));
        Ok(match entry {
            Some(entry) if entry.until >= now => {
                if entry.signed_digest == *signed_digest {
                    Seen::Same
                } else {
                    Seen::Different
                }
            }
            Some(_) | None => Seen::New,
        })
    }

    fn remember(
        &self,
        key: ReplayKey,
        signed_digest: Sha256Digest,
        until: UnixMillis,
        now: UnixMillis,
    ) -> Result<(), ReplayStoreError> {
        let mut shares = self.shares.lock().unwrap_or_else(PoisonError::into_inner);
        let share = shares.entry(key.issuer).or_default();
        if !share.contains_key(&key.token) && share.len() >= self.capacity_per_issuer {
            share.retain(|_, entry| entry.until >= now);
            if share.len() >= self.capacity_per_issuer {
                return Err(ReplayStoreError::Full);
            }
        }
        share.insert(
            key.token,
            Entry {
                signed_digest,
                until,
            },
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    #[test]
    fn the_key_frames_its_fields() {
        assert_ne!(ReplayKey::new("ab", "c"), ReplayKey::new("a", "bc"));
        assert_eq!(ReplayKey::new("a", "b"), ReplayKey::new("a", "b"));
        assert_ne!(ReplayKey::new("a", "b"), ReplayKey::new("b", "a"));
        assert_eq!(
            ReplayKey::new("a", "x").issuer,
            ReplayKey::new("a", "y").issuer
        );
        assert_ne!(
            ReplayKey::new("a", "x").issuer,
            ReplayKey::new("b", "x").issuer
        );
    }

    #[test]
    fn a_token_is_new_then_the_same_then_new_again_after_its_window() {
        let store = MemoryReplayStore::new(4);
        let key = ReplayKey::new("iss", "jti");
        let now = UnixMillis(1_000);
        assert_eq!(store.seen(&key, &digest(1), now), Ok(Seen::New));
        store
            .remember(key, digest(1), UnixMillis(2_000), now)
            .unwrap();
        assert_eq!(store.seen(&key, &digest(1), now), Ok(Seen::Same));
        assert_eq!(store.seen(&key, &digest(2), now), Ok(Seen::Different));
        assert_eq!(
            store.seen(&key, &digest(1), UnixMillis(2_000)),
            Ok(Seen::Same)
        );
        assert_eq!(
            store.seen(&key, &digest(1), UnixMillis(2_001)),
            Ok(Seen::New)
        );
        // Remembering again replaces the bytes held under the key.
        store
            .remember(key, digest(2), UnixMillis(3_000), now)
            .unwrap();
        assert_eq!(store.seen(&key, &digest(2), now), Ok(Seen::Same));
    }

    #[test]
    fn a_full_share_sweeps_expired_entries_before_it_refuses() {
        let store = MemoryReplayStore::new(2);
        let now = UnixMillis(0);
        store
            .remember(ReplayKey::new("i", "1"), digest(1), UnixMillis(10), now)
            .unwrap();
        store
            .remember(ReplayKey::new("i", "2"), digest(2), UnixMillis(20), now)
            .unwrap();
        assert_eq!(
            store.remember(ReplayKey::new("i", "3"), digest(3), UnixMillis(30), now),
            Err(ReplayStoreError::Full)
        );
        // Remembering a key that is already held never needs room.
        store
            .remember(ReplayKey::new("i", "2"), digest(2), UnixMillis(25), now)
            .unwrap();
        // At 15 the first entry has expired and is swept to make room.
        store
            .remember(
                ReplayKey::new("i", "3"),
                digest(3),
                UnixMillis(30),
                UnixMillis(15),
            )
            .unwrap();
        assert_eq!(store.len(), 2);
        assert_eq!(
            store.seen(&ReplayKey::new("i", "1"), &digest(1), UnixMillis(15)),
            Ok(Seen::New)
        );
    }

    #[test]
    fn one_issuers_share_does_not_crowd_out_another() {
        let store = MemoryReplayStore::new(2);
        let now = UnixMillis(0);
        let until = UnixMillis(1_000);
        for jti in ["1", "2"] {
            store
                .remember(ReplayKey::new("a", jti), digest(1), until, now)
                .unwrap();
        }
        assert_eq!(
            store.remember(ReplayKey::new("a", "3"), digest(1), until, now),
            Err(ReplayStoreError::Full)
        );
        store
            .remember(ReplayKey::new("b", "1"), digest(2), until, now)
            .unwrap();
        assert_eq!(
            store.seen(&ReplayKey::new("b", "1"), &digest(2), now),
            Ok(Seen::Same)
        );
        assert_eq!(store.len(), 3);
    }
}
