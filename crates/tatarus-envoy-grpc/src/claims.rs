//! The single-use claim that joins one request's `ext_authz` call to its
//! `ext_proc` stream.
//!
//! Envoy runs its two filters as two separate gRPC calls, possibly on two
//! connections. Gates 1 to 3 run in
//! the first and gates 4 to 8 in the second, and the second must act on the
//! call the first admitted: its reservation, its verified token and its
//! caller. Nothing the caller controls can be the join. A request header,
//! the `x-request-id` among them, is the caller's to choose, and a request
//! path or a timestamp can repeat.
//!
//! So the join is a secret that only the server and the Envoy that received
//! the `ext_authz` answer can know. The Check handler registers a [`ClaimId`]
//! (128 random bits), puts it in the dynamic metadata of its answer, and
//! Envoy hands it back in the metadata of the first `ext_proc` message.
//! The claim is:
//!
//! - **unguessable**: 128 bits from the platform's CSPRNG;
//! - **single use**: [`ClaimTable::take`] removes it, so a replay finds
//!   nothing;
//! - **bound to its holder**: the stream must come from the workload that
//!   made the Check (the same SPIFFE ID and pod instance). A claim shown by
//!   any other peer is destroyed, not merely refused, because a claim in the
//!   wrong hands has been disclosed;
//! - **short-lived**: the task that waits for the stream gives up after a
//!   time to live, and a [`Registration`] that is dropped removes its entry,
//!   so an abandoned call leaves nothing behind;
//! - **bounded**: the table holds at most `capacity` entries.
//!
//! The table is in this process's memory, so the two calls of one request must
//! reach the same process: run one server per Envoy, or route both of Envoy's
//! clusters to the same replica. A stream that reaches another process finds
//! no claim and is refused, which fails closed and costs the caller a `503`.
//!
//! A claim is not a credential: it names a pending call and grants nothing
//! the holder's own mutual-TLS identity does not. It is still kept out of
//! logs and `Debug` output, because a claim seen by a peer that is not the
//! holder is a signal worth not leaking.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use tatarus_core::{PodUid, SpiffeId};
use tatarus_crypto::random::{RandomError, random_array};
use tatarus_net::PeerIdentity;
use tokio::sync::oneshot;

/// How many random bytes a claim holds.
pub const CLAIM_BYTES: usize = 16;

/// How many characters a claim has in the metadata value: two lowercase
/// hexadecimal digits for each byte.
pub const CLAIM_TEXT_LEN: usize = CLAIM_BYTES * 2;

/// An unguessable, single-use name for one pending call.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct ClaimId([u8; CLAIM_BYTES]);

impl fmt::Debug for ClaimId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClaimId(<redacted>)")
    }
}

impl ClaimId {
    /// Draws a fresh claim from the CSPRNG.
    ///
    /// # Errors
    /// Returns [`RandomError`] when the random source fails. A claim that is
    /// not random is worse than a refused request, so there is no fallback.
    pub fn mint() -> Result<Self, RandomError> {
        random_array::<CLAIM_BYTES>().map(Self)
    }

    /// The claim as the metadata value Envoy carries: 32 lowercase
    /// hexadecimal characters.
    #[must_use]
    pub fn to_text(&self) -> String {
        to_hex(&self.0)
    }

    /// Reads a claim from its metadata value. Only the exact form
    /// [`ClaimId::to_text`] writes is accepted: 32 lowercase hexadecimal
    /// characters, nothing before, after or between them.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        from_hex(text).map(Self)
    }
}

/// Lowercase hexadecimal text of `bytes`: two digits for each byte.
pub(crate) fn to_hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut text = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        for nibble in [byte >> 4, byte & 0x0f] {
            // A nibble is below 16, so the lookup always succeeds; the
            // fallback keeps the function total without a panic path.
            text.push(char::from(
                DIGITS.get(usize::from(nibble)).copied().unwrap_or(b'0'),
            ));
        }
    }
    text
}

/// The `N` bytes that `text` spells in lowercase hexadecimal. Only the exact
/// form [`to_hex`] writes is read: `2 * N` characters, no sign, no space, no
/// upper case, nothing before, after or between.
pub(crate) fn from_hex<const N: usize>(text: &str) -> Option<[u8; N]> {
    if text.len() != N.checked_mul(2)? {
        return None;
    }
    let mut bytes = [0_u8; N];
    // The length is checked above, so nothing is left over.
    let (pairs, _rest) = text.as_bytes().as_chunks::<2>();
    for (slot, [high, low]) in bytes.iter_mut().zip(pairs) {
        *slot = (nibble(*high)? << 4) | nibble(*low)?;
    }
    Some(bytes)
}

/// The value of a lowercase hexadecimal digit.
fn nibble(digit: u8) -> Option<u8> {
    if digit.is_ascii_uppercase() {
        return None;
    }
    char::from(digit)
        .to_digit(16)
        .and_then(|value| u8::try_from(value).ok())
}

/// Who a claim belongs to: the workload that made the Check.
///
/// The stream that redeems a claim must come from the same SPIFFE ID and the
/// same pod instance. The certificate itself is deliberately not compared: a
/// workload's certificate can be renewed between the two calls, and the
/// renewed one names the same workload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder {
    id: SpiffeId,
    instance: Option<PodUid>,
}

impl Holder {
    /// The holder a mutual-TLS peer proved itself to be.
    #[must_use]
    pub fn of(peer: &PeerIdentity) -> Self {
        Self {
            id: peer.spiffe_id().clone(),
            instance: peer.pod_uid().cloned(),
        }
    }

    /// The holder as the two byte strings an authenticator covers: the SPIFFE
    /// ID and the pod instance, which is empty for a certificate without one.
    ///
    /// The strings are not delimited here. A caller that mixes them into a
    /// tag must frame each field, so that moving bytes from one to the other
    /// changes the tag.
    pub(crate) fn parts(&self) -> (&str, &str) {
        (
            self.id.as_str(),
            self.instance.as_ref().map_or("", PodUid::as_str),
        )
    }

    /// A holder the tests of other modules name directly, which a
    /// [`PeerIdentity`] cannot be made for without real certificates.
    #[cfg(test)]
    pub(crate) const fn named(id: SpiffeId, instance: Option<PodUid>) -> Self {
        Self { id, instance }
    }
}

/// Why [`ClaimTable::register`] gave no claim.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RegisterError {
    /// The table holds as many pending calls as it may.
    #[error("the claim table is full")]
    Full,
    /// The random source failed, or kept producing a claim already in use.
    #[error("no unused claim could be drawn")]
    NoClaim,
}

/// Why [`ClaimTable::take`] did not hand over the stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ClaimError {
    /// No pending call has this claim: it was never issued, was already
    /// used, or has expired.
    #[error("no pending call holds this claim")]
    Unknown,
    /// The claim was issued to another workload. It is destroyed.
    #[error("the claim belongs to another workload")]
    WrongHolder,
    /// The call stopped waiting for its stream before this one arrived.
    #[error("the call is no longer waiting")]
    Gone,
}

struct Slot<T> {
    holder: Holder,
    deliver: oneshot::Sender<T>,
}

/// The pending calls, by claim.
///
/// `T` is what the stream hands the waiting call.
pub struct ClaimTable<T> {
    slots: Mutex<HashMap<ClaimId, Slot<T>>>,
    capacity: usize,
}

impl<T> fmt::Debug for ClaimTable<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClaimTable")
            .field("pending", &self.len())
            .field("capacity", &self.capacity)
            .finish()
    }
}

/// How many times a draw that collided with a pending claim is repeated. A
/// collision of two 128-bit draws is not expected at all; the loop exists so
/// the impossible case is handled and not assumed.
const DRAW_ATTEMPTS: usize = 3;

impl<T> ClaimTable<T> {
    /// A table that holds at most `capacity` pending calls.
    #[must_use]
    pub fn new(capacity: usize) -> Arc<Self> {
        Arc::new(Self {
            slots: Mutex::new(HashMap::new()),
            capacity,
        })
    }

    /// The map's lock. The map is only ever inserted into and removed from,
    /// and neither leaves it half-changed, so a lock poisoned by a panic
    /// elsewhere is still safe to use.
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<ClaimId, Slot<T>>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// How many calls are waiting for their stream.
    #[must_use]
    pub fn len(&self) -> usize {
        self.lock().len()
    }

    /// Whether no call is waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.lock().is_empty()
    }

    /// Issues a claim to `holder`.
    ///
    /// The entry stays until the claim is redeemed or the returned
    /// [`Registration`] is dropped, whichever is first.
    ///
    /// # Errors
    /// [`RegisterError::Full`] when the table is at capacity, and
    /// [`RegisterError::NoClaim`] when no unused claim could be drawn.
    pub fn register(self: &Arc<Self>, holder: Holder) -> Result<Registration<T>, RegisterError> {
        let mut slots = self.lock();
        if slots.len() >= self.capacity {
            return Err(RegisterError::Full);
        }
        for _ in 0..DRAW_ATTEMPTS {
            let id = ClaimId::mint().map_err(|_| RegisterError::NoClaim)?;
            if slots.contains_key(&id) {
                continue;
            }
            let (deliver, arrival) = oneshot::channel();
            slots.insert(id, Slot { holder, deliver });
            return Ok(Registration {
                id,
                arrival,
                table: Arc::clone(self),
            });
        }
        Err(RegisterError::NoClaim)
    }

    /// Redeems `claim` for `holder`, handing `value` to the waiting call.
    ///
    /// The entry is removed whatever the outcome, so a claim can be tried
    /// once: a replay finds nothing, and a claim shown by the wrong workload
    /// is gone for the right one too.
    ///
    /// # Errors
    /// [`ClaimError::Unknown`] for a claim that is not pending,
    /// [`ClaimError::WrongHolder`] when `holder` is not the workload the claim
    /// was issued to, and [`ClaimError::Gone`] when the call has stopped
    /// waiting.
    pub fn take(&self, claim: ClaimId, holder: &Holder, value: T) -> Result<(), ClaimError> {
        let slot = self.lock().remove(&claim).ok_or(ClaimError::Unknown)?;
        if &slot.holder != holder {
            return Err(ClaimError::WrongHolder);
        }
        slot.deliver.send(value).map_err(|_| ClaimError::Gone)
    }

    fn forget(&self, claim: ClaimId) {
        self.lock().remove(&claim);
    }
}

/// A claim that has been issued and is waiting to be redeemed.
///
/// Dropping it removes the entry, so a call that ends for any reason (an
/// answer that never reached Envoy, a stream that never came, a panic)
/// leaves nothing in the table.
pub struct Registration<T> {
    id: ClaimId,
    arrival: oneshot::Receiver<T>,
    table: Arc<ClaimTable<T>>,
}

impl<T> fmt::Debug for Registration<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Registration(<redacted>)")
    }
}

impl<T> Registration<T> {
    /// The claim to give Envoy.
    #[must_use]
    pub const fn id(&self) -> ClaimId {
        self.id
    }

    /// Waits up to `time_to_live` for the stream that redeems the claim.
    ///
    /// `None` when none came in time. The entry is removed either way, by
    /// the redemption or by dropping the registration.
    pub async fn arrival(&mut self, time_to_live: Duration) -> Option<T> {
        match tokio::time::timeout(time_to_live, &mut self.arrival).await {
            Ok(Ok(value)) => Some(value),
            Ok(Err(_)) | Err(_) => None,
        }
    }
}

impl<T> Drop for Registration<T> {
    fn drop(&mut self) {
        self.table.forget(self.id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holder(id: &str, pod: Option<&str>) -> Holder {
        Holder {
            id: SpiffeId::parse(id).unwrap(),
            instance: pod.map(|p| PodUid::parse(p).unwrap()),
        }
    }

    fn envoy() -> Holder {
        holder("spiffe://corp.example/ns/edge/sa/envoy", None)
    }

    #[test]
    fn a_claim_is_32_lowercase_hex_characters_and_round_trips() {
        let claim = ClaimId::mint().unwrap();
        let text = claim.to_text();
        assert_eq!(text.len(), CLAIM_TEXT_LEN);
        assert!(
            text.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        );
        assert_eq!(ClaimId::parse(&text), Some(claim));
    }

    #[test]
    fn claims_do_not_repeat() {
        let mut seen = std::collections::HashSet::new();
        for _ in 0..4096 {
            assert!(seen.insert(ClaimId::mint().unwrap()));
        }
    }

    #[test]
    fn only_the_exact_text_form_parses() {
        let good = "00112233445566778899aabbccddeeff";
        assert!(ClaimId::parse(good).is_some());
        for bad in [
            "",
            "0011",
            // One character short and one long.
            "00112233445566778899aabbccddeef",
            "00112233445566778899aabbccddeeff0",
            // Upper case, a sign, a space and a non-ASCII digit are not hex.
            "00112233445566778899AABBCCDDEEFF",
            "+0112233445566778899aabbccddeeff",
            " 0112233445566778899aabbccddeeff",
            "0011223344556677889\u{661}aabbccddeeff",
            // Thirty-two bytes but not thirty-two characters.
            "00112233445566778899aabbccddeeff\n",
        ] {
            assert_eq!(ClaimId::parse(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn debug_output_never_shows_the_claim() {
        let table = ClaimTable::<u8>::new(4);
        let registration = table.register(envoy()).unwrap();
        let text = registration.id().to_text();
        for shown in [
            format!("{:?}", registration.id()),
            format!("{registration:?}"),
            format!("{table:?}"),
        ] {
            assert!(!shown.contains(&text), "{shown}");
        }
    }

    #[tokio::test]
    async fn a_claim_is_redeemed_once() {
        let table = ClaimTable::new(4);
        let mut registration = table.register(envoy()).unwrap();
        let claim = registration.id();
        assert_eq!(table.take(claim, &envoy(), 7_u32), Ok(()));
        assert_eq!(registration.arrival(Duration::from_secs(1)).await, Some(7));
        // The replay finds nothing.
        assert_eq!(table.take(claim, &envoy(), 8), Err(ClaimError::Unknown));
        assert!(table.is_empty());
    }

    #[test]
    fn a_claim_that_was_never_issued_is_unknown() {
        let table = ClaimTable::new(4);
        let _held = table.register(envoy()).unwrap();
        let other = ClaimId::mint().unwrap();
        assert_eq!(table.take(other, &envoy(), 1_u8), Err(ClaimError::Unknown));
        // Trying an unknown claim disturbs nobody else's.
        assert_eq!(table.len(), 1);
    }

    #[tokio::test]
    async fn a_claim_shown_by_another_workload_is_destroyed() {
        let table = ClaimTable::new(4);
        let mut registration = table.register(envoy()).unwrap();
        let claim = registration.id();
        let intruder = holder("spiffe://corp.example/ns/edge/sa/other", None);
        assert_eq!(
            table.take(claim, &intruder, 1_u8),
            Err(ClaimError::WrongHolder)
        );
        // The rightful holder cannot use it either: it has been disclosed.
        assert_eq!(table.take(claim, &envoy(), 2), Err(ClaimError::Unknown));
        assert_eq!(registration.arrival(Duration::from_millis(20)).await, None);
    }

    #[test]
    fn the_pod_instance_is_part_of_the_holder() {
        let table = ClaimTable::new(4);
        let pod_a = "01234567-89ab-4def-8123-456789abcdef";
        let pod_b = "fedcba98-7654-4321-8fed-cba987654321";
        let id = "spiffe://corp.example/ns/edge/sa/envoy";
        let registration = table.register(holder(id, Some(pod_a))).unwrap();
        // Same service account, another replica.
        assert_eq!(
            table.take(registration.id(), &holder(id, Some(pod_b)), 1_u8),
            Err(ClaimError::WrongHolder)
        );
        // A certificate without an instance is not the same holder as one with.
        let registration = table.register(holder(id, Some(pod_a))).unwrap();
        assert_eq!(
            table.take(registration.id(), &holder(id, None), 1_u8),
            Err(ClaimError::WrongHolder)
        );
        // The same pod, on a renewed certificate, is the same holder.
        let registration = table.register(holder(id, Some(pod_a))).unwrap();
        assert_eq!(
            table.take(registration.id(), &holder(id, Some(pod_a)), 1_u8),
            Ok(())
        );
    }

    #[test]
    fn dropping_the_registration_removes_the_entry() {
        let table = ClaimTable::<u8>::new(4);
        let registration = table.register(envoy()).unwrap();
        let claim = registration.id();
        assert_eq!(table.len(), 1);
        drop(registration);
        assert!(table.is_empty());
        assert_eq!(table.take(claim, &envoy(), 1), Err(ClaimError::Unknown));
    }

    #[test]
    fn a_stream_that_arrives_after_the_call_gave_up_is_refused() {
        let table = ClaimTable::new(4);
        let mut registration = table.register(envoy()).unwrap();
        let claim = registration.id();
        // The call stops listening but, as a stalled task might, its entry is
        // still in the table when the stream arrives.
        registration.arrival.close();
        assert_eq!(table.take(claim, &envoy(), 1_u8), Err(ClaimError::Gone));
    }

    #[tokio::test]
    async fn waiting_for_a_stream_that_never_comes_ends_at_the_time_to_live() {
        let table = ClaimTable::<u8>::new(4);
        let mut registration = table.register(envoy()).unwrap();
        let started = tokio::time::Instant::now();
        assert_eq!(registration.arrival(Duration::from_millis(30)).await, None);
        assert!(started.elapsed() >= Duration::from_millis(30));
    }

    #[test]
    fn the_table_never_holds_more_than_its_capacity() {
        let table = ClaimTable::<u8>::new(2);
        let first = table.register(envoy()).unwrap();
        let _second = table.register(envoy()).unwrap();
        assert_eq!(table.register(envoy()).err(), Some(RegisterError::Full));
        // A slot that frees up can be used again.
        drop(first);
        assert!(table.register(envoy()).is_ok());
        // A table with no room refuses every request.
        assert_eq!(
            ClaimTable::<u8>::new(0).register(envoy()).err(),
            Some(RegisterError::Full)
        );
    }
}
