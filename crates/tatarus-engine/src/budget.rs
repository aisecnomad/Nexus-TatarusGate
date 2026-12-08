//! Identity-keyed, multi-tenant budgets with reservation/settlement, streaming
//! budget cut, Valkey outage per-node cap shares, and asymmetric state signing
//! authority (`RMP-053`, `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`,
//! `DEP-031`, `DEP-154`, `DEP-246`, `KEY-101`, `KEY-102`, `KEY-106`,
//! `KEY-114`, `THR-176`).

use std::collections::hash_map::RandomState;
use std::collections::{BTreeMap, BTreeSet};
use std::hash::{BuildHasher, Hasher};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, PodUid, Sha256Digest, Subject, Txn, UnixMillis};
use tatarus_crypto::{
    HmacKey, PublicKey, Secret, SignError, Signer, frame_fields, hmac_sha256_fields,
    random::random_array, sha256,
};
use tatarus_pep::Reservation;
use thiserror::Error;

/// Default maximum calls a single delegation tree (`Txn`) may make (`DEP-246`).
pub const DEFAULT_TXN_CALL_CAP: u64 = 200;

/// Maximum concurrent distinct delegation trees tracked in `txn_calls` (`AG-AUD-070`).
pub const MAX_TRACKED_TXNS: usize = 65_536;

/// Idle retention window (8 hours, matching `TREE_MAX_TTL`) before settled,
/// inactive `txn_calls` entries are eligible for pruning (`AG-AUD-070`).
pub const TXN_IDLE_TTL: Duration = Duration::from_secs(8 * 60 * 60);

/// Default maximum lifetime of an unsettled in-flight reservation before
/// [`BudgetLedger::reap_expired_reservations`] reclaims it (`M-60-1`).
pub const DEFAULT_RESERVATION_TTL: Duration = Duration::from_secs(5 * 60);

/// Domain tag for unpredictable per-ledger reservation capability handles (`TG-AUD-094`).
const RESERVATION_HANDLE_DOMAIN: &[u8] = b"tatarus.budget.reservation-handle.v1";

/// Domain tag for signed restrictive budget consumption events (`KEY-101`).
pub const RESTRICTIVE_CONSUME_DOMAIN: &[u8] = b"tatarus.budget.consume.v1";

/// Domain tag for signed permissive budget window resets (`KEY-102`).
pub const PERMISSIVE_RESET_DOMAIN: &[u8] = b"tatarus.budget.reset.v1";

/// Identity-keyed budget scope (`RMP-053`, `DEP-031`, `IDN-039`, `DEP-246`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct BudgetKey {
    /// Tenant isolation boundary (`DEP-031`).
    pub tenant_id: String,
    /// Principal identity whose budget is metered (`RMP-053`).
    pub subject: Subject,
    /// Optional pod-instance scoping (`IDN-039`).
    pub pod: Option<PodUid>,
}

impl BudgetKey {
    /// Returns the pod-agnostic identity key `(tenant_id, subject, None)` (`NTG-SWARM-028`).
    #[must_use]
    pub fn identity_scope(&self) -> Self {
        Self {
            tenant_id: self.tenant_id.clone(),
            subject: self.subject.clone(),
            pod: None,
        }
    }
}

/// Configured budget limits for a single identity (`RMP-053`, `DEP-246`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BudgetPolicy {
    /// Maximum usage units (e.g. micro-dollars or tokens) per window.
    pub unit_cap: u64,
    /// Maximum calls per delegation tree (`Txn`, default `200`, `DEP-246`).
    pub txn_call_cap: u64,
    /// Rolling window duration in seconds (used to compute `Retry-After`).
    pub window_secs: u32,
}

impl Default for BudgetPolicy {
    fn default() -> Self {
        Self {
            unit_cap: 100_000,
            txn_call_cap: DEFAULT_TXN_CALL_CAP,
            window_secs: 60,
        }
    }
}

/// Per-node outage fallback calculation when Valkey security instance is down (`DEP-154`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutageShare {
    /// Whether the Valkey security instance is currently degraded/unreachable.
    pub valkey_down: bool,
    /// Total active nodes sharing the global cap (`>= 1`).
    pub cluster_nodes: u64,
}

impl OutageShare {
    /// Connected mode (full cap enforced via shared Valkey security instance).
    pub const CONNECTED: Self = Self {
        valkey_down: false,
        cluster_nodes: 1,
    };

    /// Computes this node's safe cap share (`DEP-154`): integer floor division
    /// ensures `per_node_share * cluster_nodes <= global_cap`.
    #[must_use]
    pub const fn effective_cap(self, global_cap: u64) -> u64 {
        if !self.valkey_down {
            return global_cap;
        }
        let nodes = if self.cluster_nodes == 0 {
            1
        } else {
            self.cluster_nodes
        };
        match global_cap.checked_div(nodes) {
            Some(share) => share,
            None => 0,
        }
    }
}

/// Reason a budget reservation was refused (`LIFE-199`: HTTP `429` + `Retry-After`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BudgetDenyReason {
    /// Identity's unit budget is exhausted (`RMP-053`).
    IdentityBudgetExhausted {
        /// Suggested `Retry-After` delay in seconds (`>= 1`, `LIFE-199`).
        retry_after_secs: u32,
    },
    /// Delegation tree exceeded its call cap (`DEP-246`, default 200).
    TxnCallCapExhausted {
        /// Suggested `Retry-After` delay in seconds (`>= 1`, `LIFE-199`).
        retry_after_secs: u32,
    },
}

impl BudgetDenyReason {
    /// HTTP status code required by `LIFE-199`.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        429
    }

    /// Non-zero `Retry-After` seconds (`LIFE-199`).
    #[must_use]
    pub const fn retry_after_secs(self) -> u32 {
        match self {
            Self::IdentityBudgetExhausted { retry_after_secs }
            | Self::TxnCallCapExhausted { retry_after_secs } => {
                if retry_after_secs == 0 {
                    1
                } else {
                    retry_after_secs
                }
            }
        }
    }
}

/// Verdict returned while metering a response stream (`MED-166`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamBudgetVerdict {
    /// Cumulative usage stays within the identity's remaining budget.
    Continue,
    /// Cumulative usage crossed the remaining budget; the stream MUST be cut (`MED-166`).
    Cut {
        /// Units consumed when the cut fired.
        consumed: u64,
        /// Effective cap that was crossed.
        cap: u64,
    },
}

/// Errors returned by signed state updates (`KEY-101`, `KEY-102`, `KEY-106`, `KEY-114`).
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum BudgetStateError {
    /// Underlying cryptographic signing failed.
    #[error("budget state signing failed: {0}")]
    Sign(#[from] SignError),
    /// Signer key is unknown or revoked.
    #[error("signer key is not enrolled or has been revoked")]
    UntrustedSigner,
    /// Enrolled node attempted a permissive operation reserved solely for the Token Service (`KEY-102`).
    #[error("permissive budget reset requires Token Service authority key (KEY-102)")]
    PermissiveRequiresAuthority,
    /// Cryptographic signature did not verify.
    #[error("budget state signature invalid")]
    InvalidSignature,
    /// Reset timestamp is not strictly newer than an already-applied reset, future-dated past
    /// allowed clock skew, or consume event was already applied.
    #[error("budget state event is stale or replayed")]
    StaleOrReplayedEvent,
}

const MAX_SEEN_CONSUME_EVENTS_PER_NODE: usize = 8_192;

/// Maximum future clock skew (`30 s`) accepted on authenticated signed budget consume
/// timestamps (`AG-AUD-030`, `TG-AUD-023`).
pub const MAX_CONSUME_FUTURE_SKEW_MS: i64 = 30_000;

/// Signed restrictive event: any enrolled node may consume budget (`KEY-101`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedConsumeEvent {
    /// Tenant + identity key.
    pub key: BudgetKey,
    /// Additional units consumed (monotonic).
    pub delta_units: u64,
    /// Timestamp of consumption.
    pub recorded_at: UnixMillis,
    /// Unique 128-bit event identifier distinguishing sub-millisecond calls on the same node
    /// (`TG-AUD-059`).
    pub event_id: [u8; 16],
    /// Key ID of the enrolled node that signed this restrictive record.
    pub signer_key_id: KeyId,
    /// Signature bytes over framed fields.
    pub signature: Vec<u8>,
}

/// Signed permissive event: ONLY the Token Service authority may reset a budget window (`KEY-102`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedWindowResetEvent {
    /// Tenant + identity key.
    pub key: BudgetKey,
    /// New window start timestamp.
    pub new_window_start: UnixMillis,
    /// Key ID of the signer (MUST match the Token Service authority key).
    pub signer_key_id: KeyId,
    /// Signature bytes over framed fields.
    pub signature: Vec<u8>,
}

fn consume_transcript(
    key: &BudgetKey,
    delta_units: u64,
    recorded_at: UnixMillis,
    event_id: &[u8; 16],
) -> Vec<u8> {
    let pod_bytes = key.pod.as_ref().map_or(&[][..], |p| p.as_str().as_bytes());
    frame_fields(&[
        RESTRICTIVE_CONSUME_DOMAIN,
        key.tenant_id.as_bytes(),
        key.subject.as_str().as_bytes(),
        pod_bytes,
        &delta_units.to_be_bytes(),
        &recorded_at.0.to_be_bytes(),
        event_id,
    ])
}

fn reset_transcript(key: &BudgetKey, new_window_start: UnixMillis) -> Vec<u8> {
    let pod_bytes = key.pod.as_ref().map_or(&[][..], |p| p.as_str().as_bytes());
    frame_fields(&[
        PERMISSIVE_RESET_DOMAIN,
        key.tenant_id.as_bytes(),
        key.subject.as_str().as_bytes(),
        pod_bytes,
        &new_window_start.0.to_be_bytes(),
    ])
}

/// Signs a restrictive budget-consumption record using an enrolled node key (`KEY-101`).
///
/// Uses the zero `event_id` (`[0; 16]`); callers emitting multiple sub-millisecond
/// events with identical `(key, delta_units, recorded_at)` should call
/// [`sign_consume_event_with_id`] (`TG-AUD-059`).
///
/// # Errors
/// Returns [`BudgetStateError::Sign`] if signing fails.
pub fn sign_consume_event(
    node_signer: &dyn Signer,
    key: BudgetKey,
    delta_units: u64,
    recorded_at: UnixMillis,
) -> Result<SignedConsumeEvent, BudgetStateError> {
    sign_consume_event_with_id(node_signer, key, delta_units, recorded_at, [0_u8; 16])
}

/// Signs a restrictive budget-consumption record with an explicit 128-bit `event_id`
/// (`KEY-101`, `TG-AUD-059`).
///
/// # Errors
/// Returns [`BudgetStateError::Sign`] if signing fails.
pub fn sign_consume_event_with_id(
    node_signer: &dyn Signer,
    key: BudgetKey,
    delta_units: u64,
    recorded_at: UnixMillis,
    event_id: [u8; 16],
) -> Result<SignedConsumeEvent, BudgetStateError> {
    let transcript = consume_transcript(&key, delta_units, recorded_at, &event_id);
    let signature = node_signer.sign(&transcript)?;
    Ok(SignedConsumeEvent {
        key,
        delta_units,
        recorded_at,
        event_id,
        signer_key_id: node_signer.key_id(),
        signature,
    })
}

/// Signs a permissive budget window reset (`KEY-102`). Only accepted when signed
/// by the Token Service authority key.
///
/// # Errors
/// Returns [`BudgetStateError::Sign`] if signing fails.
pub fn sign_window_reset_event(
    signer: &dyn Signer,
    key: BudgetKey,
    new_window_start: UnixMillis,
) -> Result<SignedWindowResetEvent, BudgetStateError> {
    let transcript = reset_transcript(&key, new_window_start);
    let signature = signer.sign(&transcript)?;
    Ok(SignedWindowResetEvent {
        key,
        new_window_start,
        signer_key_id: signer.key_id(),
        signature,
    })
}

const MAX_SETTLED_BUCKETS_PER_LEDGER: usize = 4_096;

#[derive(Debug, Clone)]
struct IdentityLedger {
    settled_units: u64,
    reserved_units: u64,
    window_start: UnixMillis,
    last_reset_at: Option<UnixMillis>,
    last_activity: UnixMillis,
    /// Per-timestamp settled consumption buckets (`CCA-045`) so delayed signed window
    /// resets clear ONLY consumption at or before `new_window_start`, preserving any
    /// consumption strictly newer than `new_window_start`.
    settled_by_time: BTreeMap<UnixMillis, u64>,
}

impl IdentityLedger {
    fn new(now: UnixMillis) -> Self {
        Self {
            settled_units: 0,
            reserved_units: 0,
            window_start: now,
            last_reset_at: None,
            last_activity: now,
            settled_by_time: BTreeMap::new(),
        }
    }

    fn record_settled(&mut self, ts: UnixMillis, units: u64) {
        self.last_activity = UnixMillis(self.last_activity.0.max(ts.0));
        if units == 0 {
            return;
        }
        self.settled_units = self.settled_units.saturating_add(units);
        let entry = self.settled_by_time.entry(ts).or_insert(0);
        *entry = entry.saturating_add(units);
        // Bound per-ledger timestamp map memory by coalescing the oldest two buckets
        // under the newer timestamp (conservative: never drops spend earlier than due).
        while self.settled_by_time.len() > MAX_SETTLED_BUCKETS_PER_LEDGER {
            if let Some((_, oldest_units)) = self.settled_by_time.pop_first()
                && let Some((_, next_units)) = self.settled_by_time.iter_mut().next()
            {
                *next_units = next_units.saturating_add(oldest_units);
            } else {
                break;
            }
        }
    }

    /// Clears settled consumption with `ts <= cutoff` while preserving any
    /// consumption strictly newer than `cutoff` (`CCA-045`).
    fn clear_settled_up_to(&mut self, cutoff: UnixMillis) {
        self.settled_by_time.retain(|ts, _| ts.0 > cutoff.0);
        self.settled_units = self
            .settled_by_time
            .values()
            .copied()
            .fold(0_u64, u64::saturating_add);
    }
}

#[derive(Debug, Clone)]
struct ActiveReservation {
    key: BudgetKey,
    txn_key: (String, String),
    reserved_units: u64,
    reserved_at: UnixMillis,
}

#[derive(Debug, Clone, Copy)]
struct TxnCallEntry {
    calls: u64,
    active_reservations: u64,
    last_seen: UnixMillis,
}

#[derive(Debug, Default)]
struct NodeConsumeWindow {
    seen: BTreeSet<(UnixMillis, Sha256Digest)>,
    evicted_before: Option<UnixMillis>,
}

fn generate_handle_key() -> HmacKey {
    let bytes = random_array::<32>().unwrap_or_else(|_| {
        let mut fallback = [0_u8; 32];
        let (chunks, _) = fallback.as_chunks_mut::<8>();
        for (i, chunk) in chunks.iter_mut().enumerate() {
            let mut h = RandomState::new().build_hasher();
            h.write_usize(i);
            *chunk = h.finish().to_le_bytes();
        }
        fallback
    });
    HmacKey::from_secret(&Secret::new(&bytes))
}

/// Multi-tenant, identity-keyed budget ledger (`RMP-053`, `DEP-031`, `DEP-154`,
/// `DEP-246`, `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`, `KEY-101..114`).
#[derive(Debug)]
pub struct BudgetLedger {
    default_policy: BudgetPolicy,
    overrides: BTreeMap<BudgetKey, BudgetPolicy>,
    /// Indexed by `(tenant_id, subject)` -> `pod` for O(pods) aggregation (`CCA-044`).
    identities: BTreeMap<(String, Subject), BTreeMap<Option<PodUid>, IdentityLedger>>,
    txn_calls: BTreeMap<(String, String), TxnCallEntry>,
    reservations: BTreeMap<u64, ActiveReservation>,
    next_reservation_seq: u64,
    handle_key: HmacKey,
    authority_key: Option<PublicKey>,
    enrolled_nodes: BTreeMap<KeyId, PublicKey>,
    revoked_nodes: BTreeSet<KeyId>,
    node_consume_windows: BTreeMap<KeyId, NodeConsumeWindow>,
}

impl Default for BudgetLedger {
    fn default() -> Self {
        Self::new(BudgetPolicy::default())
    }
}

impl BudgetLedger {
    /// Creates a new [`BudgetLedger`] with a default [`BudgetPolicy`].
    #[must_use]
    pub fn new(default_policy: BudgetPolicy) -> Self {
        Self {
            default_policy,
            overrides: BTreeMap::new(),
            identities: BTreeMap::new(),
            txn_calls: BTreeMap::new(),
            reservations: BTreeMap::new(),
            next_reservation_seq: 1,
            handle_key: generate_handle_key(),
            authority_key: None,
            enrolled_nodes: BTreeMap::new(),
            revoked_nodes: BTreeSet::new(),
            node_consume_windows: BTreeMap::new(),
        }
    }

    fn get_identity(&self, key: &BudgetKey) -> Option<&IdentityLedger> {
        self.identities
            .get(&(key.tenant_id.clone(), key.subject.clone()))
            .and_then(|pods| pods.get(&key.pod))
    }

    fn get_identity_mut(&mut self, key: &BudgetKey) -> Option<&mut IdentityLedger> {
        self.identities
            .get_mut(&(key.tenant_id.clone(), key.subject.clone()))
            .and_then(|pods| pods.get_mut(&key.pod))
    }

    fn entry_identity(&mut self, key: &BudgetKey, init_time: UnixMillis) -> &mut IdentityLedger {
        self.identities
            .entry((key.tenant_id.clone(), key.subject.clone()))
            .or_default()
            .entry(key.pod.clone())
            .or_insert_with(|| IdentityLedger::new(init_time))
    }

    fn mint_reservation_id(&mut self, key: &BudgetKey, txn_key: &(String, String)) -> u64 {
        loop {
            let seq = self.next_reservation_seq;
            self.next_reservation_seq = self.next_reservation_seq.wrapping_add(1).max(1);
            let digest = hmac_sha256_fields(
                &self.handle_key,
                &[
                    RESERVATION_HANDLE_DOMAIN,
                    &seq.to_be_bytes(),
                    key.tenant_id.as_bytes(),
                    key.subject.as_str().as_bytes(),
                    txn_key.1.as_bytes(),
                ],
            );
            let candidate = digest
                .first_chunk::<8>()
                .copied()
                .map_or(0, u64::from_le_bytes);
            if candidate != 0 && !self.reservations.contains_key(&candidate) {
                return candidate;
            }
        }
    }

    /// Sets the Token Service authority public key (`KEY-102`).
    pub fn set_authority_key(&mut self, key: PublicKey) {
        self.authority_key = Some(key);
    }

    /// Enrolls a node public key authorized to emit restrictive records (`KEY-101`).
    pub fn enroll_node(&mut self, key: PublicKey) {
        let kid = key.key_id().clone();
        self.enrolled_nodes.insert(kid, key);
    }

    /// Revokes a compromised node key (`KEY-114`): rejects future events from
    /// that key while KEEPING all already-applied restrictive consumption records.
    pub fn revoke_node(&mut self, key_id: &KeyId) {
        self.revoked_nodes.insert(key_id.clone());
    }

    /// Configures a custom [`BudgetPolicy`] for a specific identity (`RMP-053`).
    pub fn set_policy(&mut self, key: BudgetKey, policy: BudgetPolicy) {
        self.overrides.insert(key, policy);
    }

    fn policy_for(&self, key: &BudgetKey) -> BudgetPolicy {
        if let Some(policy) = self.overrides.get(key) {
            return *policy;
        }
        if key.pod.is_some()
            && let Some(identity_policy) = self.overrides.get(&key.identity_scope())
        {
            return *identity_policy;
        }
        self.default_policy
    }

    fn aggregate_identity_used(&self, tenant_id: &str, subject: &Subject) -> Option<u64> {
        let Some(pods) = self
            .identities
            .get(&(tenant_id.to_owned(), subject.clone()))
        else {
            return Some(0);
        };
        let mut sum: u64 = 0;
        for ledger in pods.values() {
            let entry_used = ledger.settled_units.checked_add(ledger.reserved_units)?;
            sum = sum.checked_add(entry_used)?;
        }
        Some(sum)
    }

    fn roll_local_window_if_expired(
        &mut self,
        key: &BudgetKey,
        policy: BudgetPolicy,
        now: UnixMillis,
    ) {
        // When an asymmetric Token Service authority key is configured (`KEY-102`),
        // permissive window resets MUST arrive via `apply_signed_window_reset` only.
        if self.authority_key.is_some() || policy.window_secs == 0 {
            return;
        }
        let window_ms = i64::from(policy.window_secs).saturating_mul(1000);
        if window_ms <= 0 {
            return;
        }
        if let Some(pods) = self
            .identities
            .get_mut(&(key.tenant_id.clone(), key.subject.clone()))
        {
            for ledger in pods.values_mut() {
                let elapsed = now.0.saturating_sub(ledger.window_start.0);
                if elapsed >= window_ms {
                    let windows = elapsed.checked_div(window_ms).unwrap_or(1);
                    let new_start = UnixMillis(
                        ledger
                            .window_start
                            .0
                            .saturating_add(windows.saturating_mul(window_ms)),
                    );
                    ledger.window_start = new_start;
                    // Active reservations stay intact; clear settled usage predating the new window.
                    ledger.clear_settled_up_to(UnixMillis(new_start.0.saturating_sub(1)));
                }
            }
        }
    }

    /// Prunes idle identity ledger entries with zero active reservations and zero
    /// settled usage whose last activity (and last reset watermark) exceeds `max_idle` (`CCA-044`).
    pub fn prune_idle_identities(&mut self, now: UnixMillis, max_idle: Duration) -> usize {
        let mut pruned = 0_usize;
        self.identities.retain(|_, pods| {
            let before = pods.len();
            pods.retain(|_, ledger| {
                let reset_recent = ledger
                    .last_reset_at
                    .is_some_and(|reset_at| now.0 < reset_at.0 || now.since(reset_at) < max_idle);
                ledger.reserved_units > 0
                    || ledger.settled_units > 0
                    || reset_recent
                    || now.0 < ledger.last_activity.0
                    || now.since(ledger.last_activity) < max_idle
            });
            pruned = pruned.saturating_add(before.saturating_sub(pods.len()));
            !pods.is_empty()
        });
        pruned
    }

    /// Number of tracked per-pod / per-identity ledger buckets currently held in memory (`CCA-044`).
    #[must_use]
    pub fn tracked_identity_count(&self) -> usize {
        self.identities.values().map(BTreeMap::len).sum()
    }

    /// Prunes settled, inactive `txn_calls` entries older than [`TXN_IDLE_TTL`] (`AG-AUD-070`).
    pub fn prune_idle_txns(&mut self, now: UnixMillis) -> usize {
        let before = self.txn_calls.len();
        self.txn_calls.retain(|_, entry| {
            entry.active_reservations > 0
                || now.0 < entry.last_seen.0
                || now.since(entry.last_seen) < TXN_IDLE_TTL
        });
        before.saturating_sub(self.txn_calls.len())
    }

    /// Reclaims unsettled reservations older than `max_age` so orphaned calls
    /// cannot pin `reserved_units` permanently across window resets (`M-60-1`).
    pub fn reap_expired_reservations(&mut self, now: UnixMillis, max_age: Duration) -> usize {
        let expired_ids: Vec<u64> = self
            .reservations
            .iter()
            .filter_map(|(&id, active)| {
                (now.0 >= active.reserved_at.0 && now.since(active.reserved_at) >= max_age)
                    .then_some(id)
            })
            .collect();
        let mut reaped = 0_usize;
        for id in expired_ids {
            if let Some(active) = self.reservations.remove(&id) {
                if let Some(ledger) = self.get_identity_mut(&active.key) {
                    ledger.reserved_units =
                        ledger.reserved_units.saturating_sub(active.reserved_units);
                    ledger.last_activity = UnixMillis(ledger.last_activity.0.max(now.0));
                }
                if let Some(entry) = self.txn_calls.get_mut(&active.txn_key) {
                    entry.active_reservations = entry.active_reservations.saturating_sub(1);
                    entry.last_seen = UnixMillis(entry.last_seen.0.max(now.0));
                }
                reaped = reaped.saturating_add(1);
            }
        }
        reaped
    }

    /// Number of currently tracked delegation trees in `txn_calls` (`AG-AUD-070`).
    #[must_use]
    pub fn tracked_txn_count(&self) -> usize {
        self.txn_calls.len()
    }

    /// Whether `reservation` is currently active (not yet settled, released, or reaped).
    #[must_use]
    pub fn is_active_reservation(&self, reservation: Reservation) -> bool {
        self.reservations.contains_key(&reservation.0)
    }

    /// Total settled + currently reserved units for `key`.
    ///
    /// When `key.pod` is `None`, returns aggregate usage across the identity and all
    /// of its pod-scoped replicas in `key.tenant_id` (`NTG-SWARM-028`).
    #[must_use]
    pub fn total_used(&self, key: &BudgetKey) -> u64 {
        if key.pod.is_none() {
            self.aggregate_identity_used(&key.tenant_id, &key.subject)
                .unwrap_or(u64::MAX)
        } else {
            self.get_identity(key)
                .map_or(0, |l| l.settled_units.saturating_add(l.reserved_units))
        }
    }

    /// Calls counted so far for `(tenant_id, txn)`.
    #[must_use]
    pub fn txn_call_count(&self, tenant_id: &str, txn: &Txn) -> u64 {
        self.txn_calls
            .get(&(tenant_id.to_owned(), txn.as_str().to_owned()))
            .map_or(0, |e| e.calls)
    }

    /// Reserves `estimated_units` and 1 delegation-tree call (`RMP-053`, `DEP-246`, `DEP-154`).
    ///
    /// # Errors
    /// Returns [`BudgetDenyReason`] (HTTP `429` + `Retry-After`, `LIFE-199`) if
    /// the identity's effective budget or the tree's call cap would be exceeded.
    pub fn reserve(
        &mut self,
        key: &BudgetKey,
        txn: &Txn,
        estimated_units: u64,
        outage: OutageShare,
        now: UnixMillis,
    ) -> Result<Reservation, BudgetDenyReason> {
        let policy = self.policy_for(key);
        let identity_policy = self.policy_for(&key.identity_scope());
        let eff_unit_cap = outage.effective_cap(policy.unit_cap);
        let eff_identity_cap = outage.effective_cap(identity_policy.unit_cap);
        let eff_call_cap =
            outage.effective_cap(policy.txn_call_cap.min(identity_policy.txn_call_cap));

        let txn_key = (key.tenant_id.clone(), txn.as_str().to_owned());
        if !self.txn_calls.contains_key(&txn_key) && self.txn_calls.len() >= MAX_TRACKED_TXNS {
            let _ = self.prune_idle_txns(now);
            if self.txn_calls.len() >= MAX_TRACKED_TXNS {
                return Err(BudgetDenyReason::TxnCallCapExhausted {
                    retry_after_secs: 1,
                });
            }
        }
        let current_calls = self.txn_calls.get(&txn_key).map_or(0, |e| e.calls);
        if current_calls.saturating_add(1) > eff_call_cap {
            let tree_retry = if let Some(entry) = self.txn_calls.get(&txn_key) {
                let expires_at = entry.last_seen.plus(TXN_IDLE_TTL);
                if expires_at.0 > now.0 {
                    let rem_ms = expires_at.0.saturating_sub(now.0);
                    let rem_secs = rem_ms.saturating_add(999).checked_div(1000).unwrap_or(1);
                    u32::try_from(rem_secs.clamp(1, 300)).unwrap_or(300)
                } else {
                    1
                }
            } else {
                policy.window_secs.clamp(1, 300)
            };
            return Err(BudgetDenyReason::TxnCallCapExhausted {
                retry_after_secs: tree_retry,
            });
        }

        // Roll expired local windows before computing aggregate usage (`TG-AUD-060`).
        self.roll_local_window_if_expired(key, policy, now);
        let agg_before = self.aggregate_identity_used(&key.tenant_id, &key.subject);
        let has_authority = self.authority_key.is_some();

        let ledger = self.entry_identity(key, now);

        // Compute remaining seconds in the current window for Retry-After with
        // ceiling rounding so sub-second remainders never truncate prematurely (`TG-AUD-060`).
        let window_end = ledger
            .window_start
            .plus(Duration::from_secs(u64::from(policy.window_secs)));
        let retry_after = if window_end.0 > now.0 {
            let rem_ms = window_end.0.saturating_sub(now.0);
            let rem_secs = rem_ms.saturating_add(999).checked_div(1000).unwrap_or(1);
            u32::try_from(rem_secs.clamp(1, i64::from(u32::MAX))).unwrap_or(1)
        } else if has_authority {
            // Window end elapsed while awaiting signed Token Service reset (`KEY-102`).
            1
        } else {
            policy.window_secs.max(1)
        };

        let Some(projected) = ledger
            .settled_units
            .checked_add(ledger.reserved_units)
            .and_then(|sum| sum.checked_add(estimated_units))
        else {
            return Err(BudgetDenyReason::IdentityBudgetExhausted {
                retry_after_secs: retry_after,
            });
        };
        let Some(projected_identity) = agg_before.and_then(|sum| sum.checked_add(estimated_units))
        else {
            return Err(BudgetDenyReason::IdentityBudgetExhausted {
                retry_after_secs: retry_after,
            });
        };
        if projected > eff_unit_cap || projected_identity > eff_identity_cap {
            return Err(BudgetDenyReason::IdentityBudgetExhausted {
                retry_after_secs: retry_after,
            });
        }

        ledger.reserved_units = ledger.reserved_units.saturating_add(estimated_units);
        ledger.last_activity = UnixMillis(ledger.last_activity.0.max(now.0));
        let txn_entry = self
            .txn_calls
            .entry(txn_key.clone())
            .or_insert(TxnCallEntry {
                calls: 0,
                active_reservations: 0,
                last_seen: now,
            });
        txn_entry.calls = txn_entry.calls.saturating_add(1);
        txn_entry.active_reservations = txn_entry.active_reservations.saturating_add(1);
        txn_entry.last_seen = UnixMillis(txn_entry.last_seen.0.max(now.0));

        let id = self.mint_reservation_id(key, &txn_key);
        self.reservations.insert(
            id,
            ActiveReservation {
                key: key.clone(),
                txn_key,
                reserved_units: estimated_units,
                reserved_at: now,
            },
        );
        Ok(Reservation(id))
    }

    /// Releases a reservation after a rejected/unsent call (`LIFE-147`).
    /// Idempotent: releasing an already-released or already-settled handle is a safe no-op.
    pub fn release(&mut self, reservation: Reservation) -> bool {
        let Some(active) = self.reservations.remove(&reservation.0) else {
            return false;
        };
        self.apply_release(active);
        true
    }

    /// Owner-bound release verifying that `reservation` belongs to `expected_key`
    /// (`TG-AUD-094`) so a caller cannot release another tenant or subject's reservation.
    pub fn release_for_key(&mut self, reservation: Reservation, expected_key: &BudgetKey) -> bool {
        if !self
            .reservations
            .get(&reservation.0)
            .is_some_and(|active| &active.key == expected_key)
        {
            return false;
        }
        self.release(reservation)
    }

    fn apply_release(&mut self, active: ActiveReservation) {
        if let Some(ledger) = self.get_identity_mut(&active.key) {
            ledger.reserved_units = ledger.reserved_units.saturating_sub(active.reserved_units);
        }
        let remove_txn = if let Some(entry) = self.txn_calls.get_mut(&active.txn_key) {
            entry.calls = entry.calls.saturating_sub(1);
            entry.active_reservations = entry.active_reservations.saturating_sub(1);
            entry.calls == 0 && entry.active_reservations == 0
        } else {
            false
        };
        if remove_txn {
            self.txn_calls.remove(&active.txn_key);
        }
    }

    /// Settles an active reservation using its own `reserved_units` estimate (or
    /// releases it cleanly if `reserved_units == 0`) (`CCA-044`).
    pub fn settle_reserved(&mut self, reservation: Reservation) -> bool {
        let Some(reserved_units) = self
            .reservations
            .get(&reservation.0)
            .map(|r| r.reserved_units)
        else {
            return false;
        };
        if reserved_units == 0 {
            self.release(reservation)
        } else {
            self.settle(reservation, reserved_units)
        }
    }

    /// Settles exact usage at Gate 8 (`MED-167`), replacing the reservation with
    /// the exact settled cost.
    ///
    /// Refuses zero-unit settlement on a non-zero reservation (`AG-AUD-013`; unsent
    /// calls must call [`Self::release`]). If `actual_units` exceeds the identity's
    /// configured cap (`F106-1`), the full spend is still debited fail-closed so
    /// subsequent calls are blocked, and `false` is returned to signal cap breach.
    pub fn settle(&mut self, reservation: Reservation, actual_units: u64) -> bool {
        let Some(peek) = self.reservations.get(&reservation.0) else {
            return false;
        };
        if peek.reserved_units > 0 && actual_units == 0 {
            return false;
        }
        let Some(active) = self.reservations.remove(&reservation.0) else {
            return false;
        };
        if let Some(entry) = self.txn_calls.get_mut(&active.txn_key) {
            entry.active_reservations = entry.active_reservations.saturating_sub(1);
        }
        let policy = self.policy_for(&active.key);
        let identity_policy = self.policy_for(&active.key.identity_scope());
        let mut within_key_cap = true;
        if let Some(ledger) = self.get_identity_mut(&active.key) {
            ledger.reserved_units = ledger.reserved_units.saturating_sub(active.reserved_units);
            within_key_cap = ledger
                .settled_units
                .checked_add(actual_units)
                .and_then(|s| s.checked_add(ledger.reserved_units))
                .is_some_and(|total| total <= policy.unit_cap);
            ledger.record_settled(active.reserved_at, actual_units);
        }
        let within_identity_cap = self
            .aggregate_identity_used(&active.key.tenant_id, &active.key.subject)
            .is_some_and(|agg| agg <= identity_policy.unit_cap);
        within_key_cap && within_identity_cap
    }

    /// Owner-bound settlement verifying that `reservation` belongs to `expected_key` (`TG-AUD-094`).
    pub fn settle_for_key(
        &mut self,
        reservation: Reservation,
        expected_key: &BudgetKey,
        actual_units: u64,
    ) -> bool {
        if !self
            .reservations
            .get(&reservation.0)
            .is_some_and(|active| &active.key == expected_key)
        {
            return false;
        }
        self.settle(reservation, actual_units)
    }

    /// Checks whether a live response stream's `cumulative_stream_units` crosses
    /// the remaining budget (`MED-166`).
    #[must_use]
    pub fn check_stream_usage(
        &self,
        reservation: Reservation,
        cumulative_stream_units: u64,
        outage: OutageShare,
    ) -> StreamBudgetVerdict {
        let Some(active) = self.reservations.get(&reservation.0) else {
            return StreamBudgetVerdict::Cut {
                consumed: cumulative_stream_units,
                cap: 0,
            };
        };
        let policy = self.policy_for(&active.key);
        let identity_policy = self.policy_for(&active.key.identity_scope());
        let cap = outage
            .effective_cap(policy.unit_cap)
            .min(outage.effective_cap(identity_policy.unit_cap));
        let base_without_this = self
            .aggregate_identity_used(&active.key.tenant_id, &active.key.subject)
            .map_or(u64::MAX, |agg| agg.saturating_sub(active.reserved_units));
        let total = base_without_this.saturating_add(cumulative_stream_units);
        if total > cap {
            StreamBudgetVerdict::Cut {
                consumed: total,
                cap,
            }
        } else {
            StreamBudgetVerdict::Continue
        }
    }

    /// Applies a signed restrictive budget consumption record from ANY enrolled,
    /// non-revoked node (`KEY-101`, `KEY-114`, `THR-176`).
    ///
    /// # Errors
    /// Returns [`BudgetStateError`] if the signer is unknown or revoked, the
    /// signature fails, the event predates a window reset or the signer's own
    /// eviction watermark, or the signed event was already applied.
    pub fn apply_signed_consume(
        &mut self,
        event: &SignedConsumeEvent,
    ) -> Result<(), BudgetStateError> {
        self.apply_signed_consume_inner(event, None)
    }

    /// Applies a signed restrictive budget consumption record while enforcing
    /// [`MAX_CONSUME_FUTURE_SKEW_MS`] against the authenticated local clock `now`
    /// (`AG-AUD-030`, `TG-AUD-023`).
    ///
    /// # Errors
    /// Returns [`BudgetStateError`] if `event.recorded_at` exceeds
    /// `now + MAX_CONSUME_FUTURE_SKEW_MS` or any [`Self::apply_signed_consume`] check fails.
    pub fn apply_signed_consume_at(
        &mut self,
        event: &SignedConsumeEvent,
        now: UnixMillis,
    ) -> Result<(), BudgetStateError> {
        self.apply_signed_consume_inner(event, Some(now))
    }

    fn apply_signed_consume_inner(
        &mut self,
        event: &SignedConsumeEvent,
        now: Option<UnixMillis>,
    ) -> Result<(), BudgetStateError> {
        if self.revoked_nodes.contains(&event.signer_key_id) {
            return Err(BudgetStateError::UntrustedSigner);
        }
        let Some(pk) = self.enrolled_nodes.get(&event.signer_key_id) else {
            return Err(BudgetStateError::UntrustedSigner);
        };
        let transcript = consume_transcript(
            &event.key,
            event.delta_units,
            event.recorded_at,
            &event.event_id,
        );
        pk.verify(&transcript, &event.signature)
            .map_err(|_| BudgetStateError::InvalidSignature)?;

        if let Some(clock_now) = now
            && event.recorded_at.0 > clock_now.0.saturating_add(MAX_CONSUME_FUTURE_SKEW_MS)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }

        if let Some(existing) = self.get_identity(&event.key)
            && existing
                .last_reset_at
                .is_some_and(|reset_at| event.recorded_at < reset_at)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }
        if event.key.pod.is_some()
            && let Some(identity_existing) = self.get_identity(&event.key.identity_scope())
            && identity_existing
                .last_reset_at
                .is_some_and(|reset_at| event.recorded_at < reset_at)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }

        // Partition replay windows and eviction watermarks strictly per `signer_key_id`
        // (`AG-AUD-030`, `TG-AUD-023`) so one flooded/compromised node can never advance
        // another healthy node's eviction watermark.
        let window = self
            .node_consume_windows
            .entry(event.signer_key_id.clone())
            .or_default();
        if window
            .evicted_before
            .is_some_and(|wm| event.recorded_at <= wm)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }

        // Omit raw signature bytes from the dedup digest so ES256 (r, n - s)
        // malleability twins hash identically and can never double-charge.
        let event_digest = sha256(&frame_fields(&[
            &transcript,
            event.signer_key_id.as_str().as_bytes(),
        ]));
        let replay_key = (event.recorded_at, event_digest);
        if window.seen.contains(&replay_key) {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }
        while window.seen.len() >= MAX_SEEN_CONSUME_EVENTS_PER_NODE {
            if let Some((evicted_ts, _)) = window.seen.pop_first() {
                window.evicted_before = Some(
                    window
                        .evicted_before
                        .map_or(evicted_ts, |prev| prev.max(evicted_ts)),
                );
            }
        }
        window.seen.insert(replay_key);

        let ledger = self.entry_identity(&event.key, event.recorded_at);
        ledger.record_settled(event.recorded_at, event.delta_units);
        Ok(())
    }

    /// Applies a signed permissive budget window reset (`KEY-102`, `KEY-106`, `THR-176`, `CCA-045`).
    ///
    /// ONLY accepted when signed by the Token Service authority key, and strictly
    /// monotonic against any previously applied reset timestamp for `event.key`.
    /// Clears ONLY settled consumption at or before `event.new_window_start`, preserving
    /// any consumption recorded strictly after `event.new_window_start` under out-of-order
    /// event delivery (`CCA-045`).
    ///
    /// # Errors
    /// Returns [`BudgetStateError`] if the authority key is unset, the signer is
    /// not the authority, the signature fails verification, or `new_window_start`
    /// is stale/replayed (`<=` previous applied reset).
    pub fn apply_signed_window_reset(
        &mut self,
        event: &SignedWindowResetEvent,
    ) -> Result<(), BudgetStateError> {
        let Some(authority_pk) = &self.authority_key else {
            return Err(BudgetStateError::PermissiveRequiresAuthority);
        };
        if authority_pk.key_id() != event.signer_key_id {
            return Err(BudgetStateError::PermissiveRequiresAuthority);
        }
        let transcript = reset_transcript(&event.key, event.new_window_start);
        authority_pk
            .verify(&transcript, &event.signature)
            .map_err(|_| BudgetStateError::InvalidSignature)?;

        if let Some(existing) = self.get_identity(&event.key)
            && existing
                .last_reset_at
                .is_some_and(|prev| event.new_window_start.0 <= prev.0)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }

        if event.key.pod.is_none()
            && let Some(pods) = self
                .identities
                .get_mut(&(event.key.tenant_id.clone(), event.key.subject.clone()))
        {
            for (pod, pod_ledger) in pods.iter_mut() {
                if pod.is_some()
                    && pod_ledger
                        .last_reset_at
                        .is_none_or(|prev| prev.0 < event.new_window_start.0)
                {
                    pod_ledger.clear_settled_up_to(event.new_window_start);
                    pod_ledger.window_start = event.new_window_start;
                    pod_ledger.last_reset_at = Some(event.new_window_start);
                }
            }
        }

        let ledger = self.entry_identity(&event.key, event.new_window_start);
        ledger.clear_settled_up_to(event.new_window_start);
        ledger.window_start = event.new_window_start;
        ledger.last_reset_at = Some(event.new_window_start);
        Ok(())
    }
}
