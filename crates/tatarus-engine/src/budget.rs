//! Identity-keyed, multi-tenant budgets with reservation/settlement, streaming
//! budget cut, Valkey outage per-node cap shares, and asymmetric state signing
//! authority (`RMP-053`, `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`,
//! `DEP-031`, `DEP-154`, `DEP-246`, `KEY-101`, `KEY-102`, `KEY-106`,
//! `KEY-114`, `THR-176`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::limits::delegation::TREE_MAX_TTL;
use tatarus_core::{KeyId, PodUid, Sha256Digest, Subject, Txn, UnixMillis};
use tatarus_crypto::{PublicKey, SignError, Signer, frame_fields, sha256};
use tatarus_pep::Reservation;
use thiserror::Error;

/// Default maximum calls a single delegation tree (`Txn`) may make (`DEP-246`).
pub const DEFAULT_TXN_CALL_CAP: u64 = 200;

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

/// Most distinct consumption timestamps one identity ledger keeps for window resets.
const MAX_CONSUMED_TIMESTAMPS: usize = 4_096;

/// How long a delegation tree's call count is kept after the ledger first saw
/// the tree. No tree lives longer than [`TREE_MAX_TTL`] from its root, and the
/// ledger cannot see a tree before its root, so once this has passed no token
/// of the tree is valid and its count can be dropped without reopening its
/// call cap. The margin covers clock disagreement between the Token Service
/// and this node.
pub const TREE_CALLS_RETENTION: Duration =
    Duration::from_secs(TREE_MAX_TTL.as_secs() + TREE_CALLS_CLOCK_MARGIN.as_secs());

/// Clock disagreement allowed for in [`TREE_CALLS_RETENTION`].
const TREE_CALLS_CLOCK_MARGIN: Duration = Duration::from_secs(5 * 60);

/// Entries of each map one reservation examines for eviction, round-robin.
/// Each reservation adds at most one identity entry and one tree entry and
/// examines this many of each, so an expired entry waits at most
/// `len / SWEEP_PER_RESERVE` reservations: each map holds at most
/// `live * k / (k - 1)` entries, `k` this constant and `live` the entries
/// still in use (`BudgetLedger::sweep`).
const SWEEP_PER_RESERVE: usize = 4;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct IdentityLedger {
    /// Settled units: always the sum of `consumed`.
    settled_units: u64,
    reserved_units: u64,
    /// Live reservations on this key, including zero-unit ones that add nothing to
    /// `reserved_units`: a key with any live reservation is never pruned.
    live_reservations: u64,
    window_start: UnixMillis,
    /// When the current window began by a reset, local or signed: consume
    /// events recorded before it are stale.
    last_reset_at: Option<UnixMillis>,
    /// Whether a signed window reset was applied. Its watermark keeps
    /// rejecting a replay of that reset, a permissive event, so the entry is
    /// never dropped. A recreated ledger also checks its window start so a
    /// delayed reset cannot rewind a window after local eviction.
    signed_reset: bool,
    /// Settled units by the time they were consumed (milliseconds), so a window reset
    /// clears only what predates `new_window_start`. Bounded by
    /// [`MAX_CONSUMED_TIMESTAMPS`]: the oldest entry is folded into its successor, which
    /// attributes that spend to a later time and can only keep more of it across a reset.
    consumed: BTreeMap<i64, u64>,
}

impl IdentityLedger {
    fn new(window_start: UnixMillis) -> Self {
        Self {
            settled_units: 0,
            reserved_units: 0,
            live_reservations: 0,
            window_start,
            last_reset_at: None,
            signed_reset: false,
            consumed: BTreeMap::new(),
        }
    }

    /// Records `units` as settled spend consumed at `at`.
    fn record_settled(&mut self, at: UnixMillis, units: u64) {
        self.settled_units = self.settled_units.saturating_add(units);
        if units == 0 {
            return;
        }
        let slot = self.consumed.entry(at.0).or_insert(0);
        *slot = slot.saturating_add(units);
        while self.consumed.len() > MAX_CONSUMED_TIMESTAMPS {
            let Some((_, oldest)) = self.consumed.pop_first() else {
                break;
            };
            if let Some(mut next) = self.consumed.first_entry() {
                *next.get_mut() = next.get().saturating_add(oldest);
            }
        }
    }

    /// Starts a new window at `new_window_start`: clears spend consumed before it and keeps
    /// spend consumed at or after it (`CCA-045`).
    fn start_window(&mut self, new_window_start: UnixMillis) {
        self.consumed = self.consumed.split_off(&new_window_start.0);
        self.settled_units = self
            .consumed
            .values()
            .fold(0_u64, |sum, units| sum.saturating_add(*units));
        self.window_start = new_window_start;
        self.last_reset_at = Some(new_window_start);
    }

    /// A first signed reset may confirm the current window start, but it
    /// cannot move it backwards, even when eviction erased a local roll.
    fn accepts_reset(&self, start: UnixMillis) -> bool {
        start >= self.window_start && self.last_reset_at.is_none_or(|prev| start > prev)
    }

    /// Starts a new window on an authority-signed reset.
    fn start_signed_window(&mut self, new_window_start: UnixMillis) {
        self.start_window(new_window_start);
        self.signed_reset = true;
    }

    fn window_elapsed(&self, now: UnixMillis, window_secs: u32) -> bool {
        let duration = Duration::from_secs(u64::from(window_secs));
        window_secs != 0 && now >= self.window_start.plus(duration)
    }

    /// Whether the entry holds nothing a later call or event depends on, so
    /// that dropping it changes no decision: no live reservation (even a
    /// zero-unit one, whose settlement must still be recorded), no signed
    /// reset watermark, and no settled spend that counts at `now`.
    ///
    /// Settled spend counts until its window ends. With `window_secs` zero
    /// spend never expires. Otherwise a window that has ended is rolled at
    /// `now` by the next reservation, which keeps only spend consumed at or
    /// after `now`: an entry whose window ended and that holds no such spend
    /// is what the roll would leave empty.
    fn is_idle(&self, now: UnixMillis, window_secs: u32) -> bool {
        if self.live_reservations != 0 || self.reserved_units != 0 || self.signed_reset {
            return false;
        }
        if self.settled_units == 0 {
            return true;
        }
        self.window_elapsed(now, window_secs)
            && self
                .consumed
                .last_key_value()
                .is_none_or(|(at, _)| *at < now.0)
    }
}

/// Calls counted for one delegation tree (`DEP-246`).
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TreeCalls {
    /// Calls reserved and not released: live and settled ones.
    calls: u64,
    /// Calls reserved and neither settled nor released.
    live: u64,
    /// When the ledger first counted a call of the tree.
    first_seen: UnixMillis,
}

impl TreeCalls {
    /// Whether the tree has ended for certain, so its count can be dropped.
    fn has_expired(&self, now: UnixMillis) -> bool {
        self.live == 0 && now.0 >= self.first_seen.plus(TREE_CALLS_RETENTION).0
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActiveReservation {
    key: BudgetKey,
    txn_key: (String, String),
    reserved_units: u64,
    reserved_at: UnixMillis,
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeConsumeWindow {
    seen: BTreeSet<(UnixMillis, Sha256Digest)>,
    evicted_before: Option<UnixMillis>,
}

/// Multi-tenant, identity-keyed budget ledger (`RMP-053`, `DEP-031`, `DEP-154`,
/// `DEP-246`, `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`, `KEY-101..114`).
#[derive(Debug)]
pub struct BudgetLedger {
    default_policy: BudgetPolicy,
    overrides: BTreeMap<BudgetKey, BudgetPolicy>,
    identities: BTreeMap<BudgetKey, IdentityLedger>,
    txn_calls: BTreeMap<(String, String), TreeCalls>,
    /// Where the next sweep of `identities` resumes.
    identity_cursor: Option<BudgetKey>,
    /// Where the next sweep of `txn_calls` resumes.
    txn_cursor: Option<(String, String)>,
    reservations: BTreeMap<u64, ActiveReservation>,
    next_reservation_id: u64,
    authority_key: Option<PublicKey>,
    enrolled_nodes: BTreeMap<KeyId, PublicKey>,
    revoked_nodes: BTreeSet<KeyId>,
    node_consume_windows: BTreeMap<KeyId, NodeConsumeWindow>,
    /// Monotonic counter incremented whenever persisted `BudgetSnapshot` state changes.
    mutation_seq: u64,
}

/// Private on-disk state; trust keys and policy remain supplied by the host.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BudgetSnapshot {
    policy: BudgetPolicy,
    overrides: Vec<(BudgetKey, BudgetPolicy)>,
    identities: Vec<(BudgetKey, IdentityLedger)>,
    trees: Vec<((String, String), TreeCalls)>,
    reservations: Vec<(u64, ActiveReservation)>,
    next_reservation_id: u64,
    consume_windows: Vec<(KeyId, NodeConsumeWindow)>,
}

impl BudgetLedger {
    pub(crate) const fn mutation_seq(&self) -> u64 {
        self.mutation_seq
    }

    fn record_mutation(&mut self) {
        self.mutation_seq = self.mutation_seq.wrapping_add(1);
    }

    pub(crate) fn snapshot(&self) -> BudgetSnapshot {
        BudgetSnapshot {
            policy: self.default_policy,
            overrides: self
                .overrides
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            identities: self
                .identities
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            trees: self
                .txn_calls
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect(),
            reservations: self
                .reservations
                .iter()
                .map(|(k, v)| (*k, v.clone()))
                .collect(),
            next_reservation_id: self.next_reservation_id,
            consume_windows: self
                .node_consume_windows
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    pub(crate) fn reservation_count(&self) -> usize {
        self.reservations.len()
    }

    pub(crate) fn restore(&mut self, state: BudgetSnapshot) -> Result<(), crate::AccountingError> {
        if state.policy != self.default_policy {
            return Err(crate::AccountingError::Configuration);
        }
        let overrides = crate::accounting::unique_map(state.overrides)?;
        if overrides != self.overrides {
            return Err(crate::AccountingError::Configuration);
        }
        self.identities = crate::accounting::unique_map(state.identities)?;
        self.txn_calls = crate::accounting::unique_map(state.trees)?;
        self.reservations = crate::accounting::unique_map(state.reservations)?;
        self.node_consume_windows = crate::accounting::unique_map(state.consume_windows)?;
        self.next_reservation_id = state.next_reservation_id;
        if self.reservations.contains_key(&0) {
            return Err(crate::AccountingError::Invalid);
        }
        for window in self.node_consume_windows.values_mut() {
            if window.seen.len() > MAX_SEEN_CONSUME_EVENTS_PER_NODE {
                return Err(crate::AccountingError::Invalid);
            }
            if let Some(wm) = window.evicted_before {
                window.seen.retain(|(ts, _)| *ts > wm);
            }
        }
        // Keep unresolved reservations charged. Recovery must never infer a
        // refund merely because its caller disappeared in the crash.
        let mut identity_holds: BTreeMap<BudgetKey, (u64, u64)> = BTreeMap::new();
        let mut tree_holds: BTreeMap<(String, String), u64> = BTreeMap::new();
        for hold in self.reservations.values() {
            // Reservation handles are hashed capabilities, not the nonce
            // counter used while generating them; their numeric order says
            // nothing about whether a reservation predates this snapshot.
            if !self.identities.contains_key(&hold.key)
                || !self.txn_calls.contains_key(&hold.txn_key)
                || hold.key.tenant_id != hold.txn_key.0
            {
                return Err(crate::AccountingError::Invalid);
            }
            let (units, count) = identity_holds.entry(hold.key.clone()).or_default();
            *units = units
                .checked_add(hold.reserved_units)
                .ok_or(crate::AccountingError::Invalid)?;
            *count = count
                .checked_add(1)
                .ok_or(crate::AccountingError::Invalid)?;
            let count = tree_holds.entry(hold.txn_key.clone()).or_default();
            *count = count
                .checked_add(1)
                .ok_or(crate::AccountingError::Invalid)?;
        }
        for (key, ledger) in &self.identities {
            if ledger.consumed.len() > MAX_CONSUMED_TIMESTAMPS
                || ledger.consumed.values().any(|amount| *amount == 0)
                || (ledger.signed_reset && ledger.last_reset_at.is_none())
            {
                return Err(crate::AccountingError::Invalid);
            }
            let (units, count) = identity_holds.get(key).copied().unwrap_or_default();
            let settled = ledger
                .consumed
                .values()
                .try_fold(0_u64, |sum, amount| sum.checked_add(*amount));
            if units != ledger.reserved_units
                || count != ledger.live_reservations
                || settled != Some(ledger.settled_units)
            {
                return Err(crate::AccountingError::Invalid);
            }
        }
        for (key, tree) in &self.txn_calls {
            if tree.live != tree_holds.get(key).copied().unwrap_or_default()
                || tree.live > tree.calls
            {
                return Err(crate::AccountingError::Invalid);
            }
        }
        self.record_mutation();
        Ok(())
    }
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
            identity_cursor: None,
            txn_cursor: None,
            reservations: BTreeMap::new(),
            next_reservation_id: 1,
            authority_key: None,
            enrolled_nodes: BTreeMap::new(),
            revoked_nodes: BTreeSet::new(),
            node_consume_windows: BTreeMap::new(),
            mutation_seq: 0,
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
        if self.overrides.insert(key, policy) != Some(policy) {
            self.record_mutation();
        }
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

    /// Ledgers of `(tenant_id, subject)` across the identity and all of its pod replicas,
    /// found by range over the `(tenant_id, subject, pod)` key order instead of a scan of
    /// every identity.
    fn identity_entries<'a>(
        &'a self,
        tenant_id: &'a str,
        subject: &'a Subject,
    ) -> impl Iterator<Item = &'a IdentityLedger> {
        let start = BudgetKey {
            tenant_id: tenant_id.to_owned(),
            subject: subject.clone(),
            pod: None,
        };
        self.identities
            .range(start..)
            .take_while(move |(k, _)| k.tenant_id == tenant_id && &k.subject == subject)
            .map(|(_, ledger)| ledger)
    }

    fn aggregate_identity_used(&self, tenant_id: &str, subject: &Subject) -> Option<u64> {
        let mut sum: u64 = 0;
        for ledger in self.identity_entries(tenant_id, subject) {
            let entry_used = ledger.settled_units.checked_add(ledger.reserved_units)?;
            sum = sum.checked_add(entry_used)?;
        }
        Some(sum)
    }

    /// Drops the ledger of `key` once it holds nothing: no settled or reserved units, no
    /// live reservation (even a zero-unit one, whose settlement must still be recorded)
    /// and no applied signed reset whose watermark must keep rejecting its replay.
    fn prune_if_idle(&mut self, key: &BudgetKey) {
        if self.identities.get(key).is_some_and(|l| {
            l.settled_units == 0
                && l.reserved_units == 0
                && l.live_reservations == 0
                && !l.signed_reset
        }) && self.identities.remove(key).is_some()
        {
            self.record_mutation();
        }
    }

    /// Drops every entry that no longer bears on a decision at `now`: identity ledgers
    /// whose spend has expired with their window and that hold no reservation or signed
    /// reset, and delegation trees past [`TREE_CALLS_RETENTION`] with no live call.
    ///
    /// Each [`Self::reserve`] sweeps a few entries of each map in turn, which bounds
    /// both maps by the identities and trees still in use. This sweeps them whole, for
    /// an operator's periodic task. A clock that runs backwards drops nothing early: an
    /// entry is dropped only once `now` is past its end.
    pub fn sweep(&mut self, now: UnixMillis) {
        let mut mutated = false;
        let idle: Vec<BudgetKey> = self
            .identities
            .iter()
            .filter(|(key, ledger)| ledger.is_idle(now, self.policy_for(key).window_secs))
            .map(|(key, _)| key.clone())
            .collect();
        for key in idle {
            mutated |= self.identities.remove(&key).is_some();
        }
        let before_trees = self.txn_calls.len();
        self.txn_calls.retain(|_, tree| !tree.has_expired(now));
        mutated |= self.txn_calls.len() != before_trees;
        self.identity_cursor = None;
        self.txn_cursor = None;
        if mutated {
            self.record_mutation();
        }
    }

    /// Examines up to [`SWEEP_PER_RESERVE`] entries of each map after its cursor,
    /// wrapping at the end, and drops those [`Self::sweep`] would drop.
    fn sweep_some(&mut self, now: UnixMillis) {
        let mut mutated = false;
        let start = self.identity_cursor.take();
        let candidates: Vec<BudgetKey> = match &start {
            Some(after) => self
                .identities
                .range::<BudgetKey, _>((
                    std::ops::Bound::Excluded(after),
                    std::ops::Bound::Unbounded,
                ))
                .chain(self.identities.iter())
                .take(SWEEP_PER_RESERVE)
                .map(|(key, _)| key.clone())
                .collect(),
            None => self
                .identities
                .keys()
                .take(SWEEP_PER_RESERVE)
                .cloned()
                .collect(),
        };
        for key in &candidates {
            let window_secs = self.policy_for(key).window_secs;
            if self
                .identities
                .get(key)
                .is_some_and(|ledger| ledger.is_idle(now, window_secs))
                && self.identities.remove(key).is_some()
            {
                mutated = true;
            }
        }
        self.identity_cursor = candidates.last().cloned();

        let start = self.txn_cursor.take();
        let candidates: Vec<(String, String)> = match &start {
            Some(after) => self
                .txn_calls
                .range::<(String, String), _>((
                    std::ops::Bound::Excluded(after),
                    std::ops::Bound::Unbounded,
                ))
                .chain(self.txn_calls.iter())
                .take(SWEEP_PER_RESERVE)
                .map(|(key, _)| key.clone())
                .collect(),
            None => self
                .txn_calls
                .keys()
                .take(SWEEP_PER_RESERVE)
                .cloned()
                .collect(),
        };
        for key in &candidates {
            if self
                .txn_calls
                .get(key)
                .is_some_and(|tree| tree.has_expired(now))
                && self.txn_calls.remove(key).is_some()
            {
                mutated = true;
            }
        }
        self.txn_cursor = candidates.last().cloned();
        if mutated {
            self.record_mutation();
        }
    }

    /// How many identity ledgers and delegation-tree counts the ledger holds.
    #[must_use]
    pub fn tracked_entries(&self) -> (usize, usize) {
        (self.identities.len(), self.txn_calls.len())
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
            self.identities
                .get(key)
                .map_or(0, |l| l.settled_units.saturating_add(l.reserved_units))
        }
    }

    /// Units still held by a live `reservation`, or `None` once it was settled or released.
    #[must_use]
    pub fn reserved_units(&self, reservation: Reservation) -> Option<u64> {
        self.reservations
            .get(&reservation.0)
            .map(|active| active.reserved_units)
    }

    /// Recovery must bind each open operation back to the tenant and tree
    /// that incurred the reservation before allowing any settlement.
    pub(crate) fn reservation_matches(
        &self,
        reservation: Reservation,
        tenant_id: &str,
        txn: &Txn,
    ) -> bool {
        self.reservations
            .get(&reservation.0)
            .is_some_and(|active| active.txn_key.0 == tenant_id && active.txn_key.1 == txn.as_str())
    }

    /// Calls counted so far for `(tenant_id, txn)`.
    #[must_use]
    pub fn txn_call_count(&self, tenant_id: &str, txn: &Txn) -> u64 {
        self.txn_calls
            .get(&(tenant_id.to_owned(), txn.as_str().to_owned()))
            .map_or(0, |tree| tree.calls)
    }

    /// Roll each ledger contributing to this identity's cap as we sum it.
    /// A replaced pod may never reserve again. Its expired spend must stop
    /// counting even if the bounded sweep has not visited it or a signed
    /// reset requires retaining the ledger for replay protection.
    fn roll_and_aggregate_identity(
        &mut self,
        key: &BudgetKey,
        identity_policy: BudgetPolicy,
        now: UnixMillis,
    ) -> Option<u64> {
        let mut sum = Some(0_u64);
        let mut rolled = false;
        for (scope, ledger) in self.identities.range_mut(key.identity_scope()..) {
            if scope.tenant_id != key.tenant_id || scope.subject != key.subject {
                break;
            }
            let policy = self.overrides.get(scope).unwrap_or(&identity_policy);
            if ledger.window_elapsed(now, policy.window_secs) {
                ledger.start_window(now);
                rolled = true;
            }
            sum = sum.and_then(|acc| {
                ledger
                    .settled_units
                    .checked_add(ledger.reserved_units)
                    .and_then(|used| acc.checked_add(used))
            });
        }
        if rolled {
            self.record_mutation();
        }
        sum
    }

    /// A reservation handle that is not the next integer. The nonce only
    /// changes the input of the digest; settle accepts an id this ledger stored.
    fn mint_reservation_id(&mut self, key: &BudgetKey, now: UnixMillis) -> u64 {
        loop {
            let nonce = self.next_reservation_id;
            self.next_reservation_id = self.next_reservation_id.wrapping_add(1);
            let mut material = Vec::new();
            material.extend_from_slice(&nonce.to_le_bytes());
            material.extend_from_slice(&now.0.to_le_bytes());
            material.extend_from_slice(key.tenant_id.as_bytes());
            material.extend_from_slice(key.subject.as_str().as_bytes());
            let digest = sha256(&material);
            let mut bytes = [0_u8; 8];
            bytes.copy_from_slice(&digest.as_bytes()[..8]);
            let id = u64::from_le_bytes(bytes);
            if id != 0 && !self.reservations.contains_key(&id) {
                return id;
            }
        }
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

        // Entries that no longer bear on any decision are dropped a few at a
        // time, so neither map grows with identities or trees no longer in use.
        self.sweep_some(now);

        let txn_key = (key.tenant_id.clone(), txn.as_str().to_owned());
        let current_calls = self.txn_calls.get(&txn_key).map_or(0, |tree| tree.calls);
        if current_calls.saturating_add(1) > eff_call_cap {
            return Err(BudgetDenyReason::TxnCallCapExhausted {
                retry_after_secs: policy.window_secs.max(1),
            });
        }

        let agg_before = self.roll_and_aggregate_identity(key, identity_policy, now);

        // A refused reservation must not leave an identity entry behind, so the ledger is
        // only inserted once every check has passed.
        let (settled_units, reserved_units, window_start) =
            self.identities.get(key).map_or((0, 0, now), |l| {
                (l.settled_units, l.reserved_units, l.window_start)
            });

        // Compute remaining seconds in the current window for Retry-After.
        let window_end = window_start.plus(Duration::from_secs(u64::from(policy.window_secs)));
        let retry_after = if window_end.0 > now.0 {
            let rem_secs = window_end.since(now).as_secs();
            u32::try_from(rem_secs.clamp(1, u64::from(u32::MAX))).unwrap_or(1)
        } else {
            policy.window_secs.max(1)
        };

        let Some(projected) = settled_units
            .checked_add(reserved_units)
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

        let ledger = self
            .identities
            .entry(key.clone())
            .or_insert_with(|| IdentityLedger::new(now));
        ledger.reserved_units = ledger.reserved_units.saturating_add(estimated_units);
        ledger.live_reservations = ledger.live_reservations.saturating_add(1);
        let tree = self.txn_calls.entry(txn_key.clone()).or_insert(TreeCalls {
            calls: 0,
            live: 0,
            first_seen: now,
        });
        tree.calls = tree.calls.saturating_add(1);
        tree.live = tree.live.saturating_add(1);

        let id = self.mint_reservation_id(key, now);
        self.reservations.insert(
            id,
            ActiveReservation {
                key: key.clone(),
                txn_key,
                reserved_units: estimated_units,
                reserved_at: now,
            },
        );
        self.record_mutation();
        Ok(Reservation(id))
    }

    /// Releases a reservation after a rejected/unsent call (`LIFE-147`).
    /// Idempotent: releasing an already-released or already-settled handle is a safe no-op.
    pub fn release(&mut self, reservation: Reservation) -> bool {
        let Some(active) = self.reservations.remove(&reservation.0) else {
            return false;
        };
        if let Some(ledger) = self.identities.get_mut(&active.key) {
            ledger.reserved_units = ledger.reserved_units.saturating_sub(active.reserved_units);
            ledger.live_reservations = ledger.live_reservations.saturating_sub(1);
        }
        self.prune_if_idle(&active.key);
        let remove_txn = if let Some(tree) = self.txn_calls.get_mut(&active.txn_key) {
            tree.calls = tree.calls.saturating_sub(1);
            tree.live = tree.live.saturating_sub(1);
            tree.calls == 0
        } else {
            false
        };
        if remove_txn {
            self.txn_calls.remove(&active.txn_key);
        }
        self.record_mutation();
        true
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
        // The call stays counted against its tree; it is no longer live.
        if let Some(tree) = self.txn_calls.get_mut(&active.txn_key) {
            tree.live = tree.live.saturating_sub(1);
        }
        let policy = self.policy_for(&active.key);
        let identity_policy = self.policy_for(&active.key.identity_scope());
        let mut within_key_cap = true;
        if let Some(ledger) = self.identities.get_mut(&active.key) {
            ledger.reserved_units = ledger.reserved_units.saturating_sub(active.reserved_units);
            ledger.live_reservations = ledger.live_reservations.saturating_sub(1);
            within_key_cap = ledger
                .settled_units
                .checked_add(actual_units)
                .and_then(|s| s.checked_add(ledger.reserved_units))
                .is_some_and(|total| total <= policy.unit_cap);
            // Spend counts from when it was reserved, but never before the ledger's
            // current window began. A reservation that straddles a signed window
            // reset is therefore kept when the reset is applied before the
            // settlement and cleared when it is applied after; the engine has no
            // settlement-time clock to attribute it more precisely.
            let consumed_at = active.reserved_at.max(ledger.window_start);
            ledger.record_settled(consumed_at, actual_units);
        }
        let within_identity_cap = self
            .aggregate_identity_used(&active.key.tenant_id, &active.key.subject)
            .is_some_and(|agg| agg <= identity_policy.unit_cap);
        self.prune_if_idle(&active.key);
        self.record_mutation();
        within_key_cap && within_identity_cap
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

        if let Some(existing) = self.identities.get(&event.key)
            && existing
                .last_reset_at
                .is_some_and(|reset_at| event.recorded_at < reset_at)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }
        if event.key.pod.is_some()
            && let Some(identity_existing) = self.identities.get(&event.key.identity_scope())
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
        window.seen.insert(replay_key);
        while window.seen.len() > MAX_SEEN_CONSUME_EVENTS_PER_NODE {
            if let Some((evicted_ts, _)) = window.seen.pop_first() {
                window.evicted_before = Some(
                    window
                        .evicted_before
                        .map_or(evicted_ts, |prev| prev.max(evicted_ts)),
                );
            }
        }
        if let Some(wm) = window.evicted_before {
            while window.seen.first().is_some_and(|(ts, _)| *ts <= wm) {
                window.seen.pop_first();
            }
        }

        let ledger = self
            .identities
            .entry(event.key.clone())
            .or_insert_with(|| IdentityLedger::new(event.recorded_at));
        ledger.record_settled(event.recorded_at, event.delta_units);
        self.record_mutation();
        Ok(())
    }

    /// Applies a signed permissive budget window reset (`KEY-102`, `KEY-106`, `THR-176`).
    ///
    /// ONLY accepted when signed by the Token Service authority key, and strictly
    /// monotonic against any previously applied reset timestamp for `event.key`.
    /// An enrolled node key is ALWAYS rejected even if its signature is cryptographically valid!
    ///
    /// The reset clears only spend consumed before `new_window_start`: a consume event or a
    /// local settlement timestamped at or after it that was applied ahead of a reordered
    /// reset keeps counting in the new window (`CCA-045`).
    ///
    /// # Errors
    /// Returns [`BudgetStateError`] if the authority key is unset, the signer is
    /// not the authority, the signature fails verification, or `new_window_start`
    /// predates the current window or fails to advance the last applied reset.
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

        if let Some(existing) = self.identities.get(&event.key)
            && !existing.accepts_reset(event.new_window_start)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }

        if event.key.pod.is_none() {
            for (k, pod_ledger) in self.identities.range_mut(event.key.identity_scope()..) {
                if k.tenant_id != event.key.tenant_id || k.subject != event.key.subject {
                    break;
                }
                if k.pod.is_some() && pod_ledger.accepts_reset(event.new_window_start) {
                    // The pod ledger takes the window and the `last_reset_at`
                    // watermark, not the `signed_reset` flag: the replay check
                    // above reads the `event.key` entry alone, and a pod entry
                    // that kept the flag would never be idle, so every pod the
                    // identity ever ran would stay in `identities` after one
                    // identity-scoped reset.
                    pod_ledger.start_window(event.new_window_start);
                }
            }
        }

        self.identities
            .entry(event.key.clone())
            .or_insert_with(|| IdentityLedger::new(event.new_window_start))
            .start_signed_window(event.new_window_start);
        self.record_mutation();
        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use tatarus_core::PodUid;

    const T0: UnixMillis = UnixMillis(1_800_000_000_000);

    fn key(tenant: &str, subject: &str, pod: Option<&str>) -> BudgetKey {
        BudgetKey {
            tenant_id: tenant.to_owned(),
            subject: Subject::parse(subject).unwrap(),
            pod: pod.map(|p| PodUid::parse(p).unwrap()),
        }
    }

    fn txn() -> Txn {
        Txn::parse("del-00000000-0000-4000-8000-000000000401").unwrap()
    }

    fn small_ledger() -> BudgetLedger {
        BudgetLedger::new(BudgetPolicy {
            unit_cap: 100,
            txn_call_cap: 10,
            window_secs: 60,
        })
    }

    #[test]
    fn refused_reserve_leaves_no_identity_entry() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        assert!(
            ledger
                .reserve(&k, &txn(), 101, OutageShare::CONNECTED, T0)
                .is_err()
        );
        assert!(ledger.identities.is_empty());
    }

    #[test]
    fn idle_identity_entries_are_pruned_on_release_and_settle_but_resets_are_kept() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert_eq!(ledger.identities.len(), 1);
        assert!(ledger.release(r));
        assert!(ledger.identities.is_empty());

        // Settled spend is real usage and stays.
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 10));
        assert_eq!(ledger.identities.len(), 1);

        // An entry carrying a signed reset watermark is never pruned.
        let mut ledger = small_ledger();
        ledger.identities.insert(
            k.clone(),
            IdentityLedger {
                last_reset_at: Some(T0),
                signed_reset: true,
                ..IdentityLedger::new(T0)
            },
        );
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.release(r));
        assert_eq!(ledger.identities.len(), 1);
    }

    #[test]
    fn identity_entry_survives_while_a_zero_unit_reservation_is_live() {
        for (actual, within_cap) in [(90_u64, true), (101, false)] {
            let mut ledger = small_ledger();
            let k = key("tenant-a", "usr_0000000000000001", None);
            let zero = ledger
                .reserve(&k, &txn(), 0, OutageShare::CONNECTED, T0)
                .unwrap();
            let ten = ledger
                .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
                .unwrap();
            assert!(ledger.release(ten));
            // The zero-unit reservation still references the key, so the entry stays.
            assert_eq!(ledger.identities.len(), 1);
            assert_eq!(ledger.settle(zero, actual), within_cap);
            assert_eq!(ledger.total_used(&k), actual);
            // Once nothing references the key and it holds spend, it stays for the window.
            assert_eq!(ledger.identities.len(), 1);
        }
    }

    #[test]
    fn identity_aggregate_spans_pod_replicas_of_that_identity_only() {
        let mut ledger = small_ledger();
        let ident = key("tenant-a", "usr_0000000000000001", None);
        let pod_a = key("tenant-a", "usr_0000000000000001", Some("pod-a"));
        let pod_b = key("tenant-a", "usr_0000000000000001", Some("pod-b"));
        let other_subject = key("tenant-a", "usr_0000000000000002", Some("pod-a"));
        let other_tenant = key("tenant-b", "usr_0000000000000001", None);
        for (k, units) in [
            (&pod_a, 10),
            (&pod_b, 20),
            (&other_subject, 30),
            (&other_tenant, 40),
        ] {
            ledger
                .reserve(k, &txn(), units, OutageShare::CONNECTED, T0)
                .unwrap();
        }
        assert_eq!(ledger.total_used(&ident), 30);
        assert_eq!(ledger.total_used(&pod_a), 10);
        assert_eq!(ledger.total_used(&other_tenant), 40);
    }

    #[test]
    fn consumption_timestamps_stay_bounded_and_folding_never_drops_spend() {
        let mut ledger = IdentityLedger::new(T0);
        let extra = 10_i64;
        let total = i64::try_from(MAX_CONSUMED_TIMESTAMPS).unwrap() + extra;
        for i in 0..total {
            ledger.record_settled(UnixMillis(T0.0 + i), 1);
        }
        assert_eq!(ledger.consumed.len(), MAX_CONSUMED_TIMESTAMPS);
        assert_eq!(ledger.settled_units, u64::try_from(total).unwrap());
        // A window starting inside the folded range keeps the folded spend (over-counts,
        // never under-counts), while one past every timestamp clears all of it.
        let mut early = ledger.clone();
        early.start_window(UnixMillis(T0.0 + 1));
        assert_eq!(early.settled_units, u64::try_from(total).unwrap());
        ledger.start_window(UnixMillis(T0.0 + total));
        assert_eq!(ledger.settled_units, 0);
    }

    fn tree(n: u64) -> Txn {
        Txn::parse(&format!("del-00000000-0000-4000-8000-{n:012}")).unwrap()
    }

    fn pod_key(n: u64) -> BudgetKey {
        BudgetKey {
            tenant_id: "tenant-a".to_owned(),
            subject: Subject::parse("usr_0000000000000001").unwrap(),
            pod: Some(PodUid::parse(&format!("00000000-0000-4000-8000-{n:012}")).unwrap()),
        }
    }

    fn after(at: UnixMillis, d: Duration) -> UnixMillis {
        at.plus(d)
    }

    #[test]
    fn a_tree_count_is_kept_until_no_token_of_the_tree_can_be_valid() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        for _ in 0..10 {
            let r = ledger
                .reserve(&k, &txn(), 1, OutageShare::CONNECTED, T0)
                .unwrap();
            assert!(ledger.settle(r, 1));
        }
        // At its cap. A sweep any time before the retention ends keeps the
        // count, so the cap is not reopened while the tree may still be live.
        let just_before = UnixMillis(after(T0, TREE_CALLS_RETENTION).0 - 1);
        ledger.sweep(just_before);
        assert_eq!(ledger.txn_call_count("tenant-a", &txn()), 10);
        assert!(matches!(
            ledger.reserve(&k, &txn(), 1, OutageShare::CONNECTED, just_before),
            Err(BudgetDenyReason::TxnCallCapExhausted { .. })
        ));
        // The retention covers the longest tree life with a margin.
        assert!(TREE_CALLS_RETENTION > TREE_MAX_TTL);
        ledger.sweep(after(T0, TREE_CALLS_RETENTION));
        assert_eq!(ledger.txn_call_count("tenant-a", &txn()), 0);
        assert_eq!(ledger.tracked_entries().1, 0);
    }

    #[test]
    fn a_tree_with_a_live_call_is_never_dropped() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let live = ledger
            .reserve(&k, &txn(), 1, OutageShare::CONNECTED, T0)
            .unwrap();
        let far = after(T0, TREE_CALLS_RETENTION.saturating_mul(4));
        ledger.sweep(far);
        assert_eq!(ledger.txn_call_count("tenant-a", &txn()), 1);
        assert!(ledger.settle(live, 1));
        ledger.sweep(far);
        assert_eq!(ledger.txn_call_count("tenant-a", &txn()), 0);
    }

    #[test]
    fn a_clock_that_runs_backwards_drops_nothing() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 10));
        ledger.sweep(UnixMillis(T0.0 - 3_600_000));
        assert_eq!(ledger.tracked_entries(), (1, 1));
        assert_eq!(ledger.total_used(&k), 10);
    }

    #[test]
    fn settled_spend_is_dropped_only_once_its_window_has_ended() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let r = ledger
            .reserve(&k, &txn(), 90, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 90));
        let window = Duration::from_secs(60);
        let inside = UnixMillis(after(T0, window).0 - 1);
        ledger.sweep(inside);
        assert_eq!(
            ledger.total_used(&k),
            90,
            "spend counts for its whole window"
        );
        assert!(matches!(
            ledger.reserve(&k, &tree(2), 20, OutageShare::CONNECTED, inside),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));
        // Once the window has ended, dropping the entry leaves what the next
        // reservation's roll would have left: nothing.
        let ended = after(T0, window);
        ledger.sweep(ended);
        assert_eq!(ledger.tracked_entries().0, 0);
        assert!(
            ledger
                .reserve(&k, &tree(2), 100, OutageShare::CONNECTED, ended)
                .is_ok()
        );
    }

    #[test]
    fn a_replaced_pods_spend_stops_counting_toward_its_identity_once_its_window_ends() {
        // NTG-SWARM-028: the identity's cap is shared by its pods. A pod that
        // settles spend and is then replaced never reserves again, so the
        // replacement must account for the old pod's elapsed window.
        let mut ledger = small_ledger();
        let identity = key("tenant-a", "usr_0000000000000001", None);
        let old_pod = pod_key(1);
        let new_pod = pod_key(2);
        let r = ledger
            .reserve(&old_pod, &txn(), 90, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 90));

        // Inside the old pod's window its spend still counts for the identity,
        // so the replacement is held to the 10 units left.
        let window = Duration::from_secs(60);
        let inside = UnixMillis(after(T0, window).0 - 1);
        assert_eq!(ledger.total_used(&identity), 90);
        assert!(matches!(
            ledger.reserve(&new_pod, &tree(2), 20, OutageShare::CONNECTED, inside),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));

        // Once that window has ended, the next reservation's own sweep drops
        // the old pod's entry, and the identity's whole cap is free again.
        let ended = after(T0, window);
        let r = ledger
            .reserve(&new_pod, &tree(3), 100, OutageShare::CONNECTED, ended)
            .unwrap();
        assert!(!ledger.identities.contains_key(&old_pod));
        assert_eq!(ledger.total_used(&identity), 100);
        assert!(ledger.settle(r, 100));
    }

    #[test]
    fn identity_cap_expires_all_sibling_windows_even_beyond_the_sweep_limit() {
        let mut ledger = small_ledger();
        let permanent = pod_key(99);
        ledger.set_policy(
            permanent.clone(),
            BudgetPolicy {
                window_secs: 0,
                ..ledger.default_policy
            },
        );
        let r = ledger
            .reserve(&permanent, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 10));
        for n in 0..=SWEEP_PER_RESERVE {
            let pod = pod_key(u64::try_from(n).unwrap());
            let r = ledger
                .reserve(&pod, &txn(), 1, OutageShare::CONNECTED, T0)
                .unwrap();
            assert!(ledger.settle(r, 1));
        }

        // One sweep cannot visit all the expired pods. The pod with no
        // expiry still consumes ten units of the shared cap.
        let ended = after(T0, Duration::from_secs(60));
        let identity = permanent.identity_scope();
        let r = ledger
            .reserve(&identity, &tree(2), 90, OutageShare::CONNECTED, ended)
            .unwrap();
        assert_eq!(ledger.total_used(&identity), 100);
        assert_eq!(ledger.total_used(&permanent), 10);
        assert!(ledger.settle(r, 90));
    }

    #[test]
    fn signed_pod_spend_expires_while_replay_protection_and_live_reservations_remain() {
        let signer =
            tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
                .unwrap();
        let mut ledger = small_ledger();
        ledger.set_authority_key(signer.public_key().clone());
        let old = pod_key(1);
        let reset = sign_window_reset_event(&signer, old.clone(), T0).unwrap();
        ledger.apply_signed_window_reset(&reset).unwrap();
        let r = ledger
            .reserve(&old, &txn(), 90, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 90));
        let live = ledger
            .reserve(&pod_key(3), &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();

        let ended = after(T0, Duration::from_secs(60));
        let r = ledger
            .reserve(&pod_key(2), &tree(2), 90, OutageShare::CONNECTED, ended)
            .unwrap();
        assert_eq!(ledger.total_used(&old), 0);
        assert_eq!(ledger.total_used(&old.identity_scope()), 100);
        assert!(ledger.settle(live, 10));
        assert!(ledger.settle(r, 90));
        ledger.sweep(after(ended, Duration::from_secs(60)));
        assert!(matches!(
            ledger.apply_signed_window_reset(&reset),
            Err(BudgetStateError::StaleOrReplayedEvent)
        ));
    }

    #[test]
    fn spend_recorded_at_or_after_now_and_never_expiring_spend_are_kept() {
        // A signed consume event may be recorded a little ahead of the local
        // clock; a roll at `now` keeps it, so it is not dropped.
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let ended = after(T0, Duration::from_secs(60));
        let mut entry = IdentityLedger::new(T0);
        entry.record_settled(ended, 5);
        ledger.identities.insert(k.clone(), entry);
        ledger.sweep(ended);
        assert_eq!(ledger.total_used(&k), 5);

        // A policy with no window never expires spend.
        let mut ledger = BudgetLedger::new(BudgetPolicy {
            unit_cap: 100,
            txn_call_cap: 10,
            window_secs: 0,
        });
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(r, 10));
        ledger.sweep(after(T0, Duration::from_secs(365 * 24 * 3600)));
        assert_eq!(ledger.total_used(&k), 10);
    }

    #[test]
    fn a_delayed_reset_cannot_rewind_a_recreated_identity_or_pod_window() {
        let signer =
            tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
                .unwrap();
        let identity = pod_key(1).identity_scope();
        let delayed = sign_window_reset_event(&signer, identity.clone(), T0).unwrap();
        let current = after(T0, Duration::from_secs(60));
        for key in [identity.clone(), pod_key(1)] {
            let mut ledger = small_ledger();
            ledger.set_authority_key(signer.public_key().clone());
            let old = ledger
                .reserve(&key, &txn(), 10, OutageShare::CONNECTED, T0)
                .unwrap();
            assert!(ledger.settle(old, 10));
            ledger.sweep(current);
            assert_eq!(ledger.tracked_entries().0, 0);

            let new = ledger
                .reserve(&key, &txn(), 90, OutageShare::CONNECTED, current)
                .unwrap();
            assert!(ledger.settle(new, 90));
            let result = ledger.apply_signed_window_reset(&delayed);
            if key.pod.is_some() {
                // A valid identity reset must skip a pod whose window is newer.
                result.unwrap();
            } else {
                assert_eq!(result, Err(BudgetStateError::StaleOrReplayedEvent));
            }
            let next = after(current, Duration::from_secs(1));
            assert!(matches!(
                ledger.reserve(&key, &txn(), 11, OutageShare::CONNECTED, next),
                Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
            ));
            // A first signed reset exactly at the current start remains valid.
            // It keeps the settlement and cannot be replayed.
            let matching = sign_window_reset_event(&signer, key, current).unwrap();
            ledger.apply_signed_window_reset(&matching).unwrap();
            assert_eq!(
                ledger.apply_signed_window_reset(&matching),
                Err(BudgetStateError::StaleOrReplayedEvent)
            );
            assert_eq!(ledger.total_used(&identity), 90);
        }
    }

    #[test]
    fn a_signed_reset_watermark_is_never_dropped_and_still_refuses_its_replay() {
        let signer =
            tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
                .unwrap();
        let mut ledger = small_ledger();
        ledger.set_authority_key(signer.public_key().clone());
        let k = key("tenant-a", "usr_0000000000000001", None);
        let reset = sign_window_reset_event(&signer, k.clone(), T0).unwrap();
        ledger.apply_signed_window_reset(&reset).unwrap();
        ledger.sweep(after(T0, TREE_CALLS_RETENTION.saturating_mul(4)));
        assert_eq!(ledger.tracked_entries().0, 1);
        assert!(matches!(
            ledger.apply_signed_window_reset(&reset),
            Err(BudgetStateError::StaleOrReplayedEvent)
        ));
    }

    #[test]
    fn an_identity_scoped_reset_leaves_its_replaced_pods_sweepable() {
        let signer =
            tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
                .unwrap();
        let mut ledger = small_ledger();
        ledger.set_authority_key(signer.public_key().clone());
        let identity = key("tenant-a", "usr_0000000000000001", None);
        let reset = sign_window_reset_event(&signer, identity.clone(), T0).unwrap();
        ledger.apply_signed_window_reset(&reset).unwrap();

        // Pods that are replaced after the reset settle spend and then go away.
        let at = after(T0, Duration::from_secs(1));
        for n in 0_u64..8 {
            let pod = pod_key(n);
            let r = ledger
                .reserve(&pod, &txn(), 1, OutageShare::CONNECTED, at)
                .unwrap();
            assert!(ledger.settle(r, 1));
        }
        // A second identity-scoped reset cascades to every pod ledger.
        let later =
            sign_window_reset_event(&signer, identity.clone(), after(T0, Duration::from_secs(2)))
                .unwrap();
        ledger.apply_signed_window_reset(&later).unwrap();
        assert_eq!(ledger.tracked_entries().0, 9);

        // Once their windows have ended the pod entries bear on no decision, and
        // only the identity's own watermark remains, still refusing its replay.
        ledger.sweep(after(T0, TREE_CALLS_RETENTION.saturating_mul(4)));
        assert_eq!(ledger.tracked_entries().0, 1);
        assert!(ledger.identities.contains_key(&identity));
        assert!(matches!(
            ledger.apply_signed_window_reset(&later),
            Err(BudgetStateError::StaleOrReplayedEvent)
        ));
    }

    /// Every call from a new pod in a new tree, as when pods are replaced: the
    /// maps stay bounded by what is still in use, with no explicit sweep.
    #[test]
    fn replaced_pods_and_ended_trees_do_not_grow_the_ledger() {
        let mut ledger = BudgetLedger::new(BudgetPolicy {
            unit_cap: u64::MAX / 4,
            txn_call_cap: 10,
            window_secs: 60,
        });
        let step = Duration::from_secs(61);
        let mut now = T0;
        let mut peak = (0, 0);
        for n in 0..5_000_u64 {
            let r = ledger
                .reserve(&pod_key(n), &tree(n), 1, OutageShare::CONNECTED, now)
                .unwrap();
            assert!(ledger.settle(r, 1));
            let (identities, trees) = ledger.tracked_entries();
            peak = (peak.0.max(identities), peak.1.max(trees));
            now = after(now, step);
        }
        // An identity entry lives one window (a call apart here); a tree count
        // lives TREE_CALLS_RETENTION, which spans `alive` calls. The sweep
        // visits each entry once every `len / SWEEP_PER_RESERVE` calls, so at
        // most that many expired entries wait: len <= alive * k / (k - 1).
        let alive = usize::try_from(TREE_CALLS_RETENTION.as_secs() / step.as_secs()).unwrap() + 2;
        let bound = alive * SWEEP_PER_RESERVE / (SWEEP_PER_RESERVE - 1) + SWEEP_PER_RESERVE;
        assert!(peak.0 <= 4, "identity entries peaked at {}", peak.0);
        assert!(
            peak.1 <= bound,
            "tree counts peaked at {}, expected at most {bound}",
            peak.1
        );
    }

    #[test]
    fn reordered_signed_consume_window_recovers_after_snapshot_and_normalizes_legacy_entries() {
        let node_signer =
            tatarus_crypto::SigningKey::generate(tatarus_crypto::SignatureAlgorithm::Ed25519)
                .unwrap();
        let policy = BudgetPolicy {
            unit_cap: u64::MAX / 4,
            txn_call_cap: 100,
            window_secs: 3600,
        };
        let mut ledger = BudgetLedger::new(policy);
        ledger.enroll_node(node_signer.public_key().clone());
        let k = key("tenant-a", "usr_0000000000000001", None);

        // Fill the 8,192-entry window with timestamps T0 + 200ms .. T0 + 8391ms.
        for offset in 0..i64::try_from(MAX_SEEN_CONSUME_EVENTS_PER_NODE).unwrap() {
            let mut id = [0_u8; 16];
            id.get_mut(..8)
                .unwrap()
                .copy_from_slice(&offset.to_be_bytes());
            let ts = UnixMillis(T0.0.saturating_add(200).saturating_add(offset));
            let ev = sign_consume_event_with_id(&node_signer, k.clone(), 1, ts, id).unwrap();
            ledger.apply_signed_consume(&ev).unwrap();
        }
        // Apply a delayed out-of-order consume event older than every entry currently in `seen`.
        let delayed_ts = UnixMillis(T0.0.saturating_add(150));
        let delayed =
            sign_consume_event_with_id(&node_signer, k.clone(), 1, delayed_ts, [0xAA; 16]).unwrap();
        ledger.apply_signed_consume(&delayed).unwrap();

        let mut snap = ledger.snapshot();
        let mut restored = BudgetLedger::new(policy);
        restored.enroll_node(node_signer.public_key().clone());
        restored.restore(snap).unwrap();
        // Both the delayed event and any earlier timestamp remain rejected as replays.
        assert!(matches!(
            restored.apply_signed_consume(&delayed),
            Err(BudgetStateError::StaleOrReplayedEvent)
        ));

        // Legacy snapshots that recorded an older entry below `evicted_before` must also
        // normalize and recover cleanly rather than failing restoration.
        snap = restored.snapshot();
        let (_, win) = snap.consume_windows.first_mut().unwrap();
        win.seen.pop_first();
        win.evicted_before = Some(UnixMillis(T0.0.saturating_add(250)));
        win.seen.insert((delayed_ts, sha256(b"legacy")));
        let mut normalized = BudgetLedger::new(policy);
        normalized.restore(snap).unwrap();
        let norm_win = normalized
            .node_consume_windows
            .get(&node_signer.public_key().key_id())
            .unwrap();
        assert!(
            norm_win
                .seen
                .first()
                .is_none_or(|(ts, _)| *ts > UnixMillis(T0.0.saturating_add(250)))
        );
    }

    #[test]
    fn mutation_seq_advances_only_on_persisted_state_changes() {
        let mut ledger = BudgetLedger::new(BudgetPolicy {
            unit_cap: 100,
            txn_call_cap: 1,
            window_secs: 60,
        });
        let primary = key("tenant-a", "usr_0000000000000001", None);
        let other_tree = Txn::parse("del-00000000-0000-4000-8000-000000000402").unwrap();
        let third_tree = Txn::parse("del-00000000-0000-4000-8000-000000000403").unwrap();
        assert_eq!(ledger.mutation_seq(), 0);

        let r1 = ledger
            .reserve(&primary, &txn(), 100, OutageShare::CONNECTED, T0)
            .unwrap();
        let after_reserve = ledger.mutation_seq();
        assert_ne!(after_reserve, 0);

        // Refused zero-unit settlement on a non-zero reservation changes nothing.
        assert!(!ledger.settle(r1, 0));
        assert_eq!(ledger.mutation_seq(), after_reserve);

        assert!(ledger.settle(r1, 100));
        let after_settle = ledger.mutation_seq();
        assert_ne!(after_settle, after_reserve);

        // Tree call cap exhausted with no expired entries (only round-robin cursors move).
        assert!(matches!(
            ledger.reserve(&primary, &txn(), 10, OutageShare::CONNECTED, T0),
            Err(BudgetDenyReason::TxnCallCapExhausted { .. })
        ));
        assert_eq!(ledger.mutation_seq(), after_settle);

        // Identity unit cap exhausted within the same window changes no persisted state.
        assert!(matches!(
            ledger.reserve(&primary, &other_tree, 10, OutageShare::CONNECTED, T0),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));
        assert_eq!(ledger.mutation_seq(), after_settle);

        // Once the window elapses, rolling the window mutates persisted state even on denial.
        let after_window = T0.plus(Duration::from_secs(61));
        assert!(matches!(
            ledger.reserve(
                &primary,
                &other_tree,
                200,
                OutageShare::CONNECTED,
                after_window
            ),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));
        let after_roll = ledger.mutation_seq();
        assert_ne!(after_roll, after_settle);

        // Reserve and release on a fresh tree? Release prunes a 0-call tree, so settle a 0-unit
        // call on `third_tree` and advance past TREE_CALLS_RETENTION so `sweep_some` evicts
        // `txn()` even while `third_tree` is denied on `TxnCallCapExhausted`.
        let r2 = ledger
            .reserve(
                &primary,
                &third_tree,
                0,
                OutageShare::CONNECTED,
                after_window,
            )
            .unwrap();
        assert!(ledger.settle(r2, 0));
        let before_evicting_denial = ledger.mutation_seq();
        let after_retention = T0.plus(TREE_CALLS_RETENTION).plus(Duration::from_secs(1));
        assert!(matches!(
            ledger.reserve(
                &primary,
                &third_tree,
                10,
                OutageShare::CONNECTED,
                after_retention
            ),
            Err(BudgetDenyReason::TxnCallCapExhausted { .. })
        ));
        assert_ne!(ledger.mutation_seq(), before_evicting_denial);
    }
}
