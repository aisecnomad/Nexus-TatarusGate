//! Identity-keyed, multi-tenant budgets with reservation/settlement through random,
//! owner-bound reservation handles, streaming budget cut, Valkey outage per-node cap
//! shares, and asymmetric state signing authority (`RMP-053`, `LIFE-147`, `LIFE-199`,
//! `MED-166`, `MED-167`, `DEP-031`, `DEP-154`, `DEP-246`, `KEY-101`, `KEY-102`,
//! `KEY-106`, `KEY-114`, `THR-176`, `TG-AUD-094`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyId, PodUid, Reason, Sha256Digest, Subject, Txn, UnixMillis};
use tatarus_crypto::random::random_array;
use tatarus_crypto::{PublicKey, RandomError, SignError, Signer, frame_fields, sha256};
use tatarus_pep::Reservation;
use thiserror::Error;

use crate::engine::RecordedOutcome;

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
    /// Total active nodes sharing the global cap. `0` means this node does not know the
    /// cluster size: while `valkey_down`, [`BudgetLedger::reserve`] refuses every
    /// reservation as [`BudgetDenyReason::ClusterSizeUnknown`], and the share is `0`
    /// (see [`Self::effective_cap`]). Ignored while connected.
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
    ///
    /// While `valkey_down`, an unknown cluster size (`cluster_nodes == 0`) gives a share
    /// of `0`. A size that is not known cannot be shared safely: every node that took the
    /// whole cap, as one that counted itself the only node would, could spend it again,
    /// so `N` such nodes together could spend `N` times the cap. Refusing until the size
    /// is known fails closed. [`BudgetLedger::reserve`] refuses such a reservation as
    /// [`BudgetDenyReason::ClusterSizeUnknown`] before it asks for any share; this share
    /// of `0` stays as a second line, and is what cuts a stream metered on such a node.
    /// Connected mode returns `global_cap` whatever the size.
    #[must_use]
    pub const fn effective_cap(self, global_cap: u64) -> u64 {
        if !self.valkey_down {
            return global_cap;
        }
        // `checked_div` is `None` exactly when `cluster_nodes == 0`.
        match global_cap.checked_div(self.cluster_nodes) {
            Some(share) => share,
            None => 0,
        }
    }
}

/// Reason a budget reservation was refused.
///
/// A spent budget or call cap is a limit: HTTP `429` + `Retry-After` (`LIFE-199`). A
/// reservation handle that could not be minted (`TG-AUD-094`), or a cluster size that is
/// not known while Valkey is down (`DEP-154`), is an outage: HTTP `503` + `Retry-After`.
/// [`Self::reason`] gives the caller-facing [`Reason`] for each, and
/// [`Self::recorded_outcome`] the [`RecordedOutcome`] of its audit record.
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
    /// No unpredictable reservation handle could be minted (`TG-AUD-094`): the random
    /// source failed, or every one of the bounded draws was zero or a live handle, which a
    /// working source does not produce. The budget checks had passed; nothing was
    /// reserved and nothing was counted. Reported as [`Reason::DependencyUnavailable`]
    /// (HTTP `503`, retry after one second), never as a spent budget: the caller did
    /// nothing to cause it and a retry may succeed, while a refusal would tell it not to
    /// retry and a `429` would blame its budget.
    HandleUnavailable,
    /// Valkey is down and this node does not know the cluster size
    /// ([`OutageShare::cluster_nodes`] is `0`), so it cannot work out its share of any cap
    /// (`DEP-154`). Checked before every limit; nothing was reserved and nothing was
    /// counted. Reported as [`Reason::DependencyUnavailable`] (HTTP `503`, retry after one
    /// second), never as a spent budget or call cap: the caller spent nothing, the share
    /// of the limit is what is not known, and the refusal lifts as soon as the node knows
    /// the size or Valkey is back.
    ClusterSizeUnknown,
}

impl BudgetDenyReason {
    /// The caller-facing [`Reason`]: [`Reason::BudgetExhausted`],
    /// [`Reason::CallBudgetExhausted`] or, for a handle that could not be minted or an
    /// unknown cluster size, [`Reason::DependencyUnavailable`].
    #[must_use]
    pub const fn reason(self) -> Reason {
        match self {
            Self::IdentityBudgetExhausted { .. } => Reason::BudgetExhausted,
            Self::TxnCallCapExhausted { .. } => Reason::CallBudgetExhausted,
            Self::HandleUnavailable => Reason::DependencyUnavailable,
            Self::ClusterSizeUnknown => Reason::DependencyUnavailable,
        }
    }

    /// The [`RecordedOutcome`] of the Engine's audit record for this refusal:
    /// [`RecordedOutcome::BudgetExhausted`] for a spent budget or call cap, and
    /// [`RecordedOutcome::Outage`] for a handle that could not be minted or an unknown
    /// cluster size, the refusals that are outages and not limits.
    #[must_use]
    pub const fn recorded_outcome(self) -> RecordedOutcome {
        match self {
            Self::IdentityBudgetExhausted { .. } | Self::TxnCallCapExhausted { .. } => {
                RecordedOutcome::BudgetExhausted
            }
            Self::HandleUnavailable => RecordedOutcome::Outage,
            Self::ClusterSizeUnknown => RecordedOutcome::Outage,
        }
    }

    /// HTTP status code of [`Self::reason`]: `429` for a spent budget or call cap
    /// (`LIFE-199`), `503` for a handle that could not be minted (`TG-AUD-094`) or an
    /// unknown cluster size (`DEP-154`).
    #[must_use]
    pub const fn http_status(self) -> u16 {
        self.reason().http_status()
    }

    /// Non-zero `Retry-After` seconds (`LIFE-199`); one second for a handle that could
    /// not be minted or an unknown cluster size, as for any other dependency outage of
    /// the Engine.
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
            Self::HandleUnavailable => 1,
            Self::ClusterSizeUnknown => 1,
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

#[derive(Debug, Clone)]
struct IdentityLedger {
    /// Settled units: always the sum of `consumed`.
    settled_units: u64,
    reserved_units: u64,
    /// Live reservations on this key, including zero-unit ones that add nothing to
    /// `reserved_units`: a key with any live reservation is never pruned.
    live_reservations: u64,
    window_start: UnixMillis,
    last_reset_at: Option<UnixMillis>,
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
}

#[derive(Debug, Clone)]
struct ActiveReservation {
    /// The owner: only a caller that states this key may use the handle (`TG-AUD-094`).
    key: BudgetKey,
    txn_key: (String, String),
    reserved_units: u64,
    reserved_at: UnixMillis,
}

/// Most handles one reservation draws before it is refused (`TG-AUD-094`). A draw is
/// rejected only when it is zero or equal to a live handle, which for 64 random bits and
/// any realistic number of live reservations does not happen twice in a row; a source
/// that keeps producing them is not random, and the reservation fails closed.
const MAX_HANDLE_DRAWS: u32 = 4;

/// Draws a reservation handle from `draw`: 64 random bits, never zero and never equal to
/// a handle in `live` (`TG-AUD-094`).
///
/// Returns `None`, and the reservation is refused, at the first failed draw, because there
/// is no weaker source to fall back to, or after [`MAX_HANDLE_DRAWS`] draws that were all
/// rejected.
fn draw_handle<D>(live: &BTreeMap<u64, ActiveReservation>, mut draw: D) -> Option<u64>
where
    D: FnMut() -> Result<[u8; 8], RandomError>,
{
    for _ in 0..MAX_HANDLE_DRAWS {
        let handle = u64::from_be_bytes(draw().ok()?);
        if handle != 0 && !live.contains_key(&handle) {
            return Some(handle);
        }
    }
    None
}

#[derive(Debug, Default)]
struct NodeConsumeWindow {
    seen: BTreeSet<(UnixMillis, Sha256Digest)>,
    evicted_before: Option<UnixMillis>,
}

/// Multi-tenant, identity-keyed budget ledger (`RMP-053`, `DEP-031`, `DEP-154`,
/// `DEP-246`, `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`, `KEY-101..114`).
///
/// # Reservation handles (`TG-AUD-094`)
///
/// This ledger uses `tatarus_pep::Reservation` and meets the same contract that type sets
/// for its adapters. It is not the gate 3 admission adapter, whose handles are its own. A
/// [`Reservation`] it mints is 64 bits from the random source ([`random_array`]), never
/// zero and never equal to a live handle, so a handle cannot be guessed from another one. A handle is
/// bound to its owner, the [`BudgetKey`] it was reserved under: [`Self::release`],
/// [`Self::settle`], [`Self::check_stream_usage`] and [`Self::reserved_units`] take the
/// owner from the caller and act only when it is that key. A handle presented with any
/// other key is answered exactly as one that was never minted, and changes nothing.
///
/// The owner is the whole key, pod included: the reservation's units are held on that
/// key's ledger entry and under that key's policy, and a pod replica is its own workload
/// instance (`IDN-039`). A sibling replica or the pod-agnostic identity scope that could
/// release a pod's reservation could free units that pod's call still holds and leave
/// that call's settlement to find no reservation.
#[derive(Debug)]
pub struct BudgetLedger {
    default_policy: BudgetPolicy,
    overrides: BTreeMap<BudgetKey, BudgetPolicy>,
    identities: BTreeMap<BudgetKey, IdentityLedger>,
    txn_calls: BTreeMap<(String, String), u64>,
    /// Live reservations by handle. Handles are random, see [`draw_handle`].
    reservations: BTreeMap<u64, ActiveReservation>,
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
            authority_key: None,
            enrolled_nodes: BTreeMap::new(),
            revoked_nodes: BTreeSet::new(),
            node_consume_windows: BTreeMap::new(),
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
    /// and no applied reset whose watermark must keep rejecting stale events.
    fn prune_if_idle(&mut self, key: &BudgetKey) {
        if self.identities.get(key).is_some_and(|l| {
            l.settled_units == 0
                && l.reserved_units == 0
                && l.live_reservations == 0
                && l.last_reset_at.is_none()
        }) {
            self.identities.remove(key);
        }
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

    /// Units still held by a live `reservation` that `owner` holds (`TG-AUD-094`).
    ///
    /// `None` once it was settled or released, for a handle that was never minted, and for
    /// a live handle presented with a key other than the one it was reserved under: the
    /// three cases are not told apart.
    #[must_use]
    pub fn reserved_units(&self, owner: &BudgetKey, reservation: Reservation) -> Option<u64> {
        self.owned(owner, reservation)
            .map(|active| active.reserved_units)
    }

    /// The live reservation behind `reservation` if `owner` is the key it was reserved
    /// under, and `None` otherwise, an unknown handle and another owner's alike
    /// (`TG-AUD-094`). Every caller-facing use of a handle goes through this.
    fn owned(&self, owner: &BudgetKey, reservation: Reservation) -> Option<&ActiveReservation> {
        self.reservations
            .get(&reservation.0)
            .filter(|active| active.key == *owner)
    }

    /// Whether `reservation` is live, whoever owns it. Only for the Engine's own record of
    /// which operations are open, so that a refused call for another owner cannot drop the
    /// owner's record; never offered to a caller, to whom it would tell that a handle it
    /// does not own exists.
    pub(crate) fn is_live(&self, reservation: Reservation) -> bool {
        self.reservations.contains_key(&reservation.0)
    }

    /// Calls counted so far for `(tenant_id, txn)`.
    #[must_use]
    pub fn txn_call_count(&self, tenant_id: &str, txn: &Txn) -> u64 {
        self.txn_calls
            .get(&(tenant_id.to_owned(), txn.as_str().to_owned()))
            .copied()
            .unwrap_or(0)
    }

    /// Reserves `estimated_units` and 1 delegation-tree call (`RMP-053`, `DEP-246`, `DEP-154`).
    ///
    /// The returned handle is random and owned by `key` (`TG-AUD-094`, see the type's
    /// documentation): settle or release it with that same key.
    ///
    /// # Errors
    /// Returns [`BudgetDenyReason::ClusterSizeUnknown`] (HTTP `503`) while `outage` is
    /// degraded with an unknown cluster size, before any limit is checked (`DEP-154`).
    /// Returns [`BudgetDenyReason::IdentityBudgetExhausted`] or
    /// [`BudgetDenyReason::TxnCallCapExhausted`] (HTTP `429` + `Retry-After`, `LIFE-199`)
    /// if the identity's effective budget or the tree's call cap would be exceeded.
    /// Returns [`BudgetDenyReason::HandleUnavailable`] (HTTP `503`) if no handle could be
    /// minted (`TG-AUD-094`). A refused reservation changes nothing.
    pub fn reserve(
        &mut self,
        key: &BudgetKey,
        txn: &Txn,
        estimated_units: u64,
        outage: OutageShare,
        now: UnixMillis,
    ) -> Result<Reservation, BudgetDenyReason> {
        self.reserve_with(key, txn, estimated_units, outage, now, random_array::<8>)
    }

    /// [`Self::reserve`], drawing the handle from `draw`. Production code passes only
    /// [`random_array`], through [`Self::reserve`]; the parameter lets this module's unit
    /// tests pin the refusals for a failed source, a zero draw and a live draw, which a
    /// working source never produces on demand.
    fn reserve_with<D>(
        &mut self,
        key: &BudgetKey,
        txn: &Txn,
        estimated_units: u64,
        outage: OutageShare,
        now: UnixMillis,
        draw: D,
    ) -> Result<Reservation, BudgetDenyReason>
    where
        D: FnMut() -> Result<[u8; 8], RandomError>,
    {
        // Every share below would be 0 and refuse, naming a limit the caller did not
        // spend; the node's missing view of the cluster is said instead (`DEP-154`).
        if outage.valkey_down && outage.cluster_nodes == 0 {
            return Err(BudgetDenyReason::ClusterSizeUnknown);
        }
        let policy = self.policy_for(key);
        let identity_policy = self.policy_for(&key.identity_scope());
        let eff_unit_cap = outage.effective_cap(policy.unit_cap);
        let eff_identity_cap = outage.effective_cap(identity_policy.unit_cap);
        let eff_call_cap =
            outage.effective_cap(policy.txn_call_cap.min(identity_policy.txn_call_cap));

        let txn_key = (key.tenant_id.clone(), txn.as_str().to_owned());
        let current_calls = self.txn_calls.get(&txn_key).copied().unwrap_or(0);
        if current_calls.saturating_add(1) > eff_call_cap {
            return Err(BudgetDenyReason::TxnCallCapExhausted {
                retry_after_secs: policy.window_secs.max(1),
            });
        }

        let agg_before = self.aggregate_identity_used(&key.tenant_id, &key.subject);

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

        // The handle is drawn before anything is recorded, so a refusal changes nothing.
        let Some(id) = draw_handle(&self.reservations, draw) else {
            return Err(BudgetDenyReason::HandleUnavailable);
        };

        let ledger = self
            .identities
            .entry(key.clone())
            .or_insert_with(|| IdentityLedger::new(now));
        ledger.reserved_units = ledger.reserved_units.saturating_add(estimated_units);
        ledger.live_reservations = ledger.live_reservations.saturating_add(1);
        self.txn_calls
            .insert(txn_key.clone(), current_calls.saturating_add(1));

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

    /// Releases a reservation that `owner` holds after a rejected/unsent call (`LIFE-147`).
    /// Idempotent: releasing an already-released or already-settled handle is a safe no-op.
    ///
    /// Returns `false` and changes nothing for a handle that is not live, and for a live
    /// handle presented with a key other than the one it was reserved under
    /// (`TG-AUD-094`); the two are not told apart.
    pub fn release(&mut self, owner: &BudgetKey, reservation: Reservation) -> bool {
        if self.owned(owner, reservation).is_none() {
            return false;
        }
        let Some(active) = self.reservations.remove(&reservation.0) else {
            return false;
        };
        if let Some(ledger) = self.identities.get_mut(&active.key) {
            ledger.reserved_units = ledger.reserved_units.saturating_sub(active.reserved_units);
            ledger.live_reservations = ledger.live_reservations.saturating_sub(1);
        }
        self.prune_if_idle(&active.key);
        let remove_txn = if let Some(calls) = self.txn_calls.get_mut(&active.txn_key) {
            *calls = calls.saturating_sub(1);
            *calls == 0
        } else {
            false
        };
        if remove_txn {
            self.txn_calls.remove(&active.txn_key);
        }
        true
    }

    /// Settles exact usage at Gate 8 (`MED-167`), replacing the reservation that `owner`
    /// holds with the exact settled cost.
    ///
    /// Refuses zero-unit settlement on a non-zero reservation (`AG-AUD-013`; unsent
    /// calls must call [`Self::release`]). If `actual_units` exceeds the identity's
    /// configured cap (`F106-1`), the full spend is still debited fail-closed so
    /// subsequent calls are blocked, and `false` is returned to signal cap breach.
    ///
    /// Returns `false` and changes nothing for a handle that is not live, and for a live
    /// handle presented with a key other than the one it was reserved under
    /// (`TG-AUD-094`); the two are not told apart.
    pub fn settle(
        &mut self,
        owner: &BudgetKey,
        reservation: Reservation,
        actual_units: u64,
    ) -> bool {
        let Some(peek) = self.owned(owner, reservation) else {
            return false;
        };
        if peek.reserved_units > 0 && actual_units == 0 {
            return false;
        }
        let Some(active) = self.reservations.remove(&reservation.0) else {
            return false;
        };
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
        within_key_cap && within_identity_cap
    }

    /// Checks whether a live response stream's `cumulative_stream_units` crosses
    /// the remaining budget of `owner` (`MED-166`).
    ///
    /// A handle that is not live, and a live handle presented with a key other than the
    /// one it was reserved under (`TG-AUD-094`), both get
    /// [`StreamBudgetVerdict::Cut`] with `consumed: cumulative_stream_units` and `cap: 0`:
    /// a stream is never metered against another owner's budget.
    #[must_use]
    pub fn check_stream_usage(
        &self,
        owner: &BudgetKey,
        reservation: Reservation,
        cumulative_stream_units: u64,
        outage: OutageShare,
    ) -> StreamBudgetVerdict {
        let Some(active) = self.owned(owner, reservation) else {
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

        let ledger = self
            .identities
            .entry(event.key.clone())
            .or_insert_with(|| IdentityLedger::new(event.recorded_at));
        ledger.record_settled(event.recorded_at, event.delta_units);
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

        if let Some(existing) = self.identities.get(&event.key)
            && existing
                .last_reset_at
                .is_some_and(|prev| event.new_window_start.0 <= prev.0)
        {
            return Err(BudgetStateError::StaleOrReplayedEvent);
        }

        if event.key.pod.is_none() {
            for (k, pod_ledger) in &mut self.identities {
                if k.tenant_id == event.key.tenant_id
                    && k.subject == event.key.subject
                    && k.pod.is_some()
                    && pod_ledger
                        .last_reset_at
                        .is_none_or(|prev| prev.0 < event.new_window_start.0)
                {
                    pod_ledger.start_window(event.new_window_start);
                }
            }
        }

        self.identities
            .entry(event.key.clone())
            .or_insert_with(|| IdentityLedger::new(event.new_window_start))
            .start_window(event.new_window_start);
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
        assert!(ledger.release(&k, r));
        assert!(ledger.identities.is_empty());

        // Settled spend is real usage and stays.
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.settle(&k, r, 10));
        assert_eq!(ledger.identities.len(), 1);

        // An entry carrying a reset watermark is never pruned.
        let mut ledger = small_ledger();
        ledger.identities.insert(
            k.clone(),
            IdentityLedger {
                last_reset_at: Some(T0),
                ..IdentityLedger::new(T0)
            },
        );
        let r = ledger
            .reserve(&k, &txn(), 10, OutageShare::CONNECTED, T0)
            .unwrap();
        assert!(ledger.release(&k, r));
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
            assert!(ledger.release(&k, ten));
            // The zero-unit reservation still references the key, so the entry stays.
            assert_eq!(ledger.identities.len(), 1);
            assert_eq!(ledger.settle(&k, zero, actual), within_cap);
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

    /// A random source that hands out `draws` in order (`None` is a failed draw) and counts
    /// how often it was asked. Asking past the script is a test failure.
    fn scripted<'a>(
        draws: &'a [Option<u64>],
        asked: &'a std::cell::Cell<usize>,
    ) -> impl FnMut() -> Result<[u8; 8], RandomError> + 'a {
        move || {
            let n = asked.get();
            asked.set(n.saturating_add(1));
            match draws.get(n) {
                Some(Some(handle)) => Ok(handle.to_be_bytes()),
                Some(None) => Err(RandomError),
                None => panic!("asked past the {} scripted draws", draws.len()),
            }
        }
    }

    /// What a refused reservation must leave as it was.
    fn snapshot(ledger: &BudgetLedger) -> (u64, u64, usize, usize, Vec<u64>) {
        let k = key("tenant-a", "usr_0000000000000001", None);
        (
            ledger.total_used(&k),
            ledger.txn_call_count("tenant-a", &txn()),
            ledger.identities.len(),
            ledger.txn_calls.len(),
            ledger.reservations.keys().copied().collect(),
        )
    }

    #[test]
    fn a_failed_random_source_refuses_the_reservation_at_once_and_changes_nothing() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let asked = std::cell::Cell::new(0);
        let held = ledger
            .reserve_with(
                &k,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&[Some(7)], &asked),
            )
            .unwrap();
        assert_eq!(held, Reservation(7));
        let before = snapshot(&ledger);

        let asked = std::cell::Cell::new(0);
        assert_eq!(
            ledger.reserve_with(
                &k,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&[None, Some(9)], &asked)
            ),
            Err(BudgetDenyReason::HandleUnavailable)
        );
        // A failed source is not asked again: there is no weaker one to fall back to.
        assert_eq!(asked.get(), 1);
        assert_eq!(snapshot(&ledger), before);

        // A key with no ledger yet gets none.
        let other = key("tenant-b", "usr_0000000000000002", None);
        assert_eq!(
            ledger.reserve_with(
                &other,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&[None], &std::cell::Cell::new(0))
            ),
            Err(BudgetDenyReason::HandleUnavailable)
        );
        assert!(!ledger.identities.contains_key(&other));
        assert_eq!(ledger.txn_call_count("tenant-b", &txn()), 0);
        assert_eq!(snapshot(&ledger), before);
        assert_eq!(ledger.reserved_units(&k, held), Some(10));
    }

    #[test]
    fn zero_is_never_a_handle() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let asked = std::cell::Cell::new(0);
        assert_eq!(
            ledger.reserve_with(
                &k,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&[Some(0), Some(0), Some(5)], &asked)
            ),
            Ok(Reservation(5))
        );
        assert_eq!(asked.get(), 3);
        assert_eq!(ledger.reserved_units(&k, Reservation(0)), None);
        let before = snapshot(&ledger);

        // A source that only ever yields zero is refused after the bounded draws.
        let zeros = [Some(0); MAX_HANDLE_DRAWS as usize];
        let asked = std::cell::Cell::new(0);
        assert_eq!(
            ledger.reserve_with(
                &k,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&zeros, &asked)
            ),
            Err(BudgetDenyReason::HandleUnavailable)
        );
        assert_eq!(asked.get(), MAX_HANDLE_DRAWS as usize);
        assert_eq!(snapshot(&ledger), before);
    }

    #[test]
    fn a_draw_equal_to_a_live_handle_is_drawn_again_and_the_draws_are_bounded() {
        let mut ledger = small_ledger();
        let a = key("tenant-a", "usr_0000000000000001", None);
        let b = key("tenant-b", "usr_0000000000000002", None);
        let first = ledger
            .reserve_with(
                &a,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&[Some(7)], &std::cell::Cell::new(0)),
            )
            .unwrap();
        assert_eq!(first, Reservation(7));

        // `7` is live: it is drawn again, and `b` never gets `a`'s handle.
        let asked = std::cell::Cell::new(0);
        let second = ledger
            .reserve_with(
                &b,
                &txn(),
                20,
                OutageShare::CONNECTED,
                T0,
                scripted(&[Some(7), Some(9)], &asked),
            )
            .unwrap();
        assert_eq!(second, Reservation(9));
        assert_eq!(asked.get(), 2);
        assert_eq!(ledger.reserved_units(&a, first), Some(10));
        assert_eq!(ledger.reserved_units(&b, second), Some(20));
        assert_eq!(ledger.reserved_units(&b, first), None);
        let before = snapshot(&ledger);

        // A source that only ever yields live handles is refused after the bounded draws.
        let live = [Some(7), Some(9), Some(7), Some(9)];
        assert_eq!(live.len(), MAX_HANDLE_DRAWS as usize);
        let asked = std::cell::Cell::new(0);
        assert_eq!(
            ledger.reserve_with(
                &a,
                &txn(),
                10,
                OutageShare::CONNECTED,
                T0,
                scripted(&live, &asked)
            ),
            Err(BudgetDenyReason::HandleUnavailable)
        );
        assert_eq!(asked.get(), MAX_HANDLE_DRAWS as usize);
        assert_eq!(snapshot(&ledger), before);
        assert_eq!(ledger.reserved_units(&a, first), Some(10));
        assert_eq!(ledger.reserved_units(&b, second), Some(20));
    }

    #[test]
    fn a_budget_refusal_draws_no_handle() {
        let mut ledger = small_ledger();
        let k = key("tenant-a", "usr_0000000000000001", None);
        let asked = std::cell::Cell::new(0);
        assert!(matches!(
            ledger.reserve_with(
                &k,
                &txn(),
                101,
                OutageShare::CONNECTED,
                T0,
                scripted(&[], &asked)
            ),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));
        assert_eq!(asked.get(), 0);
        let degraded_unknown_size = OutageShare {
            valkey_down: true,
            cluster_nodes: 0,
        };
        assert_eq!(
            ledger.reserve_with(
                &k,
                &txn(),
                1,
                degraded_unknown_size,
                T0,
                scripted(&[], &asked)
            ),
            Err(BudgetDenyReason::ClusterSizeUnknown)
        );
        assert_eq!(asked.get(), 0);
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
}
