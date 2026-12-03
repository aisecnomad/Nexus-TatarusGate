//! Delegation tree (`txn`) records, held by the Token Service in PostgreSQL
//! (spec: *Delegation*, "txn record").
//!
//! The tree, not the token, carries the long-lived state: expiry, the target
//! set fixed at the root, the hop and call budgets, the renewal window and
//! pending approvals. Taint is also keyed to the tree but lives in the
//! taint watermark, not here, and never in a token.

use std::collections::BTreeMap;
use std::fmt;

use thiserror::Error;

use crate::claims::{MAX_HOPS, is_https_audience, is_opaque_text};
use crate::scope::Scope;

/// Default tree lifetime: 15 minutes.
pub const DEFAULT_TXN_LIFETIME_SECS: u64 = 15 * 60;
/// Maximum tree lifetime: 8 hours.
pub const MAX_TXN_LIFETIME_SECS: u64 = 8 * 60 * 60;
/// Default hop budget at the root.
pub const DEFAULT_HOPS: u8 = 2;
/// Default call budget per tree (`callsPerTxn`).
pub const DEFAULT_CALLS_PER_TXN: u32 = 200;
/// Default-mode renewal window: an enforcement point's word for the actor is
/// accepted for at most 15 minutes after the root or the last agent-proven
/// exchange.
pub const RENEWAL_WINDOW_SECS: u64 = 15 * 60;
/// At most three approvals pending per tree.
pub const MAX_PENDING_APPROVALS: u8 = 3;
/// Denied approvals after which the tree is suspended ("repeated denials
/// suspend tree"). The specification does not fix the number; three is this
/// crate's choice and is recorded as an open question.
pub const SUSPEND_AFTER_DENIALS: u8 = 3;
/// Default taint window for `single_user` and `shared_mutable` workloads.
pub const DEFAULT_TAINT_WINDOW_SECS: u64 = 15 * 60;

/// A delegation tree id: `del-` followed by a lowercase hyphenated UUID.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct TxnId(String);

impl TxnId {
    /// Parses the canonical form; uppercase hex and other spellings are
    /// refused so a tree has one id.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        let uuid = text.strip_prefix("del-")?;
        let groups: Vec<&str> = uuid.split('-').collect();
        let lengths: Vec<usize> = groups.iter().map(|g| g.len()).collect();
        let ok = lengths == [8, 4, 4, 4, 12]
            && groups
                .iter()
                .all(|g| g.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
        ok.then(|| Self(text.to_owned()))
    }

    /// Builds a version-4 id from 16 random bytes supplied by the caller.
    #[must_use]
    pub fn from_random(mut bytes: [u8; 16]) -> Self {
        if let Some(b) = bytes.get_mut(6) {
            *b = (*b & 0x0f) | 0x40;
        }
        if let Some(b) = bytes.get_mut(8) {
            *b = (*b & 0x3f) | 0x80;
        }
        let h: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let part = |a: usize, b: usize| h.get(a..b).unwrap_or_default();
        Self(format!(
            "del-{}-{}-{}-{}-{}",
            part(0, 8),
            part(8, 12),
            part(12, 16),
            part(16, 20),
            part(20, 32)
        ))
    }

    /// The id text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for TxnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl fmt::Display for TxnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// How an agent workload's state is shared between users and requests
/// (spec: *Delegation*, `stateIsolation`). Mandatory in the Registry and
/// signed by two reviewers; missing or unknown values mean the most
/// dangerous case, [`StateIsolation::SharedMutable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StateIsolation {
    /// One pod per tree.
    PerTxnPod,
    /// One user per instance; taint window on (sub, pod_uid).
    SingleUser,
    /// No state between requests.
    PerRequest,
    /// State shared across users on a replica; taint window on the replica.
    SharedMutable,
}

impl StateIsolation {
    /// Reads a Registry value; anything but the four known values (including
    /// absence) fails closed to `shared_mutable`.
    #[must_use]
    pub fn from_registry(value: Option<&str>) -> Self {
        match value {
            Some("per_txn_pod") => Self::PerTxnPod,
            Some("single_user") => Self::SingleUser,
            Some("per_request") => Self::PerRequest,
            _ => Self::SharedMutable,
        }
    }

    /// Registry spelling.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PerTxnPod => "per_txn_pod",
            Self::SingleUser => "single_user",
            Self::PerRequest => "per_request",
            Self::SharedMutable => "shared_mutable",
        }
    }

    /// Whether a taint window applies (trees reaching the instance inside the
    /// window inherit `untrusted_content`).
    #[must_use]
    pub fn has_taint_window(self) -> bool {
        matches!(self, Self::SingleUser | Self::SharedMutable)
    }

    /// High-impact routes refuse a `shared_mutable` agent serving more than
    /// one user.
    #[must_use]
    pub fn allowed_on_high_impact_route(self, users_served: usize) -> bool {
        !(self == Self::SharedMutable && users_served > 1)
    }
}

/// The taint window an instance gets: an entry may lengthen the 15-minute
/// default but never shorten it (the Engine applies the maximum).
#[must_use]
pub fn effective_taint_window(entry_secs: Option<u64>) -> u64 {
    entry_secs.map_or(DEFAULT_TAINT_WINDOW_SECS, |s| {
        s.max(DEFAULT_TAINT_WINDOW_SECS)
    })
}

/// Why a tree operation was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TxnError {
    /// Requested lifetime is zero or over 8 hours.
    #[error("tree lifetime out of range")]
    LifetimeOutOfRange,
    /// The user session has already ended.
    #[error("session expired")]
    SessionExpired,
    /// Empty target set or a target that is not an HTTPS audience.
    #[error("invalid target set")]
    InvalidTargets,
    /// Hop budget above the ceiling of three.
    #[error("hop budget above ceiling")]
    HopsAboveCeiling,
    /// Zero call budget, or a missing/invalid subject.
    #[error("invalid tree parameters")]
    InvalidParameters,
    /// An attempt to add a target or widen a target's scope.
    #[error("target set may only shrink")]
    TargetsWiden,
    /// `callsPerTxn` spent.
    #[error("call budget exhausted")]
    CallBudgetExhausted,
    /// Three approvals already pending.
    #[error("too many pending approvals")]
    TooManyPendingApprovals,
    /// The tree is suspended or expired.
    #[error("tree not live")]
    NotLive,
}

/// Parameters for opening a root.
#[derive(Debug, Clone)]
pub struct RootParams {
    /// New tree id.
    pub txn_id: TxnId,
    /// Opaque subject.
    pub sub: String,
    /// When the user session that started the tree ends; the tree never
    /// outlives it.
    pub session_expiry: u64,
    /// Requested lifetime; default 15 minutes, maximum 8 hours.
    pub lifetime_secs: Option<u64>,
    /// Targets and the scope ceiling for each, fixed at the root.
    pub targets: BTreeMap<String, Scope>,
    /// Hop budget; default 2, ceiling 3.
    pub hops: Option<u8>,
    /// Call budget; default 200.
    pub calls_per_txn: Option<u32>,
    /// State isolation of the root workload.
    pub state_isolation: StateIsolation,
}

/// A delegation tree record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TxnRecord {
    txn_id: TxnId,
    sub: String,
    session_expiry: u64,
    created_at: u64,
    expires_at: u64,
    targets: BTreeMap<String, Scope>,
    hop_ceiling: u8,
    calls_budget: u32,
    calls_used: u32,
    last_agent_proven_at: u64,
    pending_approvals: u8,
    denials: u8,
    suspended: bool,
    state_isolation: StateIsolation,
    linked_roots: Vec<TxnId>,
}

impl TxnRecord {
    /// Opens a root at `now`. The renewal window opens with it.
    ///
    /// # Errors
    /// [`TxnError`] for out-of-range parameters.
    pub fn open_root(params: RootParams, now: u64) -> Result<Self, TxnError> {
        let lifetime = params.lifetime_secs.unwrap_or(DEFAULT_TXN_LIFETIME_SECS);
        if lifetime == 0 || lifetime > MAX_TXN_LIFETIME_SECS {
            return Err(TxnError::LifetimeOutOfRange);
        }
        if params.session_expiry <= now {
            return Err(TxnError::SessionExpired);
        }
        if params.targets.is_empty() || !params.targets.keys().all(|t| is_https_audience(t)) {
            return Err(TxnError::InvalidTargets);
        }
        let hop_ceiling = params.hops.unwrap_or(DEFAULT_HOPS);
        if hop_ceiling > MAX_HOPS {
            return Err(TxnError::HopsAboveCeiling);
        }
        let calls_budget = params.calls_per_txn.unwrap_or(DEFAULT_CALLS_PER_TXN);
        if calls_budget == 0 || !is_opaque_text(&params.sub) || params.sub.contains('@') {
            return Err(TxnError::InvalidParameters);
        }
        Ok(Self {
            txn_id: params.txn_id,
            sub: params.sub,
            session_expiry: params.session_expiry,
            created_at: now,
            expires_at: now.saturating_add(lifetime).min(params.session_expiry),
            targets: params.targets,
            hop_ceiling,
            calls_budget,
            calls_used: 0,
            last_agent_proven_at: now,
            pending_approvals: 0,
            denials: 0,
            suspended: false,
            state_isolation: params.state_isolation,
            linked_roots: Vec::new(),
        })
    }

    /// Tree id.
    #[must_use]
    pub fn txn_id(&self) -> &TxnId {
        &self.txn_id
    }

    /// Subject.
    #[must_use]
    pub fn sub(&self) -> &str {
        &self.sub
    }

    /// When the tree was opened.
    #[must_use]
    pub fn created_at(&self) -> u64 {
        self.created_at
    }

    /// When the tree ends (never after the session).
    #[must_use]
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// When the user session ends.
    #[must_use]
    pub fn session_expiry(&self) -> u64 {
        self.session_expiry
    }

    /// Hop ceiling for the tree.
    #[must_use]
    pub fn hop_ceiling(&self) -> u8 {
        self.hop_ceiling
    }

    /// State isolation of the root workload.
    #[must_use]
    pub fn state_isolation(&self) -> StateIsolation {
        self.state_isolation
    }

    /// Scope ceiling recorded for `target`, if it is in the target set.
    #[must_use]
    pub fn target_scope(&self, target: &str) -> Option<&Scope> {
        self.targets.get(target)
    }

    /// Calls left in the budget.
    #[must_use]
    pub fn remaining_calls(&self) -> u32 {
        self.calls_budget.saturating_sub(self.calls_used)
    }

    /// Whether the tree is suspended.
    #[must_use]
    pub fn is_suspended(&self) -> bool {
        self.suspended
    }

    /// Roots linked to this tree.
    #[must_use]
    pub fn linked_roots(&self) -> &[TxnId] {
        &self.linked_roots
    }

    /// Whether tokens may still be minted in this tree at `now`.
    #[must_use]
    pub fn is_live(&self, now: u64) -> bool {
        !self.suspended && now < self.expires_at && now < self.session_expiry
    }

    /// Whether an enforcement point may still vouch for the actor (default
    /// mode) at `now`.
    #[must_use]
    pub fn renewal_window_open(&self, now: u64) -> bool {
        now < self
            .last_agent_proven_at
            .saturating_add(RENEWAL_WINDOW_SECS)
    }

    /// Reopens the renewal window after an agent-proven exchange.
    pub fn record_agent_proven_exchange(&mut self, now: u64) {
        self.last_agent_proven_at = self.last_agent_proven_at.max(now);
    }

    /// Consumes one call from the budget.
    ///
    /// # Errors
    /// [`TxnError::CallBudgetExhausted`].
    pub fn reserve_call(&mut self) -> Result<(), TxnError> {
        if self.calls_used >= self.calls_budget {
            return Err(TxnError::CallBudgetExhausted);
        }
        self.calls_used = self.calls_used.saturating_add(1);
        Ok(())
    }

    /// Replaces the target set with a narrower one: every new target must
    /// already be present with a scope that is a subset of the recorded one.
    ///
    /// # Errors
    /// [`TxnError::TargetsWiden`]; the record is unchanged.
    pub fn shrink_targets(&mut self, narrower: BTreeMap<String, Scope>) -> Result<(), TxnError> {
        let narrows = narrower.iter().all(|(target, scope)| {
            self.targets
                .get(target)
                .is_some_and(|old| scope.is_subset_of(old))
        });
        if !narrows {
            return Err(TxnError::TargetsWiden);
        }
        self.targets = narrower;
        Ok(())
    }

    /// Registers a pending approval.
    ///
    /// # Errors
    /// [`TxnError::NotLive`] when suspended, or
    /// [`TxnError::TooManyPendingApprovals`].
    pub fn add_pending_approval(&mut self) -> Result<(), TxnError> {
        if self.suspended {
            return Err(TxnError::NotLive);
        }
        if self.pending_approvals >= MAX_PENDING_APPROVALS {
            return Err(TxnError::TooManyPendingApprovals);
        }
        self.pending_approvals = self.pending_approvals.saturating_add(1);
        Ok(())
    }

    /// Resolves a pending approval; repeated denials suspend the tree.
    pub fn resolve_pending_approval(&mut self, denied: bool) {
        self.pending_approvals = self.pending_approvals.saturating_sub(1);
        if denied {
            self.denials = self.denials.saturating_add(1);
            if self.denials >= SUSPEND_AFTER_DENIALS {
                self.suspended = true;
            }
        }
    }

    /// Suspends the tree (kill, governance hold).
    pub fn suspend(&mut self) {
        self.suspended = true;
    }

    /// Links a workload-started root to this tree (exchange rule 10): it
    /// inherits taint and approver exclusions, and a kill of this tree reaches
    /// it.
    pub fn link_root(&mut self, root: TxnId) {
        if !self.linked_roots.contains(&root) {
            self.linked_roots.push(root);
        }
    }

    /// Pending approvals.
    #[must_use]
    pub fn pending_approvals(&self) -> u8 {
        self.pending_approvals
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn params() -> RootParams {
        let mut targets = BTreeMap::new();
        targets.insert(
            "https://payments.internal".to_owned(),
            Scope::parse("pay read").unwrap(),
        );
        RootParams {
            txn_id: TxnId::from_random([7; 16]),
            sub: "usr_1".to_owned(),
            session_expiry: 10_000,
            lifetime_secs: None,
            targets,
            hops: None,
            calls_per_txn: None,
            state_isolation: StateIsolation::PerTxnPod,
        }
    }

    #[test]
    fn txn_id_round_trip_and_spelling() {
        let id = TxnId::from_random([0xab; 16]);
        assert_eq!(TxnId::parse(id.as_str()), Some(id.clone()));
        assert!(id.as_str().starts_with("del-abababab-abab-4bab-abab-"));
        assert!(TxnId::parse(&id.as_str().to_uppercase()).is_none());
        assert!(TxnId::parse("del-1234").is_none());
        assert!(TxnId::parse("txn-00000000-0000-4000-8000-000000000000").is_none());
    }

    #[test]
    fn root_defaults_and_bounds() {
        let r = TxnRecord::open_root(params(), 1_000).unwrap();
        assert_eq!(r.expires_at(), 1_000 + DEFAULT_TXN_LIFETIME_SECS);
        assert_eq!(r.hop_ceiling(), DEFAULT_HOPS);
        assert_eq!(r.remaining_calls(), 200);

        let mut p = params();
        p.lifetime_secs = Some(MAX_TXN_LIFETIME_SECS + 1);
        assert_eq!(
            TxnRecord::open_root(p, 1_000),
            Err(TxnError::LifetimeOutOfRange)
        );
        let mut p = params();
        p.hops = Some(4);
        assert_eq!(
            TxnRecord::open_root(p, 1_000),
            Err(TxnError::HopsAboveCeiling)
        );
        let mut p = params();
        p.session_expiry = 1_500;
        assert_eq!(
            TxnRecord::open_root(p, 1_000).unwrap().expires_at(),
            1_500,
            "never outlives session"
        );
        let mut p = params();
        p.session_expiry = 1_000;
        assert_eq!(
            TxnRecord::open_root(p, 1_000),
            Err(TxnError::SessionExpired)
        );
        let mut p = params();
        p.targets
            .insert("http://plain".to_owned(), Scope::parse("x").unwrap());
        assert_eq!(
            TxnRecord::open_root(p, 1_000),
            Err(TxnError::InvalidTargets)
        );
    }

    #[test]
    fn targets_only_shrink() {
        let mut r = TxnRecord::open_root(params(), 0).unwrap();
        let mut wider = BTreeMap::new();
        wider.insert(
            "https://payments.internal".to_owned(),
            Scope::parse("pay read admin").unwrap(),
        );
        assert_eq!(r.shrink_targets(wider), Err(TxnError::TargetsWiden));
        let mut other = BTreeMap::new();
        other.insert(
            "https://other.internal".to_owned(),
            Scope::parse("read").unwrap(),
        );
        assert_eq!(r.shrink_targets(other), Err(TxnError::TargetsWiden));
        let mut narrower = BTreeMap::new();
        narrower.insert(
            "https://payments.internal".to_owned(),
            Scope::parse("read").unwrap(),
        );
        assert!(r.shrink_targets(narrower).is_ok());
        assert_eq!(
            r.target_scope("https://payments.internal")
                .unwrap()
                .to_claim(),
            "read"
        );
    }

    #[test]
    fn call_budget_and_approvals() {
        let mut p = params();
        p.calls_per_txn = Some(2);
        let mut r = TxnRecord::open_root(p, 0).unwrap();
        assert!(r.reserve_call().is_ok());
        assert!(r.reserve_call().is_ok());
        assert_eq!(r.reserve_call(), Err(TxnError::CallBudgetExhausted));

        for _ in 0..3 {
            r.add_pending_approval().unwrap();
        }
        assert_eq!(
            r.add_pending_approval(),
            Err(TxnError::TooManyPendingApprovals)
        );
        for _ in 0..3 {
            r.resolve_pending_approval(true);
        }
        assert!(r.is_suspended());
        assert!(!r.is_live(1));
    }

    #[test]
    fn renewal_window() {
        let mut r = TxnRecord::open_root(params(), 0).unwrap();
        assert!(r.renewal_window_open(RENEWAL_WINDOW_SECS - 1));
        assert!(!r.renewal_window_open(RENEWAL_WINDOW_SECS));
        r.record_agent_proven_exchange(600);
        assert!(r.renewal_window_open(RENEWAL_WINDOW_SECS + 599));
    }

    #[test]
    fn state_isolation_fails_closed() {
        assert_eq!(
            StateIsolation::from_registry(None),
            StateIsolation::SharedMutable
        );
        assert_eq!(
            StateIsolation::from_registry(Some("PER_TXN_POD")),
            StateIsolation::SharedMutable
        );
        assert_eq!(
            StateIsolation::from_registry(Some("per_request")),
            StateIsolation::PerRequest
        );
        assert!(!StateIsolation::SharedMutable.allowed_on_high_impact_route(2));
        assert!(StateIsolation::SharedMutable.allowed_on_high_impact_route(1));
        assert_eq!(effective_taint_window(Some(60)), DEFAULT_TAINT_WINDOW_SECS);
        assert_eq!(effective_taint_window(Some(3_600)), 3_600);
        assert_eq!(effective_taint_window(None), DEFAULT_TAINT_WINDOW_SECS);
    }
}
