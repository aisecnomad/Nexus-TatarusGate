//! Behaviour monitor: fixed-threshold anomaly detection on the Engine's decision
//! path (`THR-050`, `OBS-144`, `OBS-145`, roadmap Phase 3a "Behaviour detection
//! with fixed thresholds").
//!
//! The [`BehaviourMonitor`] owns one [`TreeCounters`] per delegation tree
//! ([`Txn`]) and runs [`tatarus_behaviour_detector::check`] against the active
//! [`Profile`] for every call that has passed Gate 4, Gate 5a, Gate 5b and the
//! Gate 5c budget reservation. It is restrict-only: it can turn an allow into a
//! deny and nothing else. Every threshold is a number in the profile, so two
//! engineers reading the profile agree on what it allows.
//!
//! Memory is bounded two ways:
//!
//! - at most [`MAX_TRACKED_TREES`] trees are kept; past the bound the least
//!   recently seen tree is evicted;
//! - a tree not seen for the idle duration (default [`DEFAULT_TREE_IDLE`], the
//!   longest a delegation tree may live) is evicted on the next access.
//!
//! Eviction can also forget recent history under load. The Engine restores
//! the count of open operations before enforcing concurrency. The 200-call tree cap
//! is also enforced by the [`crate::BudgetLedger`], so an evicted tree cannot buy
//! a fresh step budget by going quiet.

use std::collections::BTreeMap;
use std::time::Duration;

use tatarus_behaviour_detector::{
    AnomalyKind, BATCHED_READ_PROFILE, CallRecord, DEFAULT_PROFILE, Profile, ProfileError,
    TreeCounters, Verdict, check, complete,
};
use tatarus_core::{
    BackendName, Clock, ManualClock, Reason, Sha256Digest, SpiffeId, SpiffeIdError, ToolName,
    TrustDomain, Txn, UnixMillis,
};
use tatarus_registry::{ROUTE_MAX_CALLS_PER_WINDOW, RouteBehaviour};

/// The most delegation trees a [`BehaviourMonitor`] tracks at once.
pub const MAX_TRACKED_TREES: usize = 65_536;

/// How long a tree may go unseen before its counters are dropped: the longest
/// life of a delegation tree (8 hours, `txn` record maximum).
pub const DEFAULT_TREE_IDLE: Duration = Duration::from_secs(8 * 60 * 60);

/// The path segment under which a tree's identity is minted (`spiffe://<td>/txn/<txn>`).
const TREE_PATH: &str = "/txn/";

/// Why a [`BehaviourMonitor`] could not be built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BehaviourMonitorError {
    /// The profile failed [`Profile::validate`].
    #[error("behaviour profile refused: {0}")]
    Profile(#[from] ProfileError),
    /// The tracked-tree bound was zero, which would deny every call.
    #[error("tracked-tree bound must be >= 1")]
    ZeroTreeBound,
    /// The idle duration was zero, which would evict a tree before it is checked.
    #[error("tree idle duration must be > 0")]
    ZeroIdle,
}

/// One tracked tree: its counters and where it sits in the recency order.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct TrackedTree {
    counters: TreeCounters,
    last_seen: UnixMillis,
    seq: u64,
}

/// Per-tenant delegation-tree key (`(tenant_id, Txn)`).
type TreeKey = (String, Txn);

/// Per-tree behaviour counters bounded by count and by idle time.
#[derive(Debug)]
pub struct BehaviourMonitor {
    profile: Profile,
    // A caller-supplied profile is authoritative, even for a signed batch.
    use_registry_profile: bool,
    max_trees: usize,
    idle: Duration,
    next_seq: u64,
    trees: BTreeMap<TreeKey, TrackedTree>,
    /// Access order: the smallest key is the least recently seen tree.
    recency: BTreeMap<u64, TreeKey>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct BehaviourSnapshot {
    profile: Profile,
    use_registry_profile: bool,
    max_trees: usize,
    idle: Duration,
    next_seq: u64,
    trees: Vec<(TreeKey, TrackedTree)>,
}

impl BehaviourMonitor {
    pub(crate) fn snapshot(&self) -> BehaviourSnapshot {
        BehaviourSnapshot {
            profile: self.profile.clone(),
            use_registry_profile: self.use_registry_profile,
            max_trees: self.max_trees,
            idle: self.idle,
            next_seq: self.next_seq,
            trees: self
                .trees
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
        }
    }

    pub(crate) fn restore(
        &mut self,
        state: BehaviourSnapshot,
    ) -> Result<(), crate::AccountingError> {
        if self.profile != state.profile
            || self.use_registry_profile != state.use_registry_profile
            || self.max_trees != state.max_trees
            || self.idle != state.idle
        {
            return Err(crate::AccountingError::Configuration);
        }
        if state.trees.len() > self.max_trees {
            return Err(crate::AccountingError::Invalid);
        }
        let largest_limit = self
            .profile
            .max_calls_per_window
            .max(u64::from(ROUTE_MAX_CALLS_PER_WINDOW));
        let max_retain_window = usize::try_from(largest_limit)
            .unwrap_or(usize::MAX)
            .saturating_add(1);
        let max_window_timestamps = max_retain_window.max(64);
        let max_signatures = usize::try_from(
            self.profile
                .max_calls_per_tree
                .max(BATCHED_READ_PROFILE.max_calls_per_tree),
        )
        .unwrap_or(usize::MAX)
        .saturating_add(1);
        let trees = crate::accounting::unique_map(state.trees)?;
        for tracked in trees.values() {
            if !tracked.counters.is_consistent_for(
                max_retain_window,
                max_window_timestamps,
                max_signatures,
            ) {
                return Err(crate::AccountingError::Invalid);
            }
        }
        let recency =
            crate::accounting::unique_map(trees.iter().map(|(k, v)| (v.seq, k.clone())).collect())?;
        if recency.keys().any(|seq| *seq >= state.next_seq) {
            return Err(crate::AccountingError::Invalid);
        }
        self.trees = trees;
        self.recency = recency;
        self.next_seq = state.next_seq;
        Ok(())
    }
}

impl BehaviourMonitor {
    /// A monitor on [`DEFAULT_PROFILE`] with the default bounds. The default
    /// profile is known to validate (the detector crate tests it).
    #[must_use]
    pub const fn with_default_profile() -> Self {
        Self {
            profile: DEFAULT_PROFILE,
            use_registry_profile: true,
            max_trees: MAX_TRACKED_TREES,
            idle: DEFAULT_TREE_IDLE,
            next_seq: 0,
            trees: BTreeMap::new(),
            recency: BTreeMap::new(),
        }
    }

    /// A monitor on `profile` with the default bounds.
    ///
    /// Suppresses Registry `batched_reads` opt-ins in favour of the explicit
    /// `profile`. Use [`Self::with_default_profile`] or
    /// [`Self::with_default_profile_and_bounds`] to retain Registry opt-ins.
    ///
    /// # Errors
    /// Returns [`BehaviourMonitorError::Profile`] when `profile` fails [`Profile::validate`].
    pub fn new(profile: Profile) -> Result<Self, BehaviourMonitorError> {
        Self::with_bounds(profile, MAX_TRACKED_TREES, DEFAULT_TREE_IDLE)
    }

    /// A monitor on [`DEFAULT_PROFILE`] with custom bounds, retaining signed
    /// Registry `batched_reads` opt-ins.
    ///
    /// # Errors
    /// Returns [`BehaviourMonitorError`] when `max_trees` or `idle` is zero.
    pub fn with_default_profile_and_bounds(
        max_trees: usize,
        idle: Duration,
    ) -> Result<Self, BehaviourMonitorError> {
        let mut monitor = Self::with_bounds(DEFAULT_PROFILE, max_trees, idle)?;
        monitor.use_registry_profile = true;
        Ok(monitor)
    }

    /// A monitor on `profile` tracking at most `max_trees` trees and forgetting a
    /// tree unseen for `idle`.
    ///
    /// Suppresses Registry `batched_reads` opt-ins in favour of the explicit
    /// `profile`. Use [`Self::with_default_profile_and_bounds`] to tune bounds
    /// while keeping Registry opt-ins enabled.
    ///
    /// # Errors
    /// Returns [`BehaviourMonitorError`] when the profile does not validate, when
    /// `max_trees` is zero or when `idle` is zero.
    pub fn with_bounds(
        profile: Profile,
        max_trees: usize,
        idle: Duration,
    ) -> Result<Self, BehaviourMonitorError> {
        profile.validate()?;
        if max_trees == 0 {
            return Err(BehaviourMonitorError::ZeroTreeBound);
        }
        if idle.is_zero() {
            return Err(BehaviourMonitorError::ZeroIdle);
        }
        Ok(Self {
            profile,
            use_registry_profile: false,
            max_trees,
            idle,
            next_seq: 0,
            trees: BTreeMap::new(),
            recency: BTreeMap::new(),
        })
    }

    /// The baseline profile used absent a signed batch opt-in.
    #[must_use]
    pub const fn profile(&self) -> &Profile {
        &self.profile
    }

    /// The baseline for a call with `batched_read`, before any signed route limits.
    #[must_use]
    pub const fn active_profile(&self, batched_read: bool) -> &Profile {
        if self.use_registry_profile && batched_read {
            &BATCHED_READ_PROFILE
        } else {
            &self.profile
        }
    }

    /// The tracked-tree bound.
    #[must_use]
    pub const fn max_trees(&self) -> usize {
        self.max_trees
    }

    /// How many trees are tracked right now.
    #[must_use]
    pub fn tracked_trees(&self) -> usize {
        self.trees.len()
    }

    /// The counters of `tree` in `tenant_id`, if tracked.
    #[must_use]
    pub fn counters_for_tenant(&self, tenant_id: &str, tree: &Txn) -> Option<&TreeCounters> {
        self.trees
            .get(&(tenant_id.to_owned(), tree.clone()))
            .map(|t| &t.counters)
    }

    /// The counters of `tree`, if it is tracked under the default empty tenant
    /// or uniquely tracked across tenants.
    #[must_use]
    pub fn counters(&self, tree: &Txn) -> Option<&TreeCounters> {
        if let Some(exact) = self.counters_for_tenant("", tree) {
            return Some(exact);
        }
        let mut matches = self
            .trees
            .iter()
            .filter(|((_, t), _)| t == tree)
            .map(|(_, entry)| &entry.counters);
        let first = matches.next()?;
        matches.next().is_none().then_some(first)
    }

    /// Checks one call of `tree` against the profile.
    ///
    /// The tree is touched (made most recent) and its idle peers are evicted
    /// first, so the bound holds before the counters grow. The counters advance
    /// even when the verdict is a deny: a retry storm cannot reset the detector.
    #[must_use]
    pub fn check(&mut self, tree: &Txn, record: &CallRecord, clock: &dyn Clock) -> Verdict {
        let profile = self.profile.clone();
        self.check_with_open_calls_for_tenant("", tree, record, clock.now(), 0, profile)
            .0
    }

    /// The thresholds for one call. A route's signed values replace those of
    /// the Registry's bounded read profile. Everywhere else, a profile the
    /// operator gave the Engine included, they only lower a threshold. Counts
    /// over different durations must be compared against history at check time.
    pub(crate) fn profile_for(&self, batched_read: bool, route: Option<RouteBehaviour>) -> Profile {
        let batch = self.use_registry_profile && batched_read;
        let base = self.active_profile(batched_read);
        let Some(route) = route else {
            return base.clone();
        };
        let limit = |signed: Option<u32>, base: u64| match signed.map(u64::from) {
            Some(signed) if batch => signed,
            Some(signed) => signed.min(base),
            None => base,
        };
        let (frequency_window_ms, max_calls_per_window) = match route.max_calls_per_window {
            Some(signed) if base.frequency_window_ms != DEFAULT_PROFILE.frequency_window_ms => {
                (DEFAULT_PROFILE.frequency_window_ms, u64::from(signed))
            }
            signed => (
                base.frequency_window_ms,
                limit(signed, base.max_calls_per_window),
            ),
        };
        Profile {
            frequency_window_ms,
            max_calls_per_window,
            max_consecutive_same_tool: limit(
                route.max_consecutive_same_tool,
                base.max_consecutive_same_tool,
            ),
            max_identical_calls: limit(route.max_identical_calls, base.max_identical_calls),
            max_concurrent_calls: limit(route.max_concurrent_calls, base.max_concurrent_calls),
            ..base.clone()
        }
    }

    /// Keep the Engine's open operations independent of history eviction and
    /// isolated per `(tenant_id, tree)`. Return the profile used for the verdict
    /// so a frequency refusal carries the retry delay for the window it hit.
    pub(crate) fn check_with_open_calls_for_tenant(
        &mut self,
        tenant_id: &str,
        tree: &Txn,
        record: &CallRecord,
        now: UnixMillis,
        open: u32,
        mut profile: Profile,
    ) -> (Verdict, Profile) {
        self.evict_idle(now);
        let key = (tenant_id.to_owned(), tree.clone());
        if !self.trees.contains_key(&key) {
            while self.trees.len() >= self.max_trees {
                if !self.evict_least_recent() {
                    break;
                }
            }
        }
        let seq = self.allocate_seq();
        // Calls of one tree may be checked against different limits.
        let largest_limit = self
            .profile
            .max_calls_per_window
            .max(u64::from(ROUTE_MAX_CALLS_PER_WINDOW));
        let longest_window_ms = self
            .profile
            .frequency_window_ms
            .max(DEFAULT_PROFILE.frequency_window_ms);
        let entry = self
            .trees
            .entry(key.clone())
            .or_insert_with(|| TrackedTree {
                counters: TreeCounters::retaining(largest_limit, longest_window_ms),
                last_seen: now,
                seq,
            });
        if entry.seq != seq {
            self.recency.remove(&entry.seq);
            entry.seq = seq;
        }
        entry.last_seen = now;
        self.recency.insert(seq, key);
        entry.counters.in_flight = entry.counters.in_flight.max(open);
        if profile.frequency_window_ms != self.profile.frequency_window_ms {
            // Preview the longer window before recording this attempt. If it
            // is full, report its refusal even when both are full. Otherwise
            // the shorter window decides. The detector records the call once.
            let (longer, shorter) =
                if profile.frequency_window_ms > self.profile.frequency_window_ms {
                    (&profile, &self.profile)
                } else {
                    (&self.profile, &profile)
                };
            let window = if entry
                .counters
                .calls_in_window(now, longer.frequency_window_ms)
                >= longer.max_calls_per_window
            {
                longer
            } else {
                shorter
            };
            (profile.frequency_window_ms, profile.max_calls_per_window) =
                (window.frequency_window_ms, window.max_calls_per_window);
        }
        let verdict = check(
            &profile,
            &mut entry.counters,
            record,
            &ManualClock::new(now),
        );
        (verdict, profile)
    }

    /// Records that a call of `tree` in `tenant_id` has ended.
    pub fn complete_for_tenant(&mut self, tenant_id: &str, tree: &Txn) {
        if let Some(entry) = self.trees.get_mut(&(tenant_id.to_owned(), tree.clone())) {
            complete(&mut entry.counters);
        }
    }

    /// Records that a call of `tree` has ended, so its in-flight count comes back
    /// down. A tree that is no longer tracked has nothing to release.
    pub fn complete(&mut self, tree: &Txn) {
        let default_key = (String::new(), tree.clone());
        if let Some(entry) = self.trees.get_mut(&default_key) {
            complete(&mut entry.counters);
            return;
        }
        let mut matching: Vec<TreeKey> = self
            .trees
            .keys()
            .filter(|(_, t)| t == tree)
            .cloned()
            .collect();
        if matching.len() == 1
            && let Some(only) = matching.pop()
            && let Some(entry) = self.trees.get_mut(&only)
        {
            complete(&mut entry.counters);
        }
    }

    /// Drops every tree whose last call is at least `idle` ago.
    fn evict_idle(&mut self, now: UnixMillis) {
        while let Some((&seq, key)) = self.recency.first_key_value() {
            let stale = match self.trees.get(key) {
                Some(t) => now.since(t.last_seen) >= self.idle,
                None => true,
            };
            if !stale {
                break;
            }
            let key = key.clone();
            self.recency.remove(&seq);
            self.trees.remove(&key);
        }
    }

    /// Drops the least recently seen tree. Returns `false` when nothing is tracked.
    fn evict_least_recent(&mut self) -> bool {
        match self.recency.pop_first() {
            Some((_, key)) => {
                self.trees.remove(&key);
                true
            }
            None => false,
        }
    }

    /// The next recency sequence number. The counter cannot realistically wrap,
    /// but if it reaches the end the order is renumbered so no two trees share a
    /// key.
    fn allocate_seq(&mut self) -> u64 {
        if self.next_seq == u64::MAX {
            let old = std::mem::take(&mut self.recency);
            let mut next = 0_u64;
            for (_, key) in old {
                if let Some(t) = self.trees.get_mut(&key) {
                    t.seq = next;
                    self.recency.insert(next, key);
                    next = next.saturating_add(1);
                }
            }
            self.next_seq = next;
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        seq
    }
}

impl Default for BehaviourMonitor {
    fn default() -> Self {
        Self::with_default_profile()
    }
}

/// The identity under which a delegation tree is named to the detector:
/// `spiffe://<trust domain>/txn/<txn>`.
///
/// # Errors
/// Returns [`SpiffeIdError`] when the composed identity is not a canonical SPIFFE
/// ID. The caller must deny the call then: a tree the detector cannot name is a
/// tree it cannot bound.
pub fn tree_identity(trust_domain: &TrustDomain, txn: &Txn) -> Result<SpiffeId, SpiffeIdError> {
    let mut s = String::with_capacity(
        "spiffe://"
            .len()
            .saturating_add(trust_domain.as_str().len())
            .saturating_add(TREE_PATH.len())
            .saturating_add(txn.as_str().len()),
    );
    s.push_str("spiffe://");
    s.push_str(trust_domain.as_str());
    s.push_str(TREE_PATH);
    s.push_str(txn.as_str());
    SpiffeId::parse(&s)
}

/// The loop-detection signature of one call: SHA-256 over the length-framed tool
/// name and RFC 8785 canonical argument bytes. Two calls with one signature are
/// one operation repeated.
#[must_use]
pub fn call_signature(tool: &ToolName, canonical_arguments: &[u8]) -> Sha256Digest {
    tatarus_crypto::sha256(&tatarus_crypto::frame_fields(&[
        tool.as_str().as_bytes(),
        canonical_arguments,
    ]))
}

/// Like [`call_signature`], additionally framing the backend name so identical
/// tool names and arguments on distinct backends never collide.
#[must_use]
pub fn call_signature_for_backend(
    backend: &BackendName,
    tool: &ToolName,
    canonical_arguments: &[u8],
) -> Sha256Digest {
    tatarus_crypto::sha256(&tatarus_crypto::frame_fields(&[
        backend.as_str().as_bytes(),
        tool.as_str().as_bytes(),
        canonical_arguments,
    ]))
}

/// The canonical [`Reason`] for an anomaly of `kind`.
///
/// - [`AnomalyKind::StepBudgetExhausted`] is [`Reason::CallBudgetExhausted`]: the
///   tree has made all the calls it may make.
/// - [`AnomalyKind::CallFrequencyExceeded`] and [`AnomalyKind::ConcurrencyExceeded`]
///   are [`Reason::RateLimited`]: a retry after the window, or after a call ends,
///   may succeed.
/// - [`AnomalyKind::ToolRepetitionExceeded`] and [`AnomalyKind::LoopDetected`] are
///   [`Reason::PolicyDenied`]: retrying the same call gets the same answer, so a
///   throttle reason that invites a retry would feed the loop it found. No
///   `Reason` names a behavioural anomaly as such.
#[must_use]
pub const fn anomaly_reason(kind: AnomalyKind) -> Reason {
    match kind {
        AnomalyKind::StepBudgetExhausted => Reason::CallBudgetExhausted,
        AnomalyKind::CallFrequencyExceeded | AnomalyKind::ConcurrencyExceeded => {
            Reason::RateLimited
        }
        AnomalyKind::ToolRepetitionExceeded | AnomalyKind::LoopDetected => Reason::PolicyDenied,
    }
}

/// The `Retry-After` to attach for an anomaly of `kind` under `profile`, present
/// exactly for the throttle reasons of [`anomaly_reason`].
#[must_use]
pub fn anomaly_retry_after_secs(profile: &Profile, kind: AnomalyKind) -> Option<u32> {
    match kind {
        AnomalyKind::CallFrequencyExceeded => {
            // Whole seconds, rounded up, never below one.
            let secs = profile.frequency_window_ms.div_ceil(1_000).max(1);
            Some(u32::try_from(secs).unwrap_or(u32::MAX))
        }
        AnomalyKind::ConcurrencyExceeded | AnomalyKind::StepBudgetExhausted => Some(1),
        AnomalyKind::ToolRepetitionExceeded | AnomalyKind::LoopDetected => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn txn(n: u32) -> Txn {
        Txn::parse(&format!("del-00000000-0000-4000-8000-0000{n:08x}")).unwrap()
    }

    fn record(tree: &Txn) -> CallRecord {
        let td = TrustDomain::parse("corp.example").unwrap();
        CallRecord {
            tree_id: tree_identity(&td, tree).unwrap(),
            backend: None,
            tool_name: ToolName::parse("read_file").unwrap(),
            call_signature: Sha256Digest::from_bytes([7; 32]),
        }
    }

    #[test]
    fn tree_identity_is_a_canonical_spiffe_id() {
        let td = TrustDomain::parse("corp.example").unwrap();
        let id = tree_identity(&td, &txn(1)).unwrap();
        assert_eq!(
            id.as_str(),
            "spiffe://corp.example/txn/del-00000000-0000-4000-8000-000000000001"
        );
    }

    #[test]
    fn call_signature_separates_tool_and_arguments() {
        let a = call_signature(&ToolName::parse("ab").unwrap(), b"c");
        let b = call_signature(&ToolName::parse("a").unwrap(), b"bc");
        assert_ne!(a, b);
    }

    #[test]
    fn call_signature_for_backend_separates_backends_and_boundaries() {
        let alpha = BackendName::parse("alpha").unwrap();
        let beta = BackendName::parse("beta").unwrap();
        let tool = ToolName::parse("status").unwrap();
        assert_ne!(
            call_signature_for_backend(&alpha, &tool, b"{}"),
            call_signature_for_backend(&beta, &tool, b"{}")
        );
        assert_ne!(
            call_signature_for_backend(
                &BackendName::parse("ab").unwrap(),
                &ToolName::parse("c").unwrap(),
                b"d"
            ),
            call_signature_for_backend(
                &BackendName::parse("a").unwrap(),
                &ToolName::parse("bc").unwrap(),
                b"d"
            )
        );
    }

    #[test]
    fn with_default_profile_and_bounds_retains_registry_opt_in() {
        let bounded =
            BehaviourMonitor::with_default_profile_and_bounds(16, DEFAULT_TREE_IDLE).unwrap();
        assert_eq!(bounded.active_profile(true), &BATCHED_READ_PROFILE);
        assert_eq!(bounded.active_profile(false), &DEFAULT_PROFILE);
        let custom = BehaviourMonitor::with_bounds(DEFAULT_PROFILE, 16, DEFAULT_TREE_IDLE).unwrap();
        assert_eq!(custom.active_profile(true), &DEFAULT_PROFILE);
    }

    #[test]
    fn bounds_are_refused_at_zero() {
        assert_eq!(
            BehaviourMonitor::with_bounds(DEFAULT_PROFILE, 0, DEFAULT_TREE_IDLE).err(),
            Some(BehaviourMonitorError::ZeroTreeBound)
        );
        assert_eq!(
            BehaviourMonitor::with_bounds(DEFAULT_PROFILE, 1, Duration::ZERO).err(),
            Some(BehaviourMonitorError::ZeroIdle)
        );
    }

    #[test]
    fn a_batch_preserves_history_and_never_overrides_an_operator_profile() {
        let tree = txn(1);
        let call = record(&tree);
        let clock = ManualClock::new(UnixMillis(1_000_000));
        let attempt = |m: &mut BehaviourMonitor, batch| {
            let profile = m.profile_for(batch, None);
            m.check_with_open_calls_for_tenant("", &tree, &call, clock.now(), 0, profile)
                .0
                .is_pass()
        };
        let mut default = BehaviourMonitor::default();
        for _ in 0..3 {
            assert!(attempt(&mut default, true));
        }
        assert!(!attempt(&mut default, false));
        assert!(attempt(&mut default, true));
        assert!(attempt(&mut default, true));
        assert!(!attempt(&mut default, true));

        let mut custom = BehaviourMonitor::new(Profile {
            max_identical_calls: 1,
            ..DEFAULT_PROFILE
        })
        .unwrap();
        assert!(attempt(&mut custom, true));
        assert!(!attempt(&mut custom, true));
    }

    #[test]
    fn a_route_loosens_only_a_batched_read_and_tightens_every_call() {
        let route = Some(RouteBehaviour {
            max_calls_per_window: Some(60),
            max_consecutive_same_tool: Some(40),
            max_identical_calls: Some(2),
            max_concurrent_calls: None,
        });
        let monitor = BehaviourMonitor::default();
        assert_eq!(monitor.profile_for(false, None), DEFAULT_PROFILE);
        assert_eq!(monitor.profile_for(true, None), BATCHED_READ_PROFILE);
        assert_eq!(
            monitor.profile_for(true, route),
            Profile {
                max_calls_per_window: 60,
                max_consecutive_same_tool: 40,
                max_identical_calls: 2,
                ..BATCHED_READ_PROFILE
            }
        );
        // A call outside the signed read opt-in keeps the lower of the two.
        assert_eq!(
            monitor.profile_for(false, route),
            Profile {
                max_identical_calls: 2,
                ..DEFAULT_PROFILE
            }
        );
        // An operator's profile is a ceiling, for a batched read too.
        let custom = BehaviourMonitor::new(Profile {
            max_calls_per_window: 80,
            max_consecutive_same_tool: 2,
            ..DEFAULT_PROFILE
        })
        .unwrap();
        for batch in [false, true] {
            assert_eq!(
                custom.profile_for(batch, route),
                Profile {
                    max_calls_per_window: 60,
                    max_consecutive_same_tool: 2,
                    max_identical_calls: 2,
                    ..DEFAULT_PROFILE
                }
            );
        }
    }

    #[test]
    fn signed_and_operator_frequency_windows_both_bind_the_same_attempt() {
        let tree = txn(1);
        let call = record(&tree);
        // In each case the shorter window allows one attempt and the longer
        // allows two. Switch which one belongs to the operator.
        for (operator_ms, operator_limit, signed_limit, short_secs, long_secs) in
            [(1_000, 1, 2, 1, 10), (30_000, 2, 1, 10, 30)]
        {
            let mut monitor = BehaviourMonitor::new(Profile {
                frequency_window_ms: operator_ms,
                max_calls_per_window: operator_limit,
                ..DEFAULT_PROFILE
            })
            .unwrap();
            let route = Some(RouteBehaviour {
                max_calls_per_window: Some(signed_limit),
                ..RouteBehaviour::default()
            });
            let mut attempt = |now, route| {
                let profile = monitor.profile_for(true, route);
                monitor.check_with_open_calls_for_tenant("", &tree, &call, now, 0, profile)
            };
            assert!(attempt(UnixMillis::EPOCH, None).0.is_pass());
            let later = UnixMillis::from_secs(i64::from(short_secs)).plus(Duration::from_millis(2));
            for (now, threshold, count, retry) in [
                (UnixMillis(1), 1, 2, short_secs),
                // The first denial is still in the longer window.
                (later, 2, 3, long_secs),
                // Both windows are full. The longer delay wins.
                (later, 2, 4, long_secs),
            ] {
                let (verdict, profile) = attempt(now, route);
                let Verdict::Deny(anomaly) = verdict else {
                    panic!("the frequency limit should have refused this call");
                };
                assert_eq!(anomaly.kind, AnomalyKind::CallFrequencyExceeded);
                assert_eq!((anomaly.threshold, anomaly.detail), (threshold, count));
                assert_eq!(
                    anomaly_retry_after_secs(&profile, anomaly.kind),
                    Some(retry)
                );
            }
            let counters = monitor.counters(&tree).unwrap();
            assert_eq!(counters.recent_timestamps.len(), 4);
            assert_eq!((counters.total_calls, counters.in_flight), (1, 1));
        }
    }

    #[test]
    fn an_unsigned_window_keeps_history_for_a_later_signed_window() {
        let mut monitor = BehaviourMonitor::new(Profile {
            frequency_window_ms: 1_000,
            max_calls_per_window: 1,
            ..DEFAULT_PROFILE
        })
        .unwrap();
        let tree = txn(1);
        let call = record(&tree);
        for now in [UnixMillis(0), UnixMillis(2_000)] {
            assert!(
                monitor
                    .check(&tree, &call, &ManualClock::new(now))
                    .is_pass()
            );
        }
        let route = RouteBehaviour {
            max_calls_per_window: Some(2),
            ..RouteBehaviour::default()
        };
        let profile = monitor.profile_for(false, Some(route));
        let (verdict, _) = monitor.check_with_open_calls_for_tenant(
            "",
            &tree,
            &call,
            UnixMillis(10_000),
            0,
            profile,
        );
        assert!(
            matches!(verdict, Verdict::Deny(a) if a.kind == AnomalyKind::CallFrequencyExceeded
            && a.threshold == 2 && a.detail == 3)
        );
    }

    #[test]
    fn idle_trees_are_evicted_on_access() {
        let mut m =
            BehaviourMonitor::with_bounds(DEFAULT_PROFILE, 8, Duration::from_secs(60)).unwrap();
        let clock = ManualClock::new(UnixMillis(1_000_000));
        let a = txn(1);
        assert!(m.check(&a, &record(&a), &clock).is_pass());
        clock.advance(Duration::from_secs(59));
        let b = txn(2);
        assert!(m.check(&b, &record(&b), &clock).is_pass());
        assert_eq!(m.tracked_trees(), 2);
        clock.advance(Duration::from_secs(1));
        let c = txn(3);
        assert!(m.check(&c, &record(&c), &clock).is_pass());
        assert!(m.counters(&a).is_none(), "tree a was idle for 60 s");
        assert!(m.counters(&b).is_some(), "tree b was idle for 1 s");
    }

    #[test]
    fn renumbering_keeps_every_tracked_tree_in_the_recency_order() {
        let mut m = BehaviourMonitor::with_bounds(DEFAULT_PROFILE, 4, DEFAULT_TREE_IDLE).unwrap();
        let clock = ManualClock::new(UnixMillis(1_000_000));
        for n in 1..=3 {
            let t = txn(n);
            assert!(m.check(&t, &record(&t), &clock).is_pass());
        }
        m.next_seq = u64::MAX;
        let t = txn(4);
        assert!(m.check(&t, &record(&t), &clock).is_pass());
        assert_eq!(m.recency.len(), m.trees.len());
        for (seq, txn) in &m.recency {
            assert_eq!(m.trees.get(txn).unwrap().seq, *seq);
        }
        // The oldest tree is still the one evicted next.
        let t5 = txn(5);
        assert!(m.check(&t5, &record(&t5), &clock).is_pass());
        assert!(m.counters(&txn(1)).is_none());
        assert_eq!(m.tracked_trees(), 4);
    }
}
