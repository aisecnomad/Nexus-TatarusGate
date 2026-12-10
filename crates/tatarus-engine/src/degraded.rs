#![forbid(unsafe_code)]

//! Degraded-mode policy for the decision engine.
//!
//! When one or more dependencies are unhealthy (their circuit breakers are
//! not closed), the engine gives up a capability rather than hard-denying
//! every request. The [`DegradedModePolicy`] derives the current
//! [`DegradedMode`] from the breaker states of each dependency.
//!
//! # No rule removes a check
//!
//! Every [`ShedRule`] replaces a check the engine can no longer make with a
//! stricter stand-in, never with no check: a call the advisor would have seen
//! is refused, a budget is held to this node's share of its cap, unknown taint
//! counts as tainted, and a call that would have been held for approval is
//! denied. The controls behind these rules can only restrict a call, so
//! skipping one can only allow more than the healthy engine would. The
//! behaviour of each rule is the one `docs/spec/architecture.md` gives under
//! "When a dependency is down".
//!
//! # What this module does not do
//!
//! Nothing in the decision path reads a [`DegradedMode`] yet. The module is the
//! derivation and its contract; [`crate::DecisionEngine`] already refuses a
//! call whose advisor fails and already takes an
//! [`OutageShare`](crate::budget::OutageShare) from its caller.

use serde::{Deserialize, Serialize};

use crate::circuit_breaker::{CircuitBreaker, State};
use tatarus_core::UnixMillis;

/// A single capability the engine can shed under degraded operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShedRule {
    /// Policy updates are not arriving. Enforcement continues on the last
    /// signed policy, and a new or tightened policy waits. No check changes.
    ///
    /// This module puts no bound on how old that policy may become.
    PolicyFrozen,
    /// The external policy advisor cannot be asked. A call on a route that
    /// consults it is refused as unavailable, which is what the engine already
    /// does when the advisor fails. A route that does not consult it is
    /// unaffected.
    ///
    /// The advisor is never skipped: it can only restrict, so a call that
    /// proceeds without it may be one it would have denied.
    AdvisorUnavailable,
    /// The shared budget counters cannot be read. Every budget is still
    /// enforced, against this node's share of its cap
    /// ([`OutageShare`](crate::budget::OutageShare)), so the shares of all
    /// nodes cannot add up to more than the cap.
    BudgetNodeShare,
    /// Live taint cannot be read. The engine treats every tree as fully
    /// tainted (`TaintView::Assumed`), which is the safe direction.
    DropTaintLookup,
    /// Do not hold requests for human approval. Instead, deny requests that
    /// would have been held — this preserves fail-closed semantics when the
    /// approval system is unreachable.
    DropApproval,
}

impl ShedRule {
    /// Severity of shedding this capability (higher = more capability lost).
    #[must_use]
    pub const fn severity(self) -> u8 {
        match self {
            Self::PolicyFrozen => 1,
            Self::AdvisorUnavailable => 2,
            Self::BudgetNodeShare => 3,
            Self::DropTaintLookup => 4,
            Self::DropApproval => 5,
        }
    }

    /// Human-readable label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::PolicyFrozen => "policy updates unavailable (last signed policy in force)",
            Self::AdvisorUnavailable => "external advisor unavailable (advised calls refused)",
            Self::BudgetNodeShare => "shared budget unavailable (per-node share of each cap)",
            Self::DropTaintLookup => "taint unknown (assumed tainted)",
            Self::DropApproval => "approval unavailable (deny instead of hold)",
        }
    }
}

/// The operating mode of the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DegradedMode {
    /// All dependencies healthy — full capability.
    Normal,
    /// Some dependencies are down — listed capabilities are shed.
    ReducedCapability {
        /// The capabilities that have been shed, ordered by severity.
        shed: Vec<ShedRule>,
    },
    /// All critical dependencies are down — deny everything.
    EmergencyDeny,
}

impl DegradedMode {
    /// Whether the engine is operating at full capability.
    #[must_use]
    pub fn is_normal(&self) -> bool {
        matches!(self, Self::Normal)
    }

    /// Whether the engine is in emergency deny-all mode.
    #[must_use]
    pub fn is_emergency(&self) -> bool {
        matches!(self, Self::EmergencyDeny)
    }

    /// The total severity of shed capabilities. Zero for `Normal`,
    /// `u8::MAX` for `EmergencyDeny`.
    #[must_use]
    pub fn total_severity(&self) -> u16 {
        match self {
            Self::Normal => 0,
            Self::ReducedCapability { shed } => shed.iter().map(|r| u16::from(r.severity())).sum(),
            Self::EmergencyDeny => u16::from(u8::MAX),
        }
    }
}

/// Circuit breaker states for each engine dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DependencyHealth {
    /// The Policy Administration Point (policy distribution).
    pub pap: CircuitBreaker,
    /// The state store (taint records, budget state).
    pub state_store: CircuitBreaker,
    /// The external policy advisor.
    pub advisor: CircuitBreaker,
}

/// Derives the engine's [`DegradedMode`] from dependency health.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DegradedModePolicy {
    health: DependencyHealth,
}

impl DegradedModePolicy {
    /// Create a policy from the current dependency health.
    #[must_use]
    pub fn new(health: DependencyHealth) -> Self {
        Self { health }
    }

    /// The current dependency health state.
    #[must_use]
    pub fn health(&self) -> &DependencyHealth {
        &self.health
    }

    /// Mutable access for recording successes/failures.
    pub fn health_mut(&mut self) -> &mut DependencyHealth {
        &mut self.health
    }

    /// Derive the current degraded mode from breaker states.
    #[must_use]
    pub fn evaluate(&self, now: UnixMillis) -> DegradedMode {
        let pap_down = self.health.pap.state(now) != State::Closed;
        let store_down = self.health.state_store.state(now) != State::Closed;
        let advisor_down = self.health.advisor.state(now) != State::Closed;

        if pap_down && store_down {
            return DegradedMode::EmergencyDeny;
        }

        let mut shed = Vec::new();

        // Each dependency sheds only what depends on it. The advisor does not
        // depend on policy administration, so an administration outage leaves
        // the advisor in the path.
        if pap_down {
            shed.push(ShedRule::PolicyFrozen);
        }

        if advisor_down {
            shed.push(ShedRule::AdvisorUnavailable);
        }

        if store_down {
            shed.push(ShedRule::BudgetNodeShare);
            shed.push(ShedRule::DropTaintLookup);
            shed.push(ShedRule::DropApproval);
        }

        if shed.is_empty() {
            DegradedMode::Normal
        } else {
            shed.sort_by_key(|r| r.severity());
            shed.dedup();
            DegradedMode::ReducedCapability { shed }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::circuit_breaker::CircuitBreakerConfig;

    fn healthy() -> DependencyHealth {
        let cfg = CircuitBreakerConfig {
            trip_threshold: 2,
            recovery_timeout_ms: 5_000,
        };
        DependencyHealth {
            pap: CircuitBreaker::new(cfg.clone()),
            state_store: CircuitBreaker::new(cfg.clone()),
            advisor: CircuitBreaker::new(cfg),
        }
    }

    const ALL_RULES: [ShedRule; 5] = [
        ShedRule::PolicyFrozen,
        ShedRule::AdvisorUnavailable,
        ShedRule::BudgetNodeShare,
        ShedRule::DropTaintLookup,
        ShedRule::DropApproval,
    ];

    fn trip(cb: &mut CircuitBreaker, at: UnixMillis) {
        cb.record_failure(at);
        cb.record_failure(at);
    }

    #[test]
    fn all_healthy_is_normal() {
        let policy = DegradedModePolicy::new(healthy());
        let mode = policy.evaluate(UnixMillis(1_000));
        assert_eq!(mode, DegradedMode::Normal);
        assert!(mode.is_normal());
        assert_eq!(mode.total_severity(), 0);
    }

    #[test]
    fn advisor_down_refuses_advised_calls() {
        let mut h = healthy();
        trip(&mut h.advisor, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![ShedRule::AdvisorUnavailable],
            }
        );
    }

    #[test]
    fn state_store_down_sheds_taint_budget_approval() {
        let mut h = healthy();
        trip(&mut h.state_store, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        match &mode {
            DegradedMode::ReducedCapability { shed } => {
                assert!(shed.contains(&ShedRule::DropTaintLookup));
                assert!(shed.contains(&ShedRule::BudgetNodeShare));
                assert!(shed.contains(&ShedRule::DropApproval));
            }
            other @ DegradedMode::Normal | other @ DegradedMode::EmergencyDeny => {
                panic!("expected ReducedCapability, got {other:?}")
            }
        }
    }

    /// The advisor is a restrict-only control that does not depend on policy
    /// administration. An administration outage must leave it in the path.
    #[test]
    fn a_policy_administration_outage_does_not_shed_the_advisor() {
        let mut h = healthy();
        trip(&mut h.pap, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![ShedRule::PolicyFrozen],
            }
        );
    }

    #[test]
    fn each_dependency_sheds_only_what_depends_on_it() {
        let mut h = healthy();
        trip(&mut h.pap, UnixMillis(1_000));
        trip(&mut h.advisor, UnixMillis(1_000));
        let mode = DegradedModePolicy::new(h).evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![ShedRule::PolicyFrozen, ShedRule::AdvisorUnavailable],
            }
        );

        let mut h = healthy();
        trip(&mut h.advisor, UnixMillis(1_000));
        trip(&mut h.state_store, UnixMillis(1_000));
        let mode = DegradedModePolicy::new(h).evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![
                    ShedRule::AdvisorUnavailable,
                    ShedRule::BudgetNodeShare,
                    ShedRule::DropTaintLookup,
                    ShedRule::DropApproval,
                ],
            }
        );
    }

    /// A label is what an operator and a caller read. None may say a check is
    /// skipped, because no rule skips one.
    #[test]
    fn no_rule_is_described_as_skipping_a_check() {
        for rule in ALL_RULES {
            assert!(!rule.label().contains("skip"), "{rule:?}: {}", rule.label());
        }
    }

    #[test]
    fn pap_and_store_down_is_emergency() {
        let mut h = healthy();
        trip(&mut h.pap, UnixMillis(1_000));
        trip(&mut h.state_store, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        assert!(mode.is_emergency());
        assert_eq!(mode.total_severity(), u16::from(u8::MAX));
    }

    #[test]
    fn recovery_restores_normal() {
        let mut h = healthy();
        trip(&mut h.advisor, UnixMillis(1_000));
        let mut policy = DegradedModePolicy::new(h);
        assert!(!policy.evaluate(UnixMillis(1_000)).is_normal());

        // After recovery timeout, half-open allows probe.
        let after_recovery = UnixMillis(6_001);
        // Probe succeeds.
        _ = policy.health_mut().advisor.is_allowed(after_recovery);
        policy.health_mut().advisor.record_success();

        assert!(policy.evaluate(after_recovery).is_normal());
    }

    #[test]
    fn shed_rules_sorted_by_severity() {
        let mut h = healthy();
        trip(&mut h.state_store, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        if let DegradedMode::ReducedCapability { shed } = mode {
            let severities: Vec<u8> = shed.iter().map(|r| r.severity()).collect();
            let mut sorted = severities.clone();
            sorted.sort();
            assert_eq!(severities, sorted);
        }
    }

    #[test]
    fn shed_rule_labels_are_nonempty() {
        for rule in ALL_RULES {
            assert!(!rule.label().is_empty());
            assert!(rule.severity() > 0);
        }
    }

    #[test]
    fn serde_round_trip() {
        let h = healthy();
        let policy = DegradedModePolicy::new(h);
        let json = serde_json::to_string(&policy).expect("serialize");
        let restored: DegradedModePolicy = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(policy, restored);
    }

    #[test]
    fn all_three_down_is_emergency() {
        let mut h = healthy();
        trip(&mut h.pap, UnixMillis(1_000));
        trip(&mut h.state_store, UnixMillis(1_000));
        trip(&mut h.advisor, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        assert!(policy.evaluate(UnixMillis(1_000)).is_emergency());
    }

    #[test]
    fn health_mut_allows_recording() {
        let h = healthy();
        let mut policy = DegradedModePolicy::new(h);
        policy
            .health_mut()
            .advisor
            .record_failure(UnixMillis(1_000));
        assert_eq!(policy.health().advisor.consecutive_failures(), 1);
    }
}
