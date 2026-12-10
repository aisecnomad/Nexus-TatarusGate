#![forbid(unsafe_code)]

//! Degraded-mode policy for the decision engine.
//!
//! When one or more dependencies are unhealthy (their circuit breakers are
//! open), the engine sheds non-critical capabilities rather than hard-denying
//! every request. The [`DegradedModePolicy`] derives the current
//! [`DegradedMode`] from the breaker states of each dependency.
//!
//! Every shed rule fails closed: a decision that needs the missing dependency
//! is refused or taken in the safe direction, never guessed. Shedding is
//! ordered by severity, and the engine escalates to emergency deny-all only
//! when all critical paths are down.

use serde::{Deserialize, Serialize};

use crate::circuit_breaker::{CircuitBreaker, State};
use tatarus_core::UnixMillis;

/// A single capability the engine can shed under degraded operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ShedRule {
    /// The PAP is unreachable. The engine keeps serving the last verified
    /// bundle and takes no update; nothing is shed from the decision itself.
    FreezePolicyUpdates,
    /// The external policy advisor is unreachable. A call whose route needs
    /// the advisor's verdict is refused as an outage (the engine never
    /// decides such a call without it); a call that needs no advisor still
    /// runs under the platform floor and team Cedar rules.
    DenyAdvisorRequired,
    /// Skip per-identity budget checks. Hard per-node limits still apply, but
    /// fine-grained identity budgets that require the state store are skipped.
    DropBudgetCheck,
    /// Skip live taint lookup. The engine treats all trees as fully tainted
    /// (`TaintView::Assumed`), which is the safe direction.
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
            Self::FreezePolicyUpdates => 1,
            Self::DenyAdvisorRequired => 2,
            Self::DropBudgetCheck => 3,
            Self::DropTaintLookup => 4,
            Self::DropApproval => 5,
        }
    }

    /// Human-readable label for diagnostics.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::FreezePolicyUpdates => "policy updates frozen (last verified bundle served)",
            Self::DenyAdvisorRequired => {
                "external advisor unavailable (calls that need it are refused)"
            }
            Self::DropBudgetCheck => "budget checks skipped (hard limits only)",
            Self::DropTaintLookup => "taint lookup skipped (assumed tainted)",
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

        // The PAP and the advisor are independent dependencies: a PAP outage
        // says nothing about the advisor, and must not switch it off.
        if pap_down {
            shed.push(ShedRule::FreezePolicyUpdates);
        }
        if advisor_down {
            shed.push(ShedRule::DenyAdvisorRequired);
        }

        if store_down {
            shed.push(ShedRule::DropTaintLookup);
            shed.push(ShedRule::DropBudgetCheck);
        }

        if store_down {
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
    fn advisor_down_refuses_calls_that_need_it() {
        let mut h = healthy();
        trip(&mut h.advisor, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![ShedRule::DenyAdvisorRequired],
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
                assert!(shed.contains(&ShedRule::DropBudgetCheck));
                assert!(shed.contains(&ShedRule::DropApproval));
            }
            other @ DegradedMode::Normal | other @ DegradedMode::EmergencyDeny => {
                panic!("expected ReducedCapability, got {other:?}")
            }
        }
    }

    /// A PAP outage freezes policy updates and nothing else. It must not
    /// switch the advisor off: the two are independent, and skipping the
    /// advisor because the PAP is down would fail open on every route that
    /// needs its verdict.
    #[test]
    fn pap_down_freezes_policy_updates_and_keeps_the_advisor() {
        let mut h = healthy();
        trip(&mut h.pap, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![ShedRule::FreezePolicyUpdates],
            }
        );
    }

    #[test]
    fn pap_and_advisor_down_shed_both() {
        let mut h = healthy();
        trip(&mut h.pap, UnixMillis(1_000));
        trip(&mut h.advisor, UnixMillis(1_000));
        let policy = DegradedModePolicy::new(h);
        let mode = policy.evaluate(UnixMillis(1_000));
        assert_eq!(
            mode,
            DegradedMode::ReducedCapability {
                shed: vec![ShedRule::FreezePolicyUpdates, ShedRule::DenyAdvisorRequired],
            }
        );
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
        let rules = [
            ShedRule::FreezePolicyUpdates,
            ShedRule::DenyAdvisorRequired,
            ShedRule::DropBudgetCheck,
            ShedRule::DropTaintLookup,
            ShedRule::DropApproval,
        ];
        for rule in rules {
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
