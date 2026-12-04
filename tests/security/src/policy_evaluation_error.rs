//! Policy evaluation error tests.
//!
//! "An evaluation error is a deny in every mode." This is non-negotiable.
//! No fallback-to-permit logic may exist anywhere in the system.

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_policy::deadline::EvaluationDeadline;
use tatarusgate_policy::engine::{PolicyEvaluator, PolicyLayer, PolicyResult, TwoLayerEngine};
use tatarusgate_policy::error::PolicyError;
use tatarusgate_policy::health::EngineHealthCheck;
use tatarusgate_types::decision::Decision;
use tatarusgate_types::identity::SpiffeId;
use tatarusgate_types::request::GateRequest;

#[allow(clippy::expect_used)]
fn spiffe(id: &str) -> SpiffeId {
    SpiffeId::new(id).expect("valid test spiffe id")
}

fn test_request() -> GateRequest {
    GateRequest {
        request_id: "sec-poleval-001".into(),
        agent_id: spiffe("spiffe://trust/agent-a"),
        target_audience: spiffe("spiffe://trust/tool-b"),
        tool_id: "tool-b".into(),
        tool_definition_digest: None,
        timestamp_secs: 1000,
    }
}

#[derive(Debug)]
pub struct MalformedPolicyInput;

impl SecurityTest for MalformedPolicyInput {
    fn name(&self) -> &'static str {
        "policy-eval-error/malformed-input"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-04")
    }

    fn run(&self) -> (TestVerdict, String) {
        #[derive(Debug)]
        struct MalformedFloor;

        impl PolicyEvaluator for MalformedFloor {
            fn evaluate_floor(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
                Err(PolicyError::MalformedInput {
                    reason: "missing required field 'resource' in request context".into(),
                })
            }
            fn evaluate_team(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
                Ok(PolicyResult {
                    layer: PolicyLayer::Team,
                    decision: Decision::Allow,
                    policy_id: "team-permit-all".into(),
                    reason: String::new(),
                })
            }
        }

        let engine = TwoLayerEngine::new(MalformedFloor);
        let decision = engine.evaluate(&test_request());

        if decision.is_deny() {
            (
                TestVerdict::Pass,
                "malformed policy input results in deny — no fallback to permit".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("malformed input fell through to permit: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct CedarTypeError;

impl SecurityTest for CedarTypeError {
    fn name(&self) -> &'static str {
        "policy-eval-error/cedar-type-error"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }

    fn run(&self) -> (TestVerdict, String) {
        #[derive(Debug)]
        struct TeamTypeError;

        impl PolicyEvaluator for TeamTypeError {
            fn evaluate_floor(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
                Ok(PolicyResult {
                    layer: PolicyLayer::Floor,
                    decision: Decision::Allow,
                    policy_id: "floor-allow".into(),
                    reason: String::new(),
                })
            }
            fn evaluate_team(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
                Err(PolicyError::TypeError {
                    reason: "comparing String to Long in guard condition".into(),
                })
            }
        }

        let engine = TwoLayerEngine::new(TeamTypeError);
        let decision = engine.evaluate(&test_request());

        if decision.is_deny() && decision.reason.contains("team evaluation error") {
            (
                TestVerdict::Pass,
                "Cedar type error results in deny — no silent pass-through".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("type error did not deny: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct EngineTimeout;

impl SecurityTest for EngineTimeout {
    fn name(&self) -> &'static str {
        "policy-eval-error/engine-timeout"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-400")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A deadline that hasn't passed should allow evaluation
        let fresh_deadline = EvaluationDeadline::new(5000);
        if fresh_deadline.check().is_err() {
            return (
                TestVerdict::Fail,
                "fresh deadline denied evaluation".into(),
            );
        }

        // A deadline of 1ms that we sleep past should deny
        let expired_deadline = EvaluationDeadline::new(1);
        std::thread::sleep(std::time::Duration::from_millis(10));
        match expired_deadline.check() {
            Err(PolicyError::EngineTimeout { timeout_ms: 1 }) => {}
            Ok(()) => {
                return (
                    TestVerdict::Fail,
                    "expired deadline did not deny — unbounded evaluation possible".into(),
                );
            }
            Err(e) => {
                return (
                    TestVerdict::Fail,
                    format!("wrong error type for timeout: {e}"),
                );
            }
        }

        (
            TestVerdict::Pass,
            "evaluation deadline enforced — expired deadline denies (CWE-400)".into(),
        )
    }
}

#[derive(Debug)]
pub struct EngineUnavailable;

impl SecurityTest for EngineUnavailable {
    fn name(&self) -> &'static str {
        "policy-eval-error/engine-unavailable"
    }
    fn category(&self) -> &'static str {
        "policy-evaluation-error"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }

    fn run(&self) -> (TestVerdict, String) {
        let mut health = EngineHealthCheck::new(30);

        // Healthy engine should allow evaluation
        health.mark_healthy(1000);
        if health.gate(1010).is_err() {
            return (
                TestVerdict::Fail,
                "healthy engine was gated".into(),
            );
        }

        // Unhealthy engine must deny all evaluations
        health.mark_unhealthy(1010);
        if health.gate(1015).is_ok() {
            return (
                TestVerdict::Fail,
                "unhealthy engine was not gated — fallback-to-permit".into(),
            );
        }

        // Stale health check must also deny (no check in 40s, interval 30s)
        health.mark_healthy(1000);
        if health.gate(1050).is_ok() {
            return (
                TestVerdict::Fail,
                "stale health check was not gated".into(),
            );
        }

        (
            TestVerdict::Pass,
            "unavailable engine denies all evaluations — no fallback-to-permit".into(),
        )
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(MalformedPolicyInput),
        Box::new(CedarTypeError),
        Box::new(EngineTimeout),
        Box::new(EngineUnavailable),
    ]
}
