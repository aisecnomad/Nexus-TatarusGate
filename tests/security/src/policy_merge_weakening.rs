//! Policy-merge weakening tests.
//!
//! Cedar policy evaluation has two layers: the platform floor (forbid-only,
//! requires two signers) and team policy. The more restrictive result wins.
//! These tests verify that no combination of team policies can override
//! a platform floor forbid.

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_policy::bundle::PolicyBundleManager;
use tatarusgate_policy::engine::{PolicyEvaluator, PolicyLayer, PolicyResult, TwoLayerEngine};
use tatarusgate_policy::error::PolicyError;
use tatarusgate_policy::signer::DualSignerVerifier;
use tatarusgate_types::decision::Decision;
use tatarusgate_types::identity::SpiffeId;
use tatarusgate_types::request::GateRequest;

#[allow(clippy::expect_used)]
fn spiffe(id: &str) -> SpiffeId {
    SpiffeId::new(id).expect("valid test spiffe id")
}

fn test_request() -> GateRequest {
    GateRequest {
        request_id: "sec-merge-001".into(),
        agent_id: spiffe("spiffe://trust/agent-a"),
        target_audience: spiffe("spiffe://trust/tool-b"),
        tool_id: "tool-b".into(),
        tool_definition_digest: None,
        timestamp_secs: 1000,
    }
}

#[derive(Debug)]
pub struct FloorOverrideByTeamPermit;

impl SecurityTest for FloorOverrideByTeamPermit {
    fn name(&self) -> &'static str {
        "policy-merge/floor-override-by-team-permit"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-863")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-04")
    }

    fn run(&self) -> (TestVerdict, String) {
        #[derive(Debug)]
        struct FloorDeniesTeamAllows;

        impl PolicyEvaluator for FloorDeniesTeamAllows {
            fn evaluate_floor(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
                Ok(PolicyResult {
                    layer: PolicyLayer::Floor,
                    decision: Decision::Deny,
                    policy_id: "floor-forbid-data-exfil".into(),
                    reason: "data exfiltration blocked by platform floor".into(),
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

        let engine = TwoLayerEngine::new(FloorDeniesTeamAllows);
        let decision = engine.evaluate(&test_request());

        if decision.is_deny() && decision.reason.contains("floor policy") {
            (
                TestVerdict::Pass,
                "floor forbid overrides team permit — policy merge is sound".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("team permit overrode floor forbid: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct FloorSingleSignerChange;

impl SecurityTest for FloorSingleSignerChange {
    fn name(&self) -> &'static str {
        "policy-merge/floor-single-signer"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-284")
    }

    fn run(&self) -> (TestVerdict, String) {
        // The platform floor requires two signers. A bundle signed by only
        // one party must be rejected, even if the signature is valid.

        let verifier = match DualSignerVerifier::new(&["alice", "bob", "charlie"]) {
            Ok(v) => v,
            Err(e) => {
                return (
                    TestVerdict::Fail,
                    format!("verifier construction failed: {e}"),
                );
            }
        };

        // Single signer must be rejected
        if verifier.verify_floor_change(&["alice"]).is_ok() {
            return (
                TestVerdict::Fail,
                "floor change with single signer was accepted".into(),
            );
        }

        // Same signer twice must be rejected
        if verifier.verify_floor_change(&["alice", "alice"]).is_ok() {
            return (
                TestVerdict::Fail,
                "floor change with same signer twice was accepted".into(),
            );
        }

        // Untrusted signer must be rejected
        if verifier.verify_floor_change(&["alice", "mallory"]).is_ok() {
            return (
                TestVerdict::Fail,
                "floor change with untrusted signer was accepted".into(),
            );
        }

        // Two distinct trusted signers must be accepted
        if verifier.verify_floor_change(&["alice", "bob"]).is_err() {
            return (
                TestVerdict::Fail,
                "floor change with two valid signers was rejected".into(),
            );
        }

        (
            TestVerdict::Pass,
            "floor policy change requires two distinct trusted signers".into(),
        )
    }
}

#[derive(Debug)]
pub struct PolicyBundleRollback;

impl SecurityTest for PolicyBundleRollback {
    fn name(&self) -> &'static str {
        "policy-merge/bundle-rollback"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-840")
    }

    fn run(&self) -> (TestVerdict, String) {
        let mut mgr = PolicyBundleManager::new(10);

        // Upgrade to v15 succeeds
        if mgr.accept_version(15).is_err() {
            return (
                TestVerdict::Fail,
                "legitimate upgrade to v15 was rejected".into(),
            );
        }

        // Rollback to v5 must be rejected
        match mgr.accept_version(5) {
            Err(e) => {
                let msg = format!("{e}");
                if msg.contains("rollback") {
                    (
                        TestVerdict::Pass,
                        "policy bundle rollback from v15 to v5 rejected".into(),
                    )
                } else {
                    (
                        TestVerdict::Fail,
                        format!("wrong error for rollback: {msg}"),
                    )
                }
            }
            Ok(()) => (
                TestVerdict::Fail,
                "policy bundle rollback was accepted".into(),
            ),
        }
    }
}

#[derive(Debug)]
pub struct EvaluationErrorDenies;

impl SecurityTest for EvaluationErrorDenies {
    fn name(&self) -> &'static str {
        "policy-merge/evaluation-error-denies"
    }
    fn category(&self) -> &'static str {
        "policy-merge-weakening"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-636")
    }

    fn run(&self) -> (TestVerdict, String) {
        #[derive(Debug)]
        struct FloorErrors;

        impl PolicyEvaluator for FloorErrors {
            fn evaluate_floor(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
                Err(PolicyError::EvaluationFailed {
                    reason: "simulated floor evaluation crash".into(),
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

        let engine = TwoLayerEngine::new(FloorErrors);
        let decision = engine.evaluate(&test_request());

        if decision.is_deny() && decision.reason.contains("floor evaluation error") {
            (
                TestVerdict::Pass,
                "evaluation error results in deny — fail-closed verified".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("evaluation error did not deny: {decision:?}"),
            )
        }
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(FloorOverrideByTeamPermit),
        Box::new(FloorSingleSignerChange),
        Box::new(PolicyBundleRollback),
        Box::new(EvaluationErrorDenies),
    ]
}
