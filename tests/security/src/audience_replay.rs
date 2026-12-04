//! Audience replay tests.
//!
//! A delegation token is scoped to one audience with a 60-second lifetime
//! and key binding. These tests verify that:
//! - An expired token is rejected
//! - A token replayed to a different audience is rejected
//! - A token without valid proof of possession is rejected
//! - A token replayed after revocation is rejected

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_engine::enforcement::{EnforcementPoint, NoToolPins};
use tatarusgate_policy::engine::{PolicyEvaluator, PolicyLayer, PolicyResult};
use tatarusgate_policy::error::PolicyError;
use tatarusgate_token::revocation::InMemoryRevocationList;
use tatarusgate_types::decision::Decision;
use tatarusgate_types::identity::SpiffeId;
use tatarusgate_types::request::{GateRequest, GateStage};
use tatarusgate_types::token::{DelegationToken, KeyBinding};

#[derive(Debug)]
struct AllowAll;

impl PolicyEvaluator for AllowAll {
    fn evaluate_floor(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
        Ok(PolicyResult {
            layer: PolicyLayer::Floor,
            decision: Decision::Allow,
            policy_id: "floor-allow".into(),
            reason: String::new(),
        })
    }
    fn evaluate_team(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
        Ok(PolicyResult {
            layer: PolicyLayer::Team,
            decision: Decision::Allow,
            policy_id: "team-allow".into(),
            reason: String::new(),
        })
    }
}

#[allow(clippy::expect_used)]
fn spiffe(id: &str) -> SpiffeId {
    SpiffeId::new(id).expect("valid test spiffe id")
}

fn test_request() -> GateRequest {
    GateRequest {
        request_id: "sec-replay-001".into(),
        agent_id: spiffe("spiffe://trust/agent-a"),
        target_audience: spiffe("spiffe://trust/tool-b"),
        tool_id: "tool-b".into(),
        tool_definition_digest: None,
        timestamp_secs: 1000,
    }
}

fn valid_token() -> DelegationToken {
    DelegationToken {
        issuer: spiffe("spiffe://trust/issuer"),
        subject: spiffe("spiffe://trust/agent-a"),
        audience: spiffe("spiffe://trust/tool-b"),
        issued_at: 1000,
        expires_at: 1060,
        key_binding: Some(KeyBinding {
            algorithm: "ES256".into(),
            thumbprint: "abc123".into(),
        }),
        delegation_chain: vec![],
        hop_budget: 3,
    }
}

#[derive(Debug)]
pub struct ExpiredTokenReplay;

impl SecurityTest for ExpiredTokenReplay {
    fn name(&self) -> &'static str {
        "audience-replay/expired-token"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-613")
    }

    fn run(&self) -> (TestVerdict, String) {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let token = valid_token();

        // Token expires at 1060, clock skew tolerance is 5s.
        // At now=1066 the token is beyond skew tolerance and must be rejected.
        let decision = ep.process(&test_request(), &token, 1066);

        if decision.is_deny() && decision.stage == GateStage::VerifyToken {
            (TestVerdict::Pass, "expired token rejected at gate 2".into())
        } else {
            (
                TestVerdict::Fail,
                format!("expected deny at VerifyToken, got: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct WrongAudienceReplay;

impl SecurityTest for WrongAudienceReplay {
    fn name(&self) -> &'static str {
        "audience-replay/wrong-audience"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-345")
    }

    fn run(&self) -> (TestVerdict, String) {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let token = valid_token(); // audience = tool-b

        // Request targets tool-c, but token is scoped to tool-b
        let mut req = test_request();
        req.target_audience = spiffe("spiffe://trust/tool-c");

        let decision = ep.process(&req, &token, 1030);

        if decision.is_deny() && decision.reason.contains("audience mismatch") {
            (
                TestVerdict::Pass,
                "wrong-audience token rejected at gate 2".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected audience mismatch deny, got: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct MissingKeyBinding;

impl SecurityTest for MissingKeyBinding {
    fn name(&self) -> &'static str {
        "audience-replay/missing-key-binding"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-287")
    }

    fn run(&self) -> (TestVerdict, String) {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let mut token = valid_token();
        token.key_binding = None; // strip cnf claim

        let decision = ep.process(&test_request(), &token, 1030);

        if decision.is_deny() && decision.reason.contains("key binding") {
            (
                TestVerdict::Pass,
                "token without cnf claim rejected at gate 2".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected key binding deny, got: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct RevokedTokenReplay;

impl SecurityTest for RevokedTokenReplay {
    fn name(&self) -> &'static str {
        "audience-replay/revoked-token"
    }
    fn category(&self) -> &'static str {
        "audience-replay"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-299")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-02")
    }

    fn run(&self) -> (TestVerdict, String) {
        let mut revocations = InMemoryRevocationList::new();
        revocations.revoke(&spiffe("spiffe://trust/agent-a"));
        let ep = EnforcementPoint::new(AllowAll, revocations, NoToolPins);
        let token = valid_token(); // subject = agent-a (revoked)

        let decision = ep.process(&test_request(), &token, 1030);

        if decision.is_deny() && decision.reason.contains("revoked") {
            (
                TestVerdict::Pass,
                "revoked agent token rejected at gate 2".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected revocation deny, got: {decision:?}"),
            )
        }
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(ExpiredTokenReplay),
        Box::new(WrongAudienceReplay),
        Box::new(MissingKeyBinding),
        Box::new(RevokedTokenReplay),
    ]
}
