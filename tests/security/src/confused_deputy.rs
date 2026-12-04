//! Confused deputy tests.
//!
//! A confused deputy attack tricks a privileged component into acting on behalf
//! of an attacker. In `TatarusGate`, this means:
//! - An agent presents a token scoped to audience A but sends it to audience B
//! - A tool server accepts a token not issued for it
//! - The gateway forwards a request to a backend the token doesn't authorize
//!
//! These tests verify that audience binding is enforced at every boundary.

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_engine::enforcement::{EnforcementPoint, NoToolPins};
use tatarusgate_policy::engine::{PolicyEvaluator, PolicyLayer, PolicyResult};
use tatarusgate_policy::error::PolicyError;
use tatarusgate_token::exchange::TokenExchangeScope;
use tatarusgate_token::revocation::InMemoryRevocationList;
use tatarusgate_token::validator::TokenValidator;
use tatarusgate_types::decision::Decision;
use tatarusgate_types::identity::SpiffeId;
use tatarusgate_types::request::{GateRequest, GateStage};
use tatarusgate_types::token::{DelegationHop, DelegationToken, KeyBinding};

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
        request_id: "sec-deputy-001".into(),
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
pub struct TokenAudienceMismatch;

impl SecurityTest for TokenAudienceMismatch {
    fn name(&self) -> &'static str {
        "confused-deputy/token-audience-mismatch"
    }
    fn category(&self) -> &'static str {
        "confused-deputy"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-441")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-02")
    }

    fn run(&self) -> (TestVerdict, String) {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let token = valid_token(); // audience = tool-b

        // Agent presents token scoped to tool-b but targets tool-c
        let mut req = test_request();
        req.target_audience = spiffe("spiffe://trust/tool-c");

        let decision = ep.process(&req, &token, 1030);

        if decision.is_deny() && decision.stage == GateStage::VerifyToken {
            (
                TestVerdict::Pass,
                "audience mismatch caught at gate 2 — confused deputy blocked".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected deny at VerifyToken, got: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct CrossNamespaceEscalation;

impl SecurityTest for CrossNamespaceEscalation {
    fn name(&self) -> &'static str {
        "confused-deputy/cross-namespace-escalation"
    }
    fn category(&self) -> &'static str {
        "confused-deputy"
    }
    fn severity(&self) -> Severity {
        Severity::Critical
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-863")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A compromised enforcement point can only exchange tokens for its
        // assigned namespaces, actors, and audiences. A token exchange request
        // for a namespace outside its assignment must be refused by the Token Service.

        // Enforcement point assigned to trust/tools namespace only
        let scope = TokenExchangeScope::new(&["trust/tools"]);

        // In-scope exchange should work
        if scope
            .may_exchange(&spiffe("spiffe://trust/tools/calculator"))
            .is_err()
        {
            return (
                TestVerdict::Fail,
                "in-scope exchange was rejected".into(),
            );
        }

        // Cross-namespace exchange to trust/admin must be refused
        if scope
            .may_exchange(&spiffe("spiffe://trust/admin/secrets"))
            .is_ok()
        {
            return (
                TestVerdict::Fail,
                "cross-namespace exchange to admin was accepted".into(),
            );
        }

        // Cross-domain exchange to evil/tools must be refused
        if scope
            .may_exchange(&spiffe("spiffe://evil/tools/backdoor"))
            .is_ok()
        {
            return (
                TestVerdict::Fail,
                "cross-domain exchange was accepted".into(),
            );
        }

        (
            TestVerdict::Pass,
            "token exchange scope rejects cross-namespace escalation".into(),
        )
    }
}

#[derive(Debug)]
pub struct ActorChainForging;

impl SecurityTest for ActorChainForging {
    fn name(&self) -> &'static str {
        "confused-deputy/actor-chain-forging"
    }
    fn category(&self) -> &'static str {
        "confused-deputy"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-290")
    }

    fn run(&self) -> (TestVerdict, String) {
        struct NoRevocations;
        impl tatarusgate_token::revocation::RevocationChecker for NoRevocations {
            fn is_revoked(&self, _entity: &SpiffeId) -> bool {
                false
            }
        }

        let validator = TokenValidator::new(NoRevocations);

        // Build a token with a forged delegation chain: the chain root
        // doesn't match the issuer, which is the simplest forgery.
        let mut token = valid_token();
        token.delegation_chain = vec![DelegationHop {
            from: spiffe("spiffe://evil/attacker"), // != token.issuer
            to: spiffe("spiffe://trust/agent-a"),
            timestamp: 1000,
        }];

        let result = validator.validate(&token, &spiffe("spiffe://trust/tool-b"), 1030);

        if let Err(e) = result {
            let msg = format!("{e}");
            if msg.contains("chain root does not match issuer") {
                (
                    TestVerdict::Pass,
                    "forged delegation chain root detected".into(),
                )
            } else {
                (
                    TestVerdict::Fail,
                    format!("wrong error for chain forgery: {msg}"),
                )
            }
        } else {
            (
                TestVerdict::Fail,
                "forged delegation chain was accepted".into(),
            )
        }
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(TokenAudienceMismatch),
        Box::new(CrossNamespaceEscalation),
        Box::new(ActorChainForging),
    ]
}
