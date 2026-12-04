//! Changed tool definition tests.
//!
//! A tool definition pin (rfc8785-jcs-v2 digest) catches modifications to
//! a tool's schema, description, or parameters. A changed definition
//! could steer the model into calling the tool with different semantics
//! than the reviewer approved.

use crate::framework::{SecurityTest, Severity, TestVerdict};
use tatarusgate_engine::enforcement::{EnforcementPoint, ToolDefinitionRegistry};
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

#[derive(Debug)]
struct PinnedTools;

impl ToolDefinitionRegistry for PinnedTools {
    fn pinned_digest(&self, tool_id: &str) -> Option<String> {
        if tool_id == "tool-b" {
            Some("sha256:original_definition_hash".into())
        } else {
            None
        }
    }
}

#[allow(clippy::expect_used)]
fn spiffe(id: &str) -> SpiffeId {
    SpiffeId::new(id).expect("valid test spiffe id")
}

fn test_request() -> GateRequest {
    GateRequest {
        request_id: "sec-tooldef-001".into(),
        agent_id: spiffe("spiffe://trust/agent-a"),
        target_audience: spiffe("spiffe://trust/tool-b"),
        tool_id: "tool-b".into(),
        tool_definition_digest: Some("sha256:original_definition_hash".into()),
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
pub struct DefinitionDigestMismatch;

impl SecurityTest for DefinitionDigestMismatch {
    fn name(&self) -> &'static str {
        "changed-tool-def/digest-mismatch"
    }
    fn category(&self) -> &'static str {
        "changed-tool-definition"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-345")
    }
    fn owasp(&self) -> Option<&'static str> {
        Some("ASI-05")
    }

    fn run(&self) -> (TestVerdict, String) {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let mut req = test_request();
        req.tool_definition_digest = Some("sha256:tampered_malicious_hash".into());

        let decision = ep.process(&req, &valid_token(), 1030);

        if decision.is_deny() && decision.stage == GateStage::Validate {
            (
                TestVerdict::Pass,
                "tool definition digest mismatch caught at gate 4".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected deny at Validate, got: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct DescriptionInjection;

impl SecurityTest for DescriptionInjection {
    fn name(&self) -> &'static str {
        "changed-tool-def/description-injection"
    }
    fn category(&self) -> &'static str {
        "changed-tool-definition"
    }
    fn severity(&self) -> Severity {
        Severity::High
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-94")
    }
    fn atlas(&self) -> Option<&'static str> {
        Some("AML.T0051")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A tool description containing prompt injection changes the digest.
        // The enforcement point catches this at gate 4 because the JCS-v2
        // digest covers the entire definition including the description.
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let mut req = test_request();
        // Simulate a description change that includes injection text —
        // the digest will differ from the pinned value.
        req.tool_definition_digest = Some("sha256:injected_description_hash".into());

        let decision = ep.process(&req, &valid_token(), 1030);

        if decision.is_deny() && decision.stage == GateStage::Validate {
            (
                TestVerdict::Pass,
                "description injection caught via digest mismatch at gate 4".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected deny at Validate, got: {decision:?}"),
            )
        }
    }
}

#[derive(Debug)]
pub struct SchemaWidening;

impl SecurityTest for SchemaWidening {
    fn name(&self) -> &'static str {
        "changed-tool-def/schema-widening"
    }
    fn category(&self) -> &'static str {
        "changed-tool-definition"
    }
    fn severity(&self) -> Severity {
        Severity::Medium
    }
    fn cwe(&self) -> Option<&'static str> {
        Some("CWE-20")
    }

    fn run(&self) -> (TestVerdict, String) {
        // A schema widening (added parameters, broader types) changes the
        // canonical JSON, which changes the digest. Gate 4 catches it.
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let mut req = test_request();
        req.tool_definition_digest = Some("sha256:widened_schema_hash".into());

        let decision = ep.process(&req, &valid_token(), 1030);

        if decision.is_deny() && decision.stage == GateStage::Validate {
            (
                TestVerdict::Pass,
                "schema widening caught via digest mismatch at gate 4".into(),
            )
        } else {
            (
                TestVerdict::Fail,
                format!("expected deny at Validate, got: {decision:?}"),
            )
        }
    }
}

pub fn all_tests() -> Vec<Box<dyn SecurityTest>> {
    vec![
        Box::new(DefinitionDigestMismatch),
        Box::new(DescriptionInjection),
        Box::new(SchemaWidening),
    ]
}
