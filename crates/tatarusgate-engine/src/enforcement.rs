use tatarusgate_policy::engine::{PolicyEvaluator, TwoLayerEngine};
use tatarusgate_token::revocation::RevocationChecker;
use tatarusgate_token::validator::TokenValidator;
use tatarusgate_types::decision::GateDecision;
use tatarusgate_types::error::GateError;
use tatarusgate_types::request::{GateRequest, GateStage};
use tatarusgate_types::token::DelegationToken;

/// Provides the pinned digest for a tool definition.
///
/// At gate 4 (Validate), the enforcement point compares the request's
/// `tool_definition_digest` against the pinned value from this registry.
/// A mismatch means the tool's schema, description, or parameters changed
/// since the pin was set — a potential supply-chain attack via MCP server.
pub trait ToolDefinitionRegistry: std::fmt::Debug + Send + Sync {
    fn pinned_digest(&self, tool_id: &str) -> Option<String>;
}

/// A registry that holds no pins. Gate 4 is a pass-through.
#[derive(Debug, Default)]
pub struct NoToolPins;

impl ToolDefinitionRegistry for NoToolPins {
    fn pinned_digest(&self, _tool_id: &str) -> Option<String> {
        None
    }
}

/// An in-memory tool definition registry for testing and local use.
#[derive(Debug, Default)]
pub struct InMemoryToolRegistry {
    pins: Vec<(String, String)>,
}

impl InMemoryToolRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    pub fn pin(&mut self, tool_id: &str, digest: &str) {
        self.pins.retain(|(id, _)| id != tool_id);
        self.pins.push((tool_id.to_string(), digest.to_string()));
    }

    pub fn unpin(&mut self, tool_id: &str) {
        self.pins.retain(|(id, _)| id != tool_id);
    }
}

impl ToolDefinitionRegistry for InMemoryToolRegistry {
    fn pinned_digest(&self, tool_id: &str) -> Option<String> {
        self.pins
            .iter()
            .find(|(id, _)| id == tool_id)
            .map(|(_, digest)| digest.clone())
    }
}

pub struct EnforcementPoint<E: PolicyEvaluator, R: RevocationChecker, T: ToolDefinitionRegistry> {
    policy_engine: TwoLayerEngine<E>,
    token_validator: TokenValidator<R>,
    tool_registry: T,
}

impl<E: PolicyEvaluator, R: RevocationChecker, T: ToolDefinitionRegistry>
    EnforcementPoint<E, R, T>
{
    #[must_use]
    pub const fn new(evaluator: E, revocation: R, tool_registry: T) -> Self {
        Self {
            policy_engine: TwoLayerEngine::new(evaluator),
            token_validator: TokenValidator::new(revocation),
            tool_registry,
        }
    }

    /// Process a request through the eight-gate lifecycle.
    ///
    /// Gates currently enforced:
    /// - Gate 2 (Verify Token): token validation (expiry, audience, cnf,
    ///   revocation, delegation chain, hop budget)
    /// - Gate 4 (Validate): tool definition digest verification
    /// - Gate 5 (Authorize): two-layer policy evaluation
    ///
    /// Gates 1, 3, 6-8 require additional components not yet wired.
    ///
    /// Every error path results in a deny decision. There is no fallback
    /// to permit. This is the fundamental security invariant.
    pub fn process(
        &self,
        request: &GateRequest,
        token: &DelegationToken,
        now_secs: u64,
    ) -> GateDecision {
        // Gate 2: Verify Token
        if let Err(e) = self
            .token_validator
            .validate(token, &request.target_audience, now_secs)
        {
            return Self::deny_from_error(request, GateStage::VerifyToken, &e);
        }

        // Gate 4: Validate (tool definition digest)
        if let Some(decision) = self.check_tool_definition(request) {
            return decision;
        }

        // Gate 5: Authorize (policy evaluation)
        let policy_decision = self.policy_engine.evaluate(request);
        if policy_decision.is_deny() {
            return policy_decision;
        }

        // Gates 1,3,6,7,8 are pass-through until their components land
        GateDecision::allow(request.request_id.clone(), GateStage::Dispatch)
    }

    fn check_tool_definition(&self, request: &GateRequest) -> Option<GateDecision> {
        let pinned = self.tool_registry.pinned_digest(&request.tool_id)?;

        match &request.tool_definition_digest {
            Some(presented) if presented == &pinned => None,
            Some(presented) => Some(GateDecision::deny(
                request.request_id.clone(),
                GateStage::Validate,
                format!(
                    "tool definition changed: {} digest mismatch (pinned: {}, presented: {})",
                    request.tool_id, pinned, presented
                ),
            )),
            None => Some(GateDecision::deny(
                request.request_id.clone(),
                GateStage::Validate,
                format!(
                    "tool definition digest required for {} but not provided",
                    request.tool_id
                ),
            )),
        }
    }

    fn deny_from_error(request: &GateRequest, stage: GateStage, error: &GateError) -> GateDecision {
        GateDecision::deny(request.request_id.clone(), stage, format!("{error}"))
    }
}

impl<E: PolicyEvaluator, R: RevocationChecker, T: ToolDefinitionRegistry> std::fmt::Debug
    for EnforcementPoint<E, R, T>
{
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EnforcementPoint").finish()
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use tatarusgate_policy::engine::{PolicyLayer, PolicyResult};
    use tatarusgate_policy::error::PolicyError;
    use tatarusgate_token::revocation::InMemoryRevocationList;
    use tatarusgate_types::decision::Decision;
    use tatarusgate_types::identity::SpiffeId;
    use tatarusgate_types::token::KeyBinding;

    fn spiffe(id: &str) -> SpiffeId {
        SpiffeId::new(id).expect("valid spiffe id")
    }

    fn test_request() -> GateRequest {
        GateRequest {
            request_id: "req-001".into(),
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
    struct FloorDenies;

    impl PolicyEvaluator for FloorDenies {
        fn evaluate_floor(&self, _req: &GateRequest) -> Result<PolicyResult, PolicyError> {
            Ok(PolicyResult {
                layer: PolicyLayer::Floor,
                decision: Decision::Deny,
                policy_id: "floor-forbid-data-exfil".into(),
                reason: "data exfiltration blocked".into(),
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
                Some("sha256:abc123def456".into())
            } else {
                None
            }
        }
    }

    #[test]
    fn valid_request_allowed() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let decision = ep.process(&test_request(), &valid_token(), 1030);
        assert!(!decision.is_deny());
    }

    #[test]
    fn expired_token_denied_at_gate_2() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let decision = ep.process(&test_request(), &valid_token(), 1070);
        assert!(decision.is_deny());
        assert_eq!(decision.stage, GateStage::VerifyToken);
    }

    #[test]
    fn wrong_audience_denied_at_gate_2() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let mut req = test_request();
        req.target_audience = spiffe("spiffe://trust/tool-c");
        let decision = ep.process(&req, &valid_token(), 1030);
        assert!(decision.is_deny());
        assert!(decision.reason.contains("audience mismatch"));
    }

    #[test]
    fn floor_deny_overrides_everything() {
        let ep = EnforcementPoint::new(FloorDenies, InMemoryRevocationList::new(), NoToolPins);
        let decision = ep.process(&test_request(), &valid_token(), 1030);
        assert!(decision.is_deny());
        assert!(decision.reason.contains("floor policy"));
    }

    #[test]
    fn revoked_agent_denied() {
        let mut revocations = InMemoryRevocationList::new();
        revocations.revoke(&spiffe("spiffe://trust/agent-a"));
        let ep = EnforcementPoint::new(AllowAll, revocations, NoToolPins);
        let decision = ep.process(&test_request(), &valid_token(), 1030);
        assert!(decision.is_deny());
        assert!(decision.reason.contains("revoked"));
    }

    #[test]
    fn missing_key_binding_denied() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), NoToolPins);
        let mut token = valid_token();
        token.key_binding = None;
        let decision = ep.process(&test_request(), &token, 1030);
        assert!(decision.is_deny());
        assert!(decision.reason.contains("key binding"));
    }

    #[test]
    fn tool_digest_match_allowed() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let mut req = test_request();
        req.tool_definition_digest = Some("sha256:abc123def456".into());
        let decision = ep.process(&req, &valid_token(), 1030);
        assert!(!decision.is_deny());
    }

    #[test]
    fn tool_digest_mismatch_denied_at_gate_4() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let mut req = test_request();
        req.tool_definition_digest = Some("sha256:tampered999".into());
        let decision = ep.process(&req, &valid_token(), 1030);
        assert!(decision.is_deny());
        assert_eq!(decision.stage, GateStage::Validate);
        assert!(decision.reason.contains("digest mismatch"));
    }

    #[test]
    fn tool_digest_missing_when_pinned_denied_at_gate_4() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let req = test_request(); // no digest
        let decision = ep.process(&req, &valid_token(), 1030);
        assert!(decision.is_deny());
        assert_eq!(decision.stage, GateStage::Validate);
        assert!(decision.reason.contains("digest required"));
    }

    #[test]
    fn unpinned_tool_without_digest_allowed() {
        let ep = EnforcementPoint::new(AllowAll, InMemoryRevocationList::new(), PinnedTools);
        let mut req = test_request();
        req.tool_id = "unpinned-tool".into();
        let decision = ep.process(&req, &valid_token(), 1030);
        assert!(!decision.is_deny());
    }
}
