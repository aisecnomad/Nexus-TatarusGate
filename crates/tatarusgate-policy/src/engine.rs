use tatarusgate_types::decision::{Decision, GateDecision};
use tatarusgate_types::request::{GateRequest, GateStage};

use crate::error::PolicyError;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyLayer {
    Floor,
    Team,
}

#[derive(Debug, Clone)]
pub struct PolicyResult {
    pub layer: PolicyLayer,
    pub decision: Decision,
    pub policy_id: String,
    pub reason: String,
}

pub trait PolicyEvaluator: std::fmt::Debug + Send + Sync {
    fn evaluate_floor(&self, request: &GateRequest) -> Result<PolicyResult, PolicyError>;
    fn evaluate_team(&self, request: &GateRequest) -> Result<PolicyResult, PolicyError>;
}

/// Two-layer policy evaluation with fail-closed semantics.
///
/// Invariants enforced:
/// 1. Floor forbid is absolute — a team permit cannot override it
/// 2. Any evaluation error is a deny
/// 3. Engine unavailability is a deny
/// 4. Engine timeout is a deny
#[derive(Debug)]
pub struct TwoLayerEngine<E: PolicyEvaluator> {
    evaluator: E,
}

impl<E: PolicyEvaluator> TwoLayerEngine<E> {
    #[must_use]
    pub const fn new(evaluator: E) -> Self {
        Self { evaluator }
    }

    /// Evaluate a request through both policy layers.
    ///
    /// The floor layer runs first. If the floor denies, the team layer
    /// is never consulted and the request is denied. If the floor
    /// evaluation errors, the request is denied. If the team layer
    /// errors, the request is denied.
    pub fn evaluate(&self, request: &GateRequest) -> GateDecision {
        let floor_result = match self.evaluator.evaluate_floor(request) {
            Ok(result) => result,
            Err(e) => {
                return GateDecision::deny(
                    request.request_id.clone(),
                    GateStage::Authorize,
                    format!("floor evaluation error (denied): {e}"),
                );
            }
        };

        if floor_result.decision == Decision::Deny {
            return GateDecision::deny(
                request.request_id.clone(),
                GateStage::Authorize,
                format!(
                    "floor policy {} denied: {}",
                    floor_result.policy_id, floor_result.reason
                ),
            );
        }

        let team_result = match self.evaluator.evaluate_team(request) {
            Ok(result) => result,
            Err(e) => {
                return GateDecision::deny(
                    request.request_id.clone(),
                    GateStage::Authorize,
                    format!("team evaluation error (denied): {e}"),
                );
            }
        };

        if team_result.decision == Decision::Deny {
            return GateDecision::deny(
                request.request_id.clone(),
                GateStage::Authorize,
                format!(
                    "team policy {} denied: {}",
                    team_result.policy_id, team_result.reason
                ),
            );
        }

        GateDecision::allow(request.request_id.clone(), GateStage::Authorize)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use tatarusgate_types::identity::SpiffeId;

    fn test_request() -> GateRequest {
        GateRequest {
            request_id: "test-001".into(),
            agent_id: SpiffeId::new("spiffe://trust/agent-a").expect("valid spiffe id"),
            target_audience: SpiffeId::new("spiffe://trust/tool-b").expect("valid spiffe id"),
            tool_id: "tool-b".into(),
            tool_definition_digest: None,
            timestamp_secs: 1000,
        }
    }

    #[derive(Debug)]
    struct MockEvaluator {
        floor: Result<PolicyResult, PolicyError>,
        team: Result<PolicyResult, PolicyError>,
    }

    impl PolicyEvaluator for MockEvaluator {
        fn evaluate_floor(&self, _request: &GateRequest) -> Result<PolicyResult, PolicyError> {
            match &self.floor {
                Ok(r) => Ok(r.clone()),
                Err(e) => Err(PolicyError::EvaluationFailed {
                    reason: e.to_string(),
                }),
            }
        }

        fn evaluate_team(&self, _request: &GateRequest) -> Result<PolicyResult, PolicyError> {
            match &self.team {
                Ok(r) => Ok(r.clone()),
                Err(e) => Err(PolicyError::EvaluationFailed {
                    reason: e.to_string(),
                }),
            }
        }
    }

    fn allow_result(layer: PolicyLayer) -> PolicyResult {
        PolicyResult {
            layer,
            decision: Decision::Allow,
            policy_id: "test-policy".into(),
            reason: String::new(),
        }
    }

    fn deny_result(layer: PolicyLayer) -> PolicyResult {
        PolicyResult {
            layer,
            decision: Decision::Deny,
            policy_id: "test-forbid".into(),
            reason: "forbidden by policy".into(),
        }
    }

    fn error_result() -> Result<PolicyResult, PolicyError> {
        Err(PolicyError::EvaluationFailed {
            reason: "type error in policy".into(),
        })
    }

    #[test]
    fn both_allow_permits() {
        let engine = TwoLayerEngine::new(MockEvaluator {
            floor: Ok(allow_result(PolicyLayer::Floor)),
            team: Ok(allow_result(PolicyLayer::Team)),
        });
        let decision = engine.evaluate(&test_request());
        assert!(!decision.is_deny());
    }

    #[test]
    fn floor_deny_overrides_team_allow() {
        let engine = TwoLayerEngine::new(MockEvaluator {
            floor: Ok(deny_result(PolicyLayer::Floor)),
            team: Ok(allow_result(PolicyLayer::Team)),
        });
        let decision = engine.evaluate(&test_request());
        assert!(decision.is_deny());
        assert!(
            decision.reason.contains("floor policy"),
            "reason should cite floor: {}",
            decision.reason
        );
    }

    #[test]
    fn floor_error_denies() {
        let engine = TwoLayerEngine::new(MockEvaluator {
            floor: error_result(),
            team: Ok(allow_result(PolicyLayer::Team)),
        });
        let decision = engine.evaluate(&test_request());
        assert!(decision.is_deny());
        assert!(
            decision.reason.contains("floor evaluation error"),
            "reason should cite error: {}",
            decision.reason
        );
    }

    #[test]
    fn team_error_denies() {
        let engine = TwoLayerEngine::new(MockEvaluator {
            floor: Ok(allow_result(PolicyLayer::Floor)),
            team: error_result(),
        });
        let decision = engine.evaluate(&test_request());
        assert!(decision.is_deny());
        assert!(
            decision.reason.contains("team evaluation error"),
            "reason should cite error: {}",
            decision.reason
        );
    }

    #[test]
    fn team_deny_denies() {
        let engine = TwoLayerEngine::new(MockEvaluator {
            floor: Ok(allow_result(PolicyLayer::Floor)),
            team: Ok(deny_result(PolicyLayer::Team)),
        });
        let decision = engine.evaluate(&test_request());
        assert!(decision.is_deny());
    }
}
