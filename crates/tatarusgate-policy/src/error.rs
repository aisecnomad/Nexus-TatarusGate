use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy evaluation failed: {reason}")]
    EvaluationFailed { reason: String },

    #[error("malformed policy input: {reason}")]
    MalformedInput { reason: String },

    #[error("policy type error: {reason}")]
    TypeError { reason: String },

    #[error("engine timeout after {timeout_ms}ms")]
    EngineTimeout { timeout_ms: u64 },

    #[error("engine unavailable: {reason}")]
    EngineUnavailable { reason: String },

    #[error("floor policy violated: {policy_id}")]
    FloorViolation { policy_id: String },

    #[error("policy bundle version rollback: have {current}, received {received}")]
    BundleRollback { current: u64, received: u64 },
}

impl PolicyError {
    #[must_use]
    pub const fn is_deny(&self) -> bool {
        true
    }
}
