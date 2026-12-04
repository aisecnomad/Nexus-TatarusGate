use thiserror::Error;

#[derive(Debug, Error)]
pub enum GateError {
    #[error("authentication failed: {reason}")]
    AuthenticationFailed { reason: String },

    #[error("token validation failed: {reason}")]
    TokenValidationFailed { reason: String },

    #[error("authorization denied: {reason}")]
    AuthorizationDenied { reason: String },

    #[error("policy evaluation error: {reason}")]
    PolicyEvaluationError { reason: String },

    #[error("audience mismatch: token audience {token_audience} does not match target {target}")]
    AudienceMismatch {
        token_audience: String,
        target: String,
    },

    #[error("token expired: expired at {expired_at}")]
    TokenExpired { expired_at: u64 },

    #[error("token revoked: entity {entity}")]
    TokenRevoked { entity: String },

    #[error("key binding missing: token has no cnf claim")]
    KeyBindingMissing,

    #[error("key binding mismatch: proof of possession failed")]
    KeyBindingMismatch,

    #[error("delegation chain invalid: {reason}")]
    DelegationChainInvalid { reason: String },

    #[error("tool definition changed: {tool_id} digest mismatch")]
    ToolDefinitionChanged { tool_id: String },

    #[error("internal error: {0}")]
    Internal(String),
}

impl GateError {
    #[must_use]
    pub const fn is_security_relevant(&self) -> bool {
        !matches!(self, Self::Internal(_))
    }
}
