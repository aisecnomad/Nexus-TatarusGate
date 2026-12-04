use serde::{Deserialize, Serialize};

use crate::identity::SpiffeId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateRequest {
    pub request_id: String,
    pub agent_id: SpiffeId,
    pub target_audience: SpiffeId,
    pub tool_id: String,
    pub tool_definition_digest: Option<String>,
    pub timestamp_secs: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GateStage {
    Authenticate,
    VerifyToken,
    Admit,
    Validate,
    Authorize,
    Inspect,
    Dispatch,
    Record,
}

impl std::fmt::Display for GateStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Authenticate => write!(f, "authenticate"),
            Self::VerifyToken => write!(f, "verify-token"),
            Self::Admit => write!(f, "admit"),
            Self::Validate => write!(f, "validate"),
            Self::Authorize => write!(f, "authorize"),
            Self::Inspect => write!(f, "inspect"),
            Self::Dispatch => write!(f, "dispatch"),
            Self::Record => write!(f, "record"),
        }
    }
}
