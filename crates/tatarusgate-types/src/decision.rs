use serde::{Deserialize, Serialize};

use crate::request::GateStage;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Decision {
    Allow,
    Deny,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GateDecision {
    pub request_id: String,
    pub decision: Decision,
    pub stage: GateStage,
    pub reason: String,
    pub timestamp_secs: u64,
}

impl GateDecision {
    #[must_use]
    pub const fn deny(request_id: String, stage: GateStage, reason: String) -> Self {
        Self {
            request_id,
            decision: Decision::Deny,
            stage,
            reason,
            timestamp_secs: 0,
        }
    }

    #[must_use]
    pub const fn allow(request_id: String, stage: GateStage) -> Self {
        Self {
            request_id,
            decision: Decision::Allow,
            stage,
            reason: String::new(),
            timestamp_secs: 0,
        }
    }

    #[must_use]
    pub fn is_deny(&self) -> bool {
        self.decision == Decision::Deny
    }
}
