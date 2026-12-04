use serde::{Deserialize, Serialize};

use crate::identity::SpiffeId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationToken {
    pub issuer: SpiffeId,
    pub subject: SpiffeId,
    pub audience: SpiffeId,
    pub issued_at: u64,
    pub expires_at: u64,
    pub key_binding: Option<KeyBinding>,
    pub delegation_chain: Vec<DelegationHop>,
    pub hop_budget: u8,
}

impl DelegationToken {
    #[must_use]
    pub const fn is_expired(&self, now_secs: u64, clock_skew_secs: u64) -> bool {
        now_secs > self.expires_at.saturating_add(clock_skew_secs)
    }

    #[must_use]
    pub fn audience_matches(&self, target: &SpiffeId) -> bool {
        self.audience == *target
    }

    #[must_use]
    pub const fn has_key_binding(&self) -> bool {
        self.key_binding.is_some()
    }

    #[must_use]
    pub const fn lifetime_secs(&self) -> u64 {
        self.expires_at.saturating_sub(self.issued_at)
    }

    #[must_use]
    pub const fn exceeds_max_lifetime(&self, max_secs: u64) -> bool {
        self.lifetime_secs() > max_secs
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KeyBinding {
    pub algorithm: String,
    pub thumbprint: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DelegationHop {
    pub from: SpiffeId,
    pub to: SpiffeId,
    pub timestamp: u64,
}

pub const MAX_TOKEN_LIFETIME_SECS: u64 = 60;
pub const MAX_CLOCK_SKEW_SECS: u64 = 5;
