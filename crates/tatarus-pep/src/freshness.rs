//! Classify verified gateway targets for the shared revocation policy.

use tatarus_core::Effect;
use tatarus_revocation::Operation;

use crate::call::Target;

pub use tatarus_revocation::Freshness;

impl From<&Target> for Operation {
    fn from(target: &Target) -> Self {
        if target.is_new_delegation() {
            return Self::NewDelegation;
        }
        if target.is_high_impact() {
            return Self::HighImpact;
        }
        match target.effect {
            Effect::ReadOnly => Self::ReadOnly,
            Effect::Additive => Self::AdditiveInternalWrite,
            Effect::Destructive => Self::DestructiveWrite,
        }
    }
}
