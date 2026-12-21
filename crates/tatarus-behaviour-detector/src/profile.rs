//! Detection profiles: the fixed thresholds a deployment configures.

use serde::{Deserialize, Serialize};

/// Why a profile was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProfileError {
    /// `max_calls_per_tree` was set to zero.
    #[error("max_calls_per_tree must be >= 1, got {0}")]
    ZeroStepBudget(u64),
    /// `max_calls_per_window` was set to zero.
    #[error("max_calls_per_window must be >= 1, got {0}")]
    ZeroFrequency(u64),
    /// `frequency_window_ms` was below the 1-second minimum.
    #[error("frequency_window_ms must be >= 1000, got {0}")]
    WindowTooShort(u64),
    /// `max_consecutive_same_tool` was set to zero.
    #[error("max_consecutive_same_tool must be >= 1, got {0}")]
    ZeroRepetition(u64),
    #[error("max_identical_calls must be >= 1, got {0}")]
    /// `max_identical_calls` was set to zero.
    ZeroLoopThreshold(u64),
    /// `max_concurrent_calls` was set to zero.
    #[error("max_concurrent_calls must be >= 1, got {0}")]
    ZeroConcurrency(u64),
}

/// The fixed thresholds the behaviour detector enforces for one tree.
///
/// Every field is a hard limit. A deployment sets these in its
/// configuration; the defaults are deliberately conservative.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// The most calls a tree may make in its lifetime (the step budget).
    /// Architecture specification: "default: 200 calls".
    pub max_calls_per_tree: u64,

    /// The most calls allowed in a sliding window of
    /// [`Self::frequency_window_ms`] milliseconds.
    pub max_calls_per_window: u64,

    /// The width of the frequency window, in milliseconds.
    pub frequency_window_ms: u64,

    /// The most consecutive calls to the same tool name.
    pub max_consecutive_same_tool: u64,

    /// The most times the same (tool, argument_digest) pair may appear
    /// in one tree.
    pub max_identical_calls: u64,

    /// The most calls that may be in flight at once for one tree.
    pub max_concurrent_calls: u64,
}

impl Profile {
    /// Validates a profile. Every threshold must be at least 1, and the
    /// frequency window must be at least 1 second.
    ///
    /// # Errors
    /// Returns the first violated constraint.
    pub fn validate(&self) -> Result<(), ProfileError> {
        if self.max_calls_per_tree < 1 {
            return Err(ProfileError::ZeroStepBudget(self.max_calls_per_tree));
        }
        if self.max_calls_per_window < 1 {
            return Err(ProfileError::ZeroFrequency(self.max_calls_per_window));
        }
        if self.frequency_window_ms < 1_000 {
            return Err(ProfileError::WindowTooShort(self.frequency_window_ms));
        }
        if self.max_consecutive_same_tool < 1 {
            return Err(ProfileError::ZeroRepetition(self.max_consecutive_same_tool));
        }
        if self.max_identical_calls < 1 {
            return Err(ProfileError::ZeroLoopThreshold(self.max_identical_calls));
        }
        if self.max_concurrent_calls < 1 {
            return Err(ProfileError::ZeroConcurrency(self.max_concurrent_calls));
        }
        Ok(())
    }
}

/// The default profile for Release 1a.
///
/// Conservative: 200 calls per tree, 20 calls in any 10 s window, at most
/// 5 consecutive calls to the same tool, at most 3 identical
/// (tool + arguments) calls, and at most 10 concurrent calls.
pub const DEFAULT_PROFILE: Profile = Profile {
    max_calls_per_tree: 200,
    max_calls_per_window: 20,
    frequency_window_ms: 10_000,
    max_consecutive_same_tool: 5,
    max_identical_calls: 3,
    max_concurrent_calls: 10,
};

/// Bounded profile for a signed first-party batch read. The time window,
/// concurrency ceiling and total tree budget stay identical to the default.
pub const BATCHED_READ_PROFILE: Profile = Profile {
    max_consecutive_same_tool: 10,
    max_identical_calls: 5,
    ..DEFAULT_PROFILE
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_default_profile_validates() {
        DEFAULT_PROFILE.validate().unwrap();
        BATCHED_READ_PROFILE.validate().unwrap();
    }

    #[test]
    fn zero_thresholds_are_refused() {
        let mut p = DEFAULT_PROFILE;
        p.max_calls_per_tree = 0;
        assert!(matches!(p.validate(), Err(ProfileError::ZeroStepBudget(0))));
        p = DEFAULT_PROFILE;
        p.max_calls_per_window = 0;
        assert!(matches!(p.validate(), Err(ProfileError::ZeroFrequency(0))));
        p = DEFAULT_PROFILE;
        p.frequency_window_ms = 999;
        assert!(matches!(
            p.validate(),
            Err(ProfileError::WindowTooShort(999))
        ));
    }
}
