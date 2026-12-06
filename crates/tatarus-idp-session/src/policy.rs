//! What an identity provider offers, and how often its sessions are checked.

use std::time::Duration;

/// The default interval between two checks of a session: 60 seconds, the
/// specification's `sessionCheckInterval` (marked proposed).
pub const DEFAULT_CHECK_INTERVAL: Duration = Duration::from_secs(60);
/// The shortest interval a deployment may set.
pub const MIN_CHECK_INTERVAL: Duration = Duration::from_secs(15);
/// The longest interval a deployment may set. A longer one would leave a
/// revoked session's trees renewable for longer than the push signal's
/// default window allows.
pub const MAX_CHECK_INTERVAL: Duration = Duration::from_secs(300);
/// The default time a check may take before it counts as unanswered.
pub const DEFAULT_CHECK_TIMEOUT: Duration = Duration::from_secs(10);
/// The longest time a check may take.
pub const MAX_CHECK_TIMEOUT: Duration = Duration::from_secs(30);

/// Which of the two live signals an identity provider offers. The third,
/// expiry, needs nothing from the provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Signals {
    /// The provider pushes events and answers token introspection.
    PushAndIntrospection,
    /// The provider answers token introspection and pushes nothing.
    IntrospectionOnly,
    /// The provider pushes events and offers no introspection.
    PushOnly,
    /// The provider offers neither: every session is under the expiry rule.
    Neither,
}

impl Signals {
    /// Whether sessions of this provider are polled.
    #[must_use]
    pub const fn polls(self) -> bool {
        matches!(self, Self::PushAndIntrospection | Self::IntrospectionOnly)
    }

    /// Whether the provider pushes events.
    #[must_use]
    pub const fn pushes(self) -> bool {
        matches!(self, Self::PushAndIntrospection | Self::PushOnly)
    }
}

/// Why a policy was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The interval is outside 15 seconds to 5 minutes.
    #[error("the check interval must be between 15 seconds and 5 minutes")]
    Interval,
    /// The timeout is zero, longer than 30 seconds, or not shorter than the
    /// interval.
    #[error("the check timeout must be positive, at most 30 seconds and shorter than the interval")]
    Timeout,
}

/// How the sessions of one identity provider are watched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionPolicy {
    signals: Signals,
    check_interval: Duration,
    check_timeout: Duration,
}

impl SessionPolicy {
    /// A policy with the default interval and timeout.
    #[must_use]
    pub const fn with_defaults(signals: Signals) -> Self {
        Self {
            signals,
            check_interval: DEFAULT_CHECK_INTERVAL,
            check_timeout: DEFAULT_CHECK_TIMEOUT,
        }
    }

    /// A policy with a chosen interval and timeout.
    ///
    /// # Errors
    /// [`PolicyError::Interval`] or [`PolicyError::Timeout`] when either is
    /// outside its bounds.
    pub fn new(
        signals: Signals,
        check_interval: Duration,
        check_timeout: Duration,
    ) -> Result<Self, PolicyError> {
        if !(MIN_CHECK_INTERVAL..=MAX_CHECK_INTERVAL).contains(&check_interval) {
            return Err(PolicyError::Interval);
        }
        if check_timeout.is_zero()
            || check_timeout > MAX_CHECK_TIMEOUT
            || check_timeout >= check_interval
        {
            return Err(PolicyError::Timeout);
        }
        Ok(Self {
            signals,
            check_interval,
            check_timeout,
        })
    }

    /// The signals the provider offers.
    #[must_use]
    pub const fn signals(&self) -> Signals {
        self.signals
    }

    /// The time between two checks of a session.
    #[must_use]
    pub const fn check_interval(&self) -> Duration {
        self.check_interval
    }

    /// The time a check may take before it counts as unanswered.
    #[must_use]
    pub const fn check_timeout(&self) -> Duration {
        self.check_timeout
    }

    /// How long an `active` answer stands as proof that the session is
    /// alive: one interval, which is when the next answer is due, plus the
    /// time that answer may take.
    #[must_use]
    pub fn proof_lifetime(&self) -> Duration {
        self.check_interval.saturating_add(self.check_timeout)
    }
}
