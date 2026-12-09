#![forbid(unsafe_code)]

//! Circuit breaker for dependency health tracking.
//!
//! Each external dependency (PAP, state store, advisor) gets its own
//! [`CircuitBreaker`]. The breaker transitions through three states:
//!
//! - **Closed**: healthy, all requests pass.
//! - **Open**: tripped after consecutive failures, all requests blocked.
//! - **HalfOpen**: recovery probe — one request passes; success closes,
//!   failure re-opens.
//!
//! No ambient authority: every operation takes the current time as
//! [`UnixMillis`].

use serde::{Deserialize, Serialize};
use tatarus_core::UnixMillis;

/// The three states of a circuit breaker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum State {
    /// Healthy — requests flow normally.
    Closed,
    /// Tripped — requests are blocked until the recovery timeout elapses.
    Open,
    /// One probe request is allowed through to test recovery.
    HalfOpen,
}

/// Configuration for a [`CircuitBreaker`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreakerConfig {
    /// Consecutive failures before the breaker trips.
    pub trip_threshold: u32,
    /// Milliseconds to wait in `Open` before transitioning to `HalfOpen`.
    pub recovery_timeout_ms: i64,
}

impl Default for CircuitBreakerConfig {
    fn default() -> Self {
        Self {
            trip_threshold: 5,
            recovery_timeout_ms: 30_000,
        }
    }
}

/// Tracks the health of a single dependency.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CircuitBreaker {
    config: CircuitBreakerConfig,
    state: State,
    consecutive_failures: u32,
    last_failure_at: Option<UnixMillis>,
    /// Set when transitioning to HalfOpen; cleared on success or re-open.
    probe_in_flight: bool,
}

/// The result of an `is_allowed` check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Allowance {
    /// The request may proceed normally.
    Permitted,
    /// The request is a probe during half-open state.
    Probe,
    /// The circuit is open — the request must not proceed.
    Blocked,
}

impl CircuitBreaker {
    /// A new breaker in the closed state.
    #[must_use]
    pub fn new(config: CircuitBreakerConfig) -> Self {
        Self {
            config,
            state: State::Closed,
            consecutive_failures: 0,
            last_failure_at: None,
            probe_in_flight: false,
        }
    }

    /// The current state, reflecting any time-driven transition.
    #[must_use]
    pub fn state(&self, now: UnixMillis) -> State {
        if self.state == State::Open {
            if let Some(failed_at) = self.last_failure_at {
                let elapsed = now.as_millis().saturating_sub(failed_at.as_millis());
                if elapsed >= self.config.recovery_timeout_ms {
                    return State::HalfOpen;
                }
            }
        }
        self.state
    }

    /// Whether a request should proceed.
    #[must_use]
    pub fn is_allowed(&mut self, now: UnixMillis) -> Allowance {
        let effective = self.state(now);
        match effective {
            State::Closed => Allowance::Permitted,
            State::Open => Allowance::Blocked,
            State::HalfOpen => {
                if self.probe_in_flight {
                    Allowance::Blocked
                } else {
                    self.state = State::HalfOpen;
                    self.probe_in_flight = true;
                    Allowance::Probe
                }
            }
        }
    }

    /// Record a successful interaction with the dependency.
    pub fn record_success(&mut self) {
        self.consecutive_failures = 0;
        self.probe_in_flight = false;
        self.state = State::Closed;
    }

    /// Record a failed interaction. The breaker trips when the threshold is
    /// reached.
    pub fn record_failure(&mut self, now: UnixMillis) {
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.last_failure_at = Some(now);
        self.probe_in_flight = false;

        if self.consecutive_failures >= self.config.trip_threshold {
            self.state = State::Open;
        }
    }

    /// The number of consecutive failures recorded.
    #[must_use]
    pub fn consecutive_failures(&self) -> u32 {
        self.consecutive_failures
    }

    /// Manually reset the breaker to closed.
    pub fn reset(&mut self) {
        self.state = State::Closed;
        self.consecutive_failures = 0;
        self.last_failure_at = None;
        self.probe_in_flight = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn default_breaker() -> CircuitBreaker {
        CircuitBreaker::new(CircuitBreakerConfig::default())
    }

    fn breaker_with(threshold: u32, recovery_ms: i64) -> CircuitBreaker {
        CircuitBreaker::new(CircuitBreakerConfig {
            trip_threshold: threshold,
            recovery_timeout_ms: recovery_ms,
        })
    }

    #[test]
    fn starts_closed_and_permits() {
        let mut cb = default_breaker();
        assert_eq!(cb.state(UnixMillis(0)), State::Closed);
        assert_eq!(cb.is_allowed(UnixMillis(0)), Allowance::Permitted);
    }

    #[test]
    fn trips_after_threshold_failures() {
        let mut cb = breaker_with(3, 10_000);
        let now = UnixMillis(1_000);
        cb.record_failure(now);
        assert_eq!(cb.state(now), State::Closed);
        cb.record_failure(now);
        assert_eq!(cb.state(now), State::Closed);
        cb.record_failure(now);
        assert_eq!(cb.state(now), State::Open);
        assert_eq!(cb.is_allowed(now), Allowance::Blocked);
    }

    #[test]
    fn success_resets_failure_count() {
        let mut cb = breaker_with(3, 10_000);
        let now = UnixMillis(1_000);
        cb.record_failure(now);
        cb.record_failure(now);
        assert_eq!(cb.consecutive_failures(), 2);
        cb.record_success();
        assert_eq!(cb.consecutive_failures(), 0);
        assert_eq!(cb.state(now), State::Closed);
    }

    #[test]
    fn transitions_to_half_open_after_recovery_timeout() {
        let mut cb = breaker_with(2, 5_000);
        cb.record_failure(UnixMillis(1_000));
        cb.record_failure(UnixMillis(1_000));
        assert_eq!(cb.state(UnixMillis(1_000)), State::Open);
        assert_eq!(cb.state(UnixMillis(5_999)), State::Open);
        assert_eq!(cb.state(UnixMillis(6_000)), State::HalfOpen);
    }

    #[test]
    fn half_open_allows_one_probe() {
        let mut cb = breaker_with(2, 5_000);
        cb.record_failure(UnixMillis(1_000));
        cb.record_failure(UnixMillis(1_000));
        let after = UnixMillis(6_000);
        assert_eq!(cb.is_allowed(after), Allowance::Probe);
        assert_eq!(cb.is_allowed(after), Allowance::Blocked);
    }

    #[test]
    fn probe_success_closes_breaker() {
        let mut cb = breaker_with(2, 5_000);
        cb.record_failure(UnixMillis(1_000));
        cb.record_failure(UnixMillis(1_000));
        let after = UnixMillis(6_000);
        assert_eq!(cb.is_allowed(after), Allowance::Probe);
        cb.record_success();
        assert_eq!(cb.state(after), State::Closed);
        assert_eq!(cb.is_allowed(after), Allowance::Permitted);
    }

    #[test]
    fn probe_failure_reopens_breaker() {
        let mut cb = breaker_with(2, 5_000);
        cb.record_failure(UnixMillis(1_000));
        cb.record_failure(UnixMillis(1_000));
        let after = UnixMillis(6_000);
        assert_eq!(cb.is_allowed(after), Allowance::Probe);
        cb.record_failure(after);
        assert_eq!(cb.state(after), State::Open);
    }

    #[test]
    fn manual_reset_clears_everything() {
        let mut cb = breaker_with(2, 5_000);
        cb.record_failure(UnixMillis(1_000));
        cb.record_failure(UnixMillis(1_000));
        assert_eq!(cb.state(UnixMillis(1_000)), State::Open);
        cb.reset();
        assert_eq!(cb.state(UnixMillis(1_000)), State::Closed);
        assert_eq!(cb.consecutive_failures(), 0);
    }

    #[test]
    fn failure_count_saturates() {
        let mut cb = breaker_with(u32::MAX, 1_000);
        for _ in 0..10 {
            cb.record_failure(UnixMillis(0));
        }
        assert_eq!(cb.consecutive_failures(), 10);
        // Even at u32::MAX it doesn't wrap.
        cb.consecutive_failures = u32::MAX;
        cb.record_failure(UnixMillis(0));
        assert_eq!(cb.consecutive_failures(), u32::MAX);
    }

    #[test]
    fn default_config_values() {
        let cfg = CircuitBreakerConfig::default();
        assert_eq!(cfg.trip_threshold, 5);
        assert_eq!(cfg.recovery_timeout_ms, 30_000);
    }

    #[test]
    fn serde_round_trip() {
        let cb = breaker_with(3, 10_000);
        let json = serde_json::to_string(&cb).expect("serialize");
        let restored: CircuitBreaker = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(cb, restored);
    }
}
