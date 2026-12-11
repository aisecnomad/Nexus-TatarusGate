//! Shim-level admission verdicts.
//!
//! Before the shim hands a call to the tool server, it checks admission
//! constraints: concurrency, deadline plausibility, and propagation mode
//! compatibility. These checks are fast and local; the policy engine runs
//! elsewhere.

use serde::{Deserialize, Serialize};

/// Verdict from the shim's local admission check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShimVerdict {
    /// The call is admitted.
    Admit,
    /// The call is denied before reaching the tool server.
    Deny(ShimDenyReason),
}

/// Why the shim denied a call locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ShimDenyReason {
    /// The pod is already at its concurrency limit.
    ConcurrencyExhausted {
        /// Current number of active calls.
        active: u32,
        /// Configured maximum.
        limit: u32,
    },
    /// The call's remaining deadline is too short to be useful.
    DeadlineTooShort {
        /// Milliseconds remaining.
        remaining_ms: u64,
    },
    /// The pod has been marked for draining and accepts no new calls.
    PodDraining,
    /// The credential handle is missing or invalid.
    InvalidHandle,
    /// The workload or tree has been revoked.
    Revoked,
}

/// Checks whether a new call should be admitted.
///
/// Returns [`ShimVerdict::Admit`] when the pod can accept the call, or
/// [`ShimVerdict::Deny`] with the reason when it cannot. This is a
/// local, synchronous check; the full policy evaluation happens at the
/// gateway.
#[must_use]
pub fn check_admission(
    active_calls: u32,
    max_concurrent: u32,
    remaining_deadline_ms: u64,
    is_draining: bool,
    is_revoked: bool,
) -> ShimVerdict {
    if is_revoked {
        return ShimVerdict::Deny(ShimDenyReason::Revoked);
    }
    if is_draining {
        return ShimVerdict::Deny(ShimDenyReason::PodDraining);
    }
    if active_calls >= max_concurrent {
        return ShimVerdict::Deny(ShimDenyReason::ConcurrencyExhausted {
            active: active_calls,
            limit: max_concurrent,
        });
    }
    // A call with less than 1 second of deadline is not useful.
    if remaining_deadline_ms < 1000 {
        return ShimVerdict::Deny(ShimDenyReason::DeadlineTooShort {
            remaining_ms: remaining_deadline_ms,
        });
    }
    ShimVerdict::Admit
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admits_when_all_checks_pass() {
        let v = check_admission(0, 1, 30_000, false, false);
        assert_eq!(v, ShimVerdict::Admit);
    }

    #[test]
    fn denies_at_concurrency_limit() {
        let v = check_admission(1, 1, 30_000, false, false);
        assert!(matches!(
            v,
            ShimVerdict::Deny(ShimDenyReason::ConcurrencyExhausted {
                active: 1,
                limit: 1
            })
        ));
    }

    #[test]
    fn denies_when_draining() {
        let v = check_admission(0, 1, 30_000, true, false);
        assert!(matches!(v, ShimVerdict::Deny(ShimDenyReason::PodDraining)));
    }

    #[test]
    fn denies_when_revoked() {
        let v = check_admission(0, 1, 30_000, false, true);
        assert!(matches!(v, ShimVerdict::Deny(ShimDenyReason::Revoked)));
    }

    #[test]
    fn revocation_takes_priority_over_draining() {
        let v = check_admission(0, 1, 30_000, true, true);
        assert!(matches!(v, ShimVerdict::Deny(ShimDenyReason::Revoked)));
    }

    #[test]
    fn denies_short_deadline() {
        let v = check_admission(0, 1, 999, false, false);
        assert!(matches!(
            v,
            ShimVerdict::Deny(ShimDenyReason::DeadlineTooShort { remaining_ms: 999 })
        ));
    }

    #[test]
    fn admits_at_exactly_one_second_deadline() {
        let v = check_admission(0, 1, 1000, false, false);
        assert_eq!(v, ShimVerdict::Admit);
    }

    #[test]
    fn multiple_concurrent_allowed_in_bearer_swap() {
        let v = check_admission(3, 4, 30_000, false, false);
        assert_eq!(v, ShimVerdict::Admit);
    }
}
