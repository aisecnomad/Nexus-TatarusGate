//! Fixed-threshold behavioural anomaly detection for Nexus TatarusGate.
//!
//! The behaviour detector sits between gate 3 (admission) and gate 5 (policy)
//! on the decision path. It enforces deterministic, fixed-threshold limits
//! that do not depend on a model: call frequency, step budgets, loop
//! detection, and tool-repetition ceilings. Every check is fail-closed: a
//! clock or counter that cannot be read denies the request.
//!
//! # Design principles
//!
//! 1. **Deterministic.** Every threshold is a number in a [`Profile`]. No
//!    classifier, no model, no learned parameter. Two engineers reading the
//!    profile agree on what it allows.
//! 2. **Restrict-only.** The detector can deny a request or flag a tree for
//!    review. It can never permit one or weaken a restriction set by policy.
//! 3. **No ambient authority.** The detector reads a [`Clock`] it is given
//!    and counters it is handed. It opens no socket and reads no file.
//! 4. **Bounded work.** Every check is O(1) or O(window) where the window
//!    has a fixed upper bound. No check allocates on the decision path.
//!
//! # What this crate does not do
//!
//! It does not run classifiers, talk to an auditor model, or learn from
//! traffic. Those belong to the inspection pipeline (`tatarus-inspection`).
//! It does not enforce policy (that is `tatarus-policy`) or token lifetime
//! (that is `tatarus-token`). It watches the shape of a tree's behaviour
//! against fixed limits.

mod canary;
mod counters;
mod profile;
mod verdict;

pub use canary::{CanaryOutcome, CanaryProbe, CanaryRecord};
pub use counters::{CallRecord, TreeCounters};
pub use profile::{BATCHED_READ_PROFILE, DEFAULT_PROFILE, Profile, ProfileError};
pub use verdict::{Anomaly, AnomalyKind, Verdict};

use tatarus_core::{Clock, SpiffeId};

/// Checks one call against the tree's counters and the active profile.
///
/// Returns [`Verdict::Pass`] when every threshold holds, or
/// [`Verdict::Deny`] with the first anomaly that broke. The caller must
/// deny the request on any non-pass verdict; this function does not
/// enforce the denial.
///
/// The counters are updated in place: even a denied call is counted, so
/// that a burst of denied calls still advances the frequency window and
/// a retry storm does not reset the detector.
#[must_use]
pub fn check(
    profile: &Profile,
    counters: &mut TreeCounters,
    record: &CallRecord,
    clock: &dyn Clock,
) -> Verdict {
    let now = clock.now();

    // Prune and bound sliding-window timestamps up front so denied retry storms
    // still advance the frequency window without growing `recent_timestamps`
    // without bound (capped to `max(max_calls_per_window + 1, 64)`, or to the
    // floor the counters were built with when that is higher).
    const MIN_RETAINED_WINDOW_TIMESTAMPS: usize = 64;
    let window_cap = usize::try_from(profile.max_calls_per_window)
        .unwrap_or(usize::MAX)
        .saturating_add(1)
        .max(MIN_RETAINED_WINDOW_TIMESTAMPS)
        .max(counters.retain_window());
    let recent = counters.record_and_count_window(now, profile.frequency_window_ms, window_cap);
    let repetitions = counters.record_tool(record.backend.as_ref(), &record.tool_name);

    // 1. Step budget: has the tree exceeded its lifetime call count?
    //    Checked before inserting into `call_signatures` so retries with random
    //    arguments after budget exhaustion cannot grow memory without bound.
    if counters.total_calls >= profile.max_calls_per_tree {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::StepBudgetExhausted,
            tree: record.tree_id.clone(),
            detail: counters.total_calls,
            threshold: profile.max_calls_per_tree,
        });
    }

    // 2. Call frequency: too many calls in the sliding window?
    if recent > profile.max_calls_per_window {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::CallFrequencyExceeded,
            tree: record.tree_id.clone(),
            detail: recent,
            threshold: profile.max_calls_per_window,
        });
    }

    // 3. Tool repetition: same tool called too many times in a row?
    if repetitions > profile.max_consecutive_same_tool {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::ToolRepetitionExceeded,
            tree: record.tree_id.clone(),
            detail: repetitions,
            threshold: profile.max_consecutive_same_tool,
        });
    }

    // 4. Loop detection: same (tool, argument_digest) pair repeated?
    let sig_cap = usize::try_from(profile.max_calls_per_tree)
        .unwrap_or(usize::MAX)
        .saturating_add(1);
    let loop_count = counters.preview_call_signature_bounded(&record.call_signature, sig_cap);
    if loop_count > profile.max_identical_calls {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::LoopDetected,
            tree: record.tree_id.clone(),
            detail: loop_count,
            threshold: profile.max_identical_calls,
        });
    }

    // 5. Concurrent calls: too many in-flight for this tree?
    if u64::from(counters.in_flight) >= profile.max_concurrent_calls {
        return Verdict::Deny(Anomaly {
            kind: AnomalyKind::ConcurrencyExceeded,
            tree: record.tree_id.clone(),
            detail: u64::from(counters.in_flight),
            threshold: profile.max_concurrent_calls,
        });
    }
    let _ = counters.record_call_signature_bounded(&record.call_signature, sig_cap);
    counters.in_flight = counters.in_flight.saturating_add(1);

    counters.total_calls = counters.total_calls.saturating_add(1);
    Verdict::Pass
}

/// Records that a call has completed, decrementing the in-flight counter.
pub fn complete(counters: &mut TreeCounters) {
    counters.in_flight = counters.in_flight.saturating_sub(1);
}

/// Runs the hourly control canary against the detector.
///
/// The canary sends a synthetic call sequence that must trip each
/// threshold, confirming the detector is not silently broken. Returns
/// [`CanaryOutcome::Healthy`] only when every probe triggered the
/// expected denial.
#[must_use]
pub fn run_canary(
    profile: &Profile,
    canary_identity: &SpiffeId,
    clock: &dyn Clock,
) -> CanaryOutcome {
    canary::run(profile, canary_identity, clock)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_core::{ManualClock, Sha256Digest, ToolName, UnixMillis};

    fn identity() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/agent/1").unwrap()
    }

    fn record() -> CallRecord {
        CallRecord {
            tree_id: identity(),
            backend: None,
            tool_name: ToolName::parse("read_file").unwrap(),
            call_signature: Sha256Digest::from_bytes([1; 32]),
        }
    }

    #[test]
    fn same_tool_name_across_backends_does_not_collide() {
        let profile = Profile {
            max_consecutive_same_tool: 2,
            max_identical_calls: 10,
            max_calls_per_window: 10,
            max_calls_per_tree: 10,
            ..DEFAULT_PROFILE
        };
        let clock = ManualClock::new(UnixMillis(1_000));
        let mut counters = TreeCounters::new();
        let alpha = CallRecord {
            tree_id: identity(),
            backend: Some(tatarus_core::BackendName::parse("alpha").unwrap()),
            tool_name: ToolName::parse("status").unwrap(),
            call_signature: Sha256Digest::from_bytes([1; 32]),
        };
        let beta = CallRecord {
            tree_id: identity(),
            backend: Some(tatarus_core::BackendName::parse("beta").unwrap()),
            tool_name: ToolName::parse("status").unwrap(),
            call_signature: Sha256Digest::from_bytes([2; 32]),
        };
        assert!(matches!(
            check(&profile, &mut counters, &alpha, &clock),
            Verdict::Pass
        ));
        assert!(matches!(
            check(&profile, &mut counters, &alpha, &clock),
            Verdict::Pass
        ));
        // Switching to beta's identically named tool resets the consecutive counter.
        assert!(matches!(
            check(&profile, &mut counters, &beta, &clock),
            Verdict::Pass
        ));
    }

    #[test]
    fn step_budget_denies_at_threshold() {
        let profile = Profile {
            max_calls_per_tree: 3,
            ..DEFAULT_PROFILE
        };
        let clock = ManualClock::new(UnixMillis(100_000));
        let mut counters = TreeCounters::new();
        let r = record();

        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        // Fourth call exceeds the budget of 3.
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Deny(Anomaly {
                kind: AnomalyKind::StepBudgetExhausted,
                ..
            })
        ));
    }

    #[test]
    fn concurrency_denies_above_limit() {
        let profile = Profile {
            max_concurrent_calls: 2,
            max_identical_calls: 100,
            ..DEFAULT_PROFILE
        };
        let clock = ManualClock::new(UnixMillis(100_000));
        let mut counters = TreeCounters::new();
        let r = record();

        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        // Third concurrent call (none completed) hits the limit.
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Deny(Anomaly {
                kind: AnomalyKind::ConcurrencyExceeded,
                ..
            })
        ));
        // After completing one, the next call passes.
        complete(&mut counters);
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
    }

    #[test]
    fn denied_calls_still_advance_counters() {
        let profile = Profile {
            max_calls_per_tree: 2,
            ..DEFAULT_PROFILE
        };
        let clock = ManualClock::new(UnixMillis(100_000));
        let mut counters = TreeCounters::new();
        let r = record();

        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        assert!(matches!(
            check(&profile, &mut counters, &r, &clock),
            Verdict::Pass
        ));
        // Denied but still counted in the frequency window.
        let denied = check(&profile, &mut counters, &r, &clock);
        assert!(matches!(denied, Verdict::Deny(_)));
        // The denied call's timestamp is in the window.
        assert_eq!(counters.calls_in_window(UnixMillis(100_000), 10_000), 3);
    }

    #[test]
    fn a_stricter_check_keeps_the_history_a_looser_one_counts() {
        let strict = DEFAULT_PROFILE;
        let loose = Profile {
            max_calls_per_window: 100,
            max_consecutive_same_tool: 1_000,
            max_identical_calls: 1_000,
            max_concurrent_calls: 1_000,
            ..DEFAULT_PROFILE
        };
        let clock = ManualClock::new(UnixMillis(100_000));
        let mut counters =
            TreeCounters::retaining(loose.max_calls_per_window, loose.frequency_window_ms);
        let r = record();
        for _ in 0..100 {
            assert!(check(&loose, &mut counters, &r, &clock).is_pass());
        }
        // A denied call under the lower limit must not shorten the window.
        assert!(!check(&strict, &mut counters, &r, &clock).is_pass());
        assert!(matches!(
            check(&loose, &mut counters, &r, &clock),
            Verdict::Deny(Anomaly {
                kind: AnomalyKind::CallFrequencyExceeded,
                ..
            })
        ));
        assert!(counters.recent_timestamps.len() <= 101);
    }

    #[test]
    fn denied_retry_storm_bounds_timestamps_and_distinct_signatures() {
        let profile = Profile {
            max_calls_per_tree: 3,
            max_calls_per_window: 2,
            frequency_window_ms: 1_000,
            ..DEFAULT_PROFILE
        };
        let clock = ManualClock::new(UnixMillis(50_000));
        let mut counters = TreeCounters::new();

        let mut passes = 0_u32;
        for i in 0..250_u8 {
            let r = CallRecord {
                tree_id: identity(),
                backend: None,
                tool_name: ToolName::parse("read_file").unwrap(),
                call_signature: Sha256Digest::from_bytes([i; 32]),
            };
            if matches!(check(&profile, &mut counters, &r, &clock), Verdict::Pass) {
                passes = passes.saturating_add(1);
            }
            clock.set(UnixMillis(50_000 + i64::from(i) * 10));
        }
        assert!(passes <= 3);

        assert!(
            counters.recent_timestamps.len() <= 64,
            "recent_timestamps grew to {}",
            counters.recent_timestamps.len()
        );
        assert!(
            counters.call_signatures.len() <= 4,
            "call_signatures grew to {}",
            counters.call_signatures.len()
        );
        // No calls remain in the 1,000 ms window.
        assert_eq!(counters.calls_in_window(UnixMillis(60_000), 1_000), 0);
    }
}

#[cfg(test)]
mod property_tests {
    use super::*;
    use proptest::prelude::*;
    use tatarus_core::{ManualClock, Sha256Digest, ToolName, UnixMillis};

    fn identity() -> SpiffeId {
        SpiffeId::parse("spiffe://test.example/agent/prop").unwrap()
    }

    proptest! {
        /// For any valid profile and any number of calls, the step budget
        /// is never exceeded: the number of Pass verdicts is at most
        /// max_calls_per_tree.
        #[test]
        fn step_budget_is_never_exceeded(
            budget in 1_u64..50,
            call_count in 1_u64..200,
        ) {
            let profile = Profile {
                max_calls_per_tree: budget,
                ..DEFAULT_PROFILE
            };
            let clock = ManualClock::new(UnixMillis(100_000));
            let mut counters = TreeCounters::new();
            let r = CallRecord {
                tree_id: identity(),
                backend: None,
                tool_name: ToolName::parse("tool_a").unwrap(),
                call_signature: Sha256Digest::from_bytes([1; 32]),
            };

            let mut passes = 0_u64;
            for _ in 0..call_count {
                if matches!(check(&profile, &mut counters, &r, &clock), Verdict::Pass) {
                    passes = passes.checked_add(1).unwrap();
                }
            }
            prop_assert!(passes <= budget, "got {passes} passes with budget {budget}");
        }

        /// For any valid profile, the canary is always healthy. This proves
        /// the canary probes are correctly calibrated for every reachable
        /// profile configuration.
        #[test]
        fn canary_is_always_healthy(
            budget in 1_u64..1000,
            window_calls in 1_u64..100,
            window_ms in 1000_u64..60_000,
            consecutive in 1_u64..50,
            identical in 1_u64..50,
            concurrent in 1_u64..50,
        ) {
            let profile = Profile {
                max_calls_per_tree: budget,
                max_calls_per_window: window_calls,
                frequency_window_ms: window_ms,
                max_consecutive_same_tool: consecutive,
                max_identical_calls: identical,
                max_concurrent_calls: concurrent,
            };
            let clock = ManualClock::new(UnixMillis(100_000));
            let canary_id = SpiffeId::parse("spiffe://test.example/canary").unwrap();
            let outcome = run_canary(&profile, &canary_id, &clock);
            prop_assert!(
                matches!(outcome, CanaryOutcome::Healthy),
                "canary unhealthy for profile: {profile:?}, outcome: {outcome:?}"
            );
        }
    }
}
