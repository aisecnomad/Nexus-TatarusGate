//! Property-based security invariants for `tatarus-pap` (`POL-018`, `POL-033`,
//! `POL-135`, `POL-141`, `POL-142`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::UnixMillis;
use tatarus_pap::{
    AdvisorPlacement, CanaryObservation, CanaryThresholds, ConvergenceStatus, ConvergenceTracker,
    StagedRollout, TrafficMetrics,
};
use tatarus_policy::BundleVersion;

proptest! {
    #[test]
    fn remote_advisor_deadline_is_strictly_bounded_to_1_through_50_ms(ms in 0u64..200) {
        let res = AdvisorPlacement::remote(Duration::from_millis(ms));
        let expected_ok = (1..=50).contains(&ms);
        prop_assert_eq!(res.is_ok(), expected_ok);
        if let Ok(placement) = res {
            prop_assert_eq!(placement.deadline(), Duration::from_millis(ms));
        }
    }

    #[test]
    fn canary_rate_jump_auto_rollback_matches_exact_bps_thresholds(
        base_total in 1u64..10_000,
        base_denials in 0u64..10_000,
        base_errors in 0u64..10_000,
        can_total in 1u64..10_000,
        can_denials in 0u64..10_000,
        can_errors in 0u64..10_000,
        max_deny_bps in 0u32..2_000,
        max_err_bps in 0u32..500,
    ) {
        let baseline = TrafficMetrics {
            total_requests: base_total,
            denials: base_denials.min(base_total),
            errors: base_errors.min(base_total),
        };
        let canary = TrafficMetrics {
            total_requests: can_total,
            denials: can_denials.min(can_total),
            errors: can_errors.min(can_total),
        };
        let thresholds = CanaryThresholds {
            min_samples: 50,
            max_denial_rate_increase_bps: max_deny_bps,
            max_error_rate_increase_bps: max_err_bps,
        };

        let mut rollout = StagedRollout::new(BundleVersion(1), BundleVersion(2), thresholds);
        rollout.mark_shadow_evaluated().unwrap();
        rollout.start_canary().unwrap();
        let obs = rollout.observe_canary(baseline, canary).unwrap();

        let err_jump = canary.error_rate_bps().saturating_sub(baseline.error_rate_bps()) > max_err_bps;
        let deny_jump = canary.denial_rate_bps().saturating_sub(baseline.denial_rate_bps()) > max_deny_bps;

        if err_jump || deny_jump {
            let is_rolled_back = matches!(obs, CanaryObservation::AutoRolledBack { .. });
            prop_assert!(is_rolled_back);
            // Publication MUST remain refused after rollback (`POL-141`).
            prop_assert!(rollout.publish(UnixMillis(1_000)).is_err());
        } else if can_total >= thresholds.min_samples {
            prop_assert_eq!(obs, CanaryObservation::Passed);
            prop_assert_eq!(rollout.publish(UnixMillis(1_000)).unwrap(), BundleVersion(2));
        } else {
            let is_collecting = matches!(obs, CanaryObservation::Collecting { .. });
            prop_assert!(is_collecting);
            prop_assert!(rollout.publish(UnixMillis(1_000)).is_err());
        }
    }

    #[test]
    fn convergence_alerts_iff_any_engine_lags_past_rollout_window(
        window_secs in 1u64..600,
        elapsed_secs in 0u64..1_200,
        engine_b_caught_up in any::<bool>(),
    ) {
        let t0 = UnixMillis(1_800_000_000_000);
        let mut tracker = ConvergenceTracker::new(
            BundleVersion(10),
            t0,
            Duration::from_secs(window_secs),
            [
                ("engine-a".to_owned(), BundleVersion(10)),
                (
                    "engine-b".to_owned(),
                    if engine_b_caught_up {
                        BundleVersion(10)
                    } else {
                        BundleVersion(9)
                    },
                ),
            ],
        );
        let status = tracker.check(t0.plus(Duration::from_secs(elapsed_secs)));
        if engine_b_caught_up {
            prop_assert_eq!(status, ConvergenceStatus::Converged);
        } else if elapsed_secs > window_secs {
            prop_assert_eq!(
                status,
                ConvergenceStatus::LaggingAlert {
                    lagging_engines: vec!["engine-b".to_owned()]
                }
            );
        } else {
            prop_assert_eq!(
                status,
                ConvergenceStatus::InProgress {
                    pending_engines: vec!["engine-b".to_owned()]
                }
            );
        }
        // Catching up always transitions to Converged.
        tracker.report_engine_version("engine-b", BundleVersion(10));
        prop_assert_eq!(
            tracker.check(t0.plus(Duration::from_secs(elapsed_secs))),
            ConvergenceStatus::Converged
        );
    }
}
