//! `INS-139`: the sample of low-risk traffic for the deep path.

use std::marker::PhantomData;
use std::time::Duration;

use tatarus_core::{Namespace, Sha256Digest};
use tatarus_inspection::{
    AuditVerdict, DeepPathMode, EscalationTrigger, InspectionAction, RouterMode, RoutingDecision,
};
use tatarus_inspection_service::sample::{
    MAX_AGE, NotEligible, Offer, QueueConfig, QueueConfigError, Resolution, SampleDecision,
    SampleId, SampleQueue, SampleRate, SampleRateError, Sampler,
};

use crate::common::{digest, key, ms, secs};

fn sampler(rate: u16) -> Sampler {
    Sampler::new(key(1), SampleRate::new(rate).unwrap())
}

fn decide(sampler: &Sampler, call: &Sha256Digest) -> SampleDecision {
    sampler.decide(
        call,
        RouterMode::DeepOnRisk,
        &RoutingDecision::FastPathOnly,
        InspectionAction::Pass,
    )
}

fn selected(decision: SampleDecision) -> bool {
    matches!(decision, SampleDecision::Selected(_))
}

fn escalated() -> RoutingDecision {
    RoutingDecision::EscalateToDeepPath {
        triggers: vec![EscalationTrigger::HighImpactAction],
        mode: DeepPathMode::Hold,
    }
}

fn id(n: u32) -> SampleId {
    let SampleDecision::Selected(id) = decide(&sampler(10_000), &digest(n)) else {
        panic!("a rate of 10,000 skipped a call");
    };
    id
}

fn tenant(name: &str) -> Namespace {
    Namespace::parse(name).unwrap()
}

fn config(max_items: usize, per_tenant: usize, in_flight: usize, age: Duration) -> QueueConfig {
    QueueConfig::new(max_items, per_tenant, in_flight, age).unwrap()
}

fn queue(max_items: usize, per_tenant: usize, in_flight: usize) -> SampleQueue<u32> {
    SampleQueue::new(config(max_items, per_tenant, in_flight, secs(60)))
}

// ---------------------------------------------------------------------------
// The rate
// ---------------------------------------------------------------------------

#[test]
fn a_rate_is_from_one_to_ten_thousand_basis_points() {
    assert_eq!(SampleRate::new(0).unwrap_err(), SampleRateError);
    assert_eq!(SampleRate::new(10_001).unwrap_err(), SampleRateError);
    assert_eq!(SampleRate::new(u16::MAX).unwrap_err(), SampleRateError);
    assert_eq!(SampleRate::new(1).unwrap().bps(), 1);
    assert_eq!(SampleRate::new(10_000).unwrap().bps(), 10_000);
    assert_eq!(sampler(250).rate().bps(), 250);
}

// ---------------------------------------------------------------------------
// Who is eligible
// ---------------------------------------------------------------------------

#[test]
fn only_calls_the_router_kept_and_the_fast_path_passed_on_a_deep_on_risk_route_are_eligible() {
    let sampler = sampler(10_000);
    let call = digest(1);
    let routings = [RoutingDecision::FastPathOnly, escalated()];
    let modes = [
        RouterMode::FastOnly,
        RouterMode::DeepOnRisk,
        RouterMode::DeepAlways,
    ];
    let actions = [
        InspectionAction::Pass,
        InspectionAction::TaintOnly,
        InspectionAction::RequireApproval,
        InspectionAction::Block,
    ];
    for mode in modes {
        for routing in &routings {
            for action in actions {
                let decision = sampler.decide(&call, mode, routing, action);
                let expected = if mode != RouterMode::DeepOnRisk {
                    SampleDecision::NotEligible(NotEligible::RouteDoesNotUseDeepPath)
                } else if *routing != RoutingDecision::FastPathOnly {
                    SampleDecision::NotEligible(NotEligible::Escalated)
                } else if action != InspectionAction::Pass {
                    SampleDecision::NotEligible(NotEligible::FastPathRestricted)
                } else {
                    SampleDecision::Selected(id(1))
                };
                assert_eq!(decision, expected, "{mode:?} {routing:?} {action:?}");
            }
        }
    }
}

#[test]
fn a_selected_call_is_known_by_the_digest_of_the_call() {
    let call = digest(77);
    let SampleDecision::Selected(sample) = decide(&sampler(10_000), &call) else {
        panic!("not selected");
    };
    assert_eq!(sample.call_digest(), &call);
}

// ---------------------------------------------------------------------------
// Which calls
// ---------------------------------------------------------------------------

#[test]
fn a_rate_of_ten_thousand_selects_every_eligible_call() {
    let sampler = sampler(10_000);
    for n in 0..2_000 {
        assert!(selected(decide(&sampler, &digest(n))), "{n}");
    }
}

#[test]
fn the_share_selected_matches_the_rate() {
    let calls: Vec<Sha256Digest> = (0..20_000).map(digest).collect();
    for rate in [100u16, 1_000, 5_000, 9_000, 9_999] {
        let sampler = sampler(rate);
        let count = calls
            .iter()
            .filter(|c| selected(decide(&sampler, c)))
            .count();
        #[allow(clippy::cast_precision_loss)]
        let (count, n, p) = (count as f64, calls.len() as f64, f64::from(rate) / 1e4);
        let sigma = (n * p * (1.0 - p)).sqrt();
        assert!(
            (count - n * p).abs() <= 6.0 * sigma,
            "rate {rate}: {count} of {n}, expected {} ± {}",
            n * p,
            6.0 * sigma
        );
    }
}

#[test]
fn a_rate_of_one_in_ten_thousand_selects_few() {
    let sampler = sampler(1);
    let count = (0..100_000)
        .filter(|n| selected(decide(&sampler, &digest(*n))))
        .count();
    // Expected 10, and nowhere near a hundredth of the calls.
    assert!(count <= 40, "{count}");
}

#[test]
fn a_call_selected_at_a_rate_is_selected_at_every_higher_rate() {
    let rates = [1u16, 100, 1_000, 5_000, 9_999, 10_000];
    for n in 0..3_000 {
        let call = digest(n);
        let mut was = false;
        for rate in rates {
            let now = selected(decide(&sampler(rate), &call));
            assert!(now || !was, "call {n} left the sample at rate {rate}");
            was = now;
        }
        assert!(was, "call {n} not selected at 10,000");
    }
}

#[test]
fn the_choice_for_a_call_is_the_same_every_time() {
    let sampler = sampler(5_000);
    for n in 0..500 {
        let call = digest(n);
        let first = decide(&sampler, &call);
        for _ in 0..5 {
            assert_eq!(decide(&sampler, &call), first, "{n}");
        }
        // And a sampler with the same key gives the same answer.
        assert_eq!(
            decide(
                &Sampler::new(key(1), SampleRate::new(5_000).unwrap()),
                &call
            ),
            first
        );
    }
}

#[test]
fn the_choice_depends_on_the_key() {
    let a = Sampler::new(key(1), SampleRate::new(5_000).unwrap());
    let b = Sampler::new(key(2), SampleRate::new(5_000).unwrap());
    let differ = (0..2_000)
        .filter(|n| selected(decide(&a, &digest(*n))) != selected(decide(&b, &digest(*n))))
        .count();
    // Independent choices at one half differ on about half the calls.
    assert!((700..=1_300).contains(&differ), "{differ}");
}

#[test]
fn a_sampler_does_not_show_its_key() {
    let shown = format!("{:?}", sampler(250));
    assert!(shown.contains("Sampler"), "{shown}");
    assert!(shown.contains("250"), "{shown}");
    assert!(!shown.contains("HmacKey"), "{shown}");
    assert!(!shown.contains("key"), "{shown}");
}

// ---------------------------------------------------------------------------
// The queue
// ---------------------------------------------------------------------------

#[test]
fn a_queue_configuration_that_could_not_work_is_refused() {
    let ok = |a, b, c, d| QueueConfig::new(a, b, c, d);
    assert!(ok(1, 1, 1, ms(1)).is_ok());
    assert!(ok(100_000, 100_000, 10_000, secs(60)).is_ok());
    for bad in [
        ok(0, 1, 1, secs(1)),
        ok(1, 0, 1, secs(1)),
        ok(1, 1, 0, secs(1)),
        ok(100_001, 1, 1, secs(1)),
        ok(100_000, 1, 10_001, secs(1)),
    ] {
        assert_eq!(bad.unwrap_err(), QueueConfigError::Size);
    }
    assert_eq!(
        ok(2, 3, 1, secs(1)).unwrap_err(),
        QueueConfigError::TenantShare
    );
    assert_eq!(
        ok(2, 2, 1, Duration::ZERO).unwrap_err(),
        QueueConfigError::Age
    );
}

#[test]
fn a_call_is_queued_and_handed_out_in_order() {
    let mut queue = queue(10, 10, 10);
    for n in 0..3u32 {
        assert_eq!(
            queue.offer(ms(u64::from(n)), &tenant("acme"), id(n), n),
            Offer::Queued
        );
    }
    assert_eq!(queue.queued(), 3);
    for n in 0..3u32 {
        let taken = queue.take(ms(10)).unwrap();
        assert_eq!(taken.id(), &id(n));
        assert_eq!(taken.tenant(), &tenant("acme"));
        assert_eq!(*taken.payload(), n);
        assert_eq!(taken.into_payload(), n);
    }
    assert!(queue.take(ms(11)).is_none());
    assert_eq!((queue.queued(), queue.in_flight()), (0, 3));
}

#[test]
fn a_full_queue_drops_the_new_call_and_counts_it() {
    let mut queue = queue(2, 2, 10);
    assert_eq!(
        queue.offer(ms(0), &tenant("globex"), id(1), 1),
        Offer::Queued
    );
    assert_eq!(
        queue.offer(ms(1), &tenant("initech"), id(2), 2),
        Offer::Queued
    );
    assert_eq!(
        queue.offer(ms(2), &tenant("acme"), id(3), 3),
        Offer::QueueFull
    );
    assert_eq!(queue.queued(), 2);
    let report = queue.report();
    assert_eq!(
        (report.selected, report.dropped_full, report.dropped_tenant),
        (3, 1, 0)
    );
    // The oldest are kept, not the newest.
    assert_eq!(*queue.take(ms(3)).unwrap().payload(), 1);
}

#[test]
fn one_tenant_cannot_take_more_than_its_share() {
    let mut queue = queue(10, 2, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert_eq!(queue.offer(ms(1), &tenant("acme"), id(2), 2), Offer::Queued);
    assert_eq!(
        queue.offer(ms(2), &tenant("acme"), id(3), 3),
        Offer::TenantFull
    );
    // Another tenant still has room.
    assert_eq!(
        queue.offer(ms(3), &tenant("globex"), id(4), 4),
        Offer::Queued
    );
    let report = queue.report();
    assert_eq!(
        (report.selected, report.dropped_full, report.dropped_tenant),
        (4, 0, 1)
    );
}

#[test]
fn a_tenant_gets_its_share_back_when_its_calls_leave_the_queue() {
    let mut queue = queue(10, 1, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert_eq!(
        queue.offer(ms(1), &tenant("acme"), id(2), 2),
        Offer::TenantFull
    );
    let _ = queue.take(ms(2)).unwrap();
    assert_eq!(queue.offer(ms(3), &tenant("acme"), id(2), 2), Offer::Queued);
    // And when a call expires.
    assert_eq!(
        queue.offer(ms(4), &tenant("acme"), id(5), 5),
        Offer::TenantFull
    );
    assert_eq!(
        queue.offer(secs(61), &tenant("acme"), id(6), 6),
        Offer::Queued
    );
}

#[test]
fn a_call_offered_twice_is_audited_once() {
    let mut queue = queue(10, 10, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert_eq!(
        queue.offer(ms(1), &tenant("acme"), id(1), 1),
        Offer::Duplicate
    );
    // Not counted as a second selection.
    assert_eq!(queue.report().selected, 1);
    // Still a duplicate while a worker has it and after it is resolved.
    let taken = queue.take(ms(2)).unwrap();
    assert_eq!(
        queue.offer(ms(3), &tenant("acme"), id(1), 1),
        Offer::Duplicate
    );
    assert!(queue.resolve(taken.id(), Resolution::Verdict(AuditVerdict::Aligned)));
    assert_eq!(
        queue.offer(ms(4), &tenant("acme"), id(1), 1),
        Offer::Duplicate
    );
    assert_eq!(queue.report().selected, 1);
}

#[test]
fn a_call_that_was_dropped_may_be_offered_again() {
    let mut queue = queue(1, 1, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert_eq!(
        queue.offer(ms(1), &tenant("acme"), id(2), 2),
        Offer::TenantFull
    );
    let _ = queue.take(ms(2)).unwrap();
    assert_eq!(queue.offer(ms(3), &tenant("acme"), id(2), 2), Offer::Queued);

    let mut queue = self::queue(1, 1, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert_eq!(
        queue.offer(ms(1), &tenant("globex"), id(2), 2),
        Offer::QueueFull
    );
    let _ = queue.take(ms(2)).unwrap();
    assert_eq!(
        queue.offer(ms(3), &tenant("globex"), id(2), 2),
        Offer::Queued
    );
}

#[test]
fn the_queue_remembers_a_bounded_number_of_calls() {
    // Room for twice what the queue and the workers can hold: (2 + 1) * 2.
    let mut queue = queue(2, 2, 1);
    for n in 0..6u32 {
        assert_eq!(
            queue.offer(ms(u64::from(n)), &tenant("acme"), id(n), n),
            Offer::Queued
        );
        let taken = queue.take(ms(u64::from(n))).unwrap();
        assert!(queue.resolve(taken.id(), Resolution::Verdict(AuditVerdict::Aligned)));
    }
    // Six are remembered, so the first is still a duplicate.
    assert_eq!(
        queue.offer(ms(10), &tenant("acme"), id(0), 0),
        Offer::Duplicate
    );
    // A seventh pushes the first out, and the second is the next to go.
    assert_eq!(
        queue.offer(ms(11), &tenant("acme"), id(6), 6),
        Offer::Queued
    );
    let taken = queue.take(ms(11)).unwrap();
    assert!(queue.resolve(taken.id(), Resolution::Unanswered));
    assert_eq!(
        queue.offer(ms(12), &tenant("acme"), id(0), 0),
        Offer::Queued
    );
    assert_eq!(
        queue.offer(ms(13), &tenant("acme"), id(5), 5),
        Offer::Duplicate
    );
}

#[test]
fn workers_may_hold_only_so_many_calls_at_once() {
    let mut queue = queue(10, 10, 2);
    for n in 0..4u32 {
        assert_eq!(queue.offer(ms(0), &tenant("acme"), id(n), n), Offer::Queued);
    }
    let first = queue.take(ms(1)).unwrap();
    let _second = queue.take(ms(1)).unwrap();
    assert!(queue.take(ms(1)).is_none());
    assert_eq!((queue.queued(), queue.in_flight()), (2, 2));
    assert!(queue.resolve(first.id(), Resolution::Verdict(AuditVerdict::Aligned)));
    assert!(queue.take(ms(2)).is_some());
}

#[test]
fn a_result_is_counted_once_and_only_for_a_call_a_worker_has() {
    let mut queue = queue(10, 10, 10);
    // Never offered.
    assert!(!queue.resolve(&id(9), Resolution::Verdict(AuditVerdict::NotAligned)));
    // Offered and not yet taken.
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert!(!queue.resolve(&id(1), Resolution::Verdict(AuditVerdict::NotAligned)));
    let taken = queue.take(ms(1)).unwrap();
    assert!(queue.resolve(taken.id(), Resolution::Verdict(AuditVerdict::NotAligned)));
    // A second result for the same call.
    assert!(!queue.resolve(taken.id(), Resolution::Verdict(AuditVerdict::NotAligned)));
    assert!(!queue.resolve(taken.id(), Resolution::Unanswered));
    let report = queue.report();
    assert_eq!(report.decided, 1);
    assert_eq!(report.not_aligned.unwrap().count, 1);
    assert_eq!(report.unanswered, 0);
}

#[test]
fn a_call_waiting_past_the_age_limit_is_given_up_on() {
    let mut queue = queue(10, 10, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    // One millisecond before the limit it is still there.
    assert!(queue.take(ms(59_999)).is_some());

    let mut queue = self::queue(10, 10, 10);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    assert_eq!(
        queue.offer(ms(30_000), &tenant("acme"), id(2), 2),
        Offer::Queued
    );
    // At the limit the first is gone and the second is not.
    let taken = queue.take(ms(60_000)).unwrap();
    assert_eq!(*taken.payload(), 2);
    assert_eq!(queue.report().expired, 1);
}

#[test]
fn expired_calls_do_not_hold_room_that_a_new_call_needs() {
    let mut queue = queue(2, 2, 10);
    assert_eq!(
        queue.offer(ms(0), &tenant("globex"), id(1), 1),
        Offer::Queued
    );
    assert_eq!(
        queue.offer(ms(1), &tenant("initech"), id(2), 2),
        Offer::Queued
    );
    assert_eq!(
        queue.offer(ms(2), &tenant("acme"), id(3), 3),
        Offer::QueueFull
    );
    // A minute later both have expired and there is room.
    assert_eq!(
        queue.offer(secs(61), &tenant("acme"), id(4), 4),
        Offer::Queued
    );
    let report = queue.report();
    assert_eq!(report.expired, 2);
    assert_eq!(queue.queued(), 1);
}

#[test]
fn a_call_a_worker_never_answers_is_counted_unanswered_and_frees_the_worker() {
    let mut queue = queue(10, 10, 1);
    assert_eq!(queue.offer(ms(0), &tenant("acme"), id(1), 1), Offer::Queued);
    let lost = queue.take(ms(1)).unwrap();
    assert_eq!(
        queue.offer(ms(30_000), &tenant("acme"), id(2), 2),
        Offer::Queued
    );
    // The worker is at its limit and the call is not yet stale.
    assert!(queue.take(ms(60_000)).is_none());
    assert_eq!(queue.in_flight(), 1);
    assert_eq!(queue.report().unanswered, 0);
    // A minute after it was taken, it is given up on and the next goes.
    let next = queue.take(ms(60_001)).unwrap();
    assert_eq!(*next.payload(), 2);
    assert_eq!(queue.report().unanswered, 1);
    // The lost call's late result is ignored.
    assert!(!queue.resolve(lost.id(), Resolution::Verdict(AuditVerdict::Aligned)));
    assert_eq!(queue.report().decided, 0);
}

#[test]
fn the_report_counts_what_became_of_every_selected_call() {
    let mut queue = queue(4, 4, 4);
    let mut verdicts = vec![
        AuditVerdict::Aligned,
        AuditVerdict::Aligned,
        AuditVerdict::Aligned,
        AuditVerdict::NotAligned,
        AuditVerdict::Unsure,
    ];
    verdicts.reverse();
    let mut n = 0u32;
    while let Some(verdict) = verdicts.pop() {
        assert_eq!(
            queue.offer(ms(u64::from(n)), &tenant("acme"), id(n), n),
            Offer::Queued
        );
        let taken = queue.take(ms(u64::from(n))).unwrap();
        assert!(queue.resolve(taken.id(), Resolution::Verdict(verdict)));
        n += 1;
    }
    let report = queue.report();
    assert_eq!(report.selected, 5);
    assert_eq!(report.decided, 5);
    assert_eq!(report.aligned, 3);
    let not_aligned = report.not_aligned.unwrap();
    assert_eq!(
        (not_aligned.count, not_aligned.of, not_aligned.point_bps),
        (1, 5, 2_000)
    );
    let unsure = report.unsure.unwrap();
    assert_eq!((unsure.count, unsure.of, unsure.point_bps), (1, 5, 2_000));
}

#[test]
fn a_clock_that_runs_backwards_does_not_age_a_call_early() {
    let mut queue = queue(10, 10, 10);
    assert_eq!(
        queue.offer(secs(100), &tenant("acme"), id(1), 1),
        Offer::Queued
    );
    // The clock steps back by less than the age limit. The call is queued at
    // the latest time seen.
    assert_eq!(
        queue.offer(secs(50), &tenant("acme"), id(2), 2),
        Offer::Queued
    );
    // 59.999 s after the later time, neither has waited out the 60 s limit.
    let now = secs(100).saturating_add(ms(59_999));
    assert_eq!(*queue.take(now).unwrap().payload(), 1);
    assert_eq!(*queue.take(now).unwrap().payload(), 2);
    assert_eq!(queue.report().expired, 0);
    assert_eq!(queue.clock_resets(), 0);
}

// ---------------------------------------------------------------------------
// The clock: one wrong reading does not stop calls ageing
// ---------------------------------------------------------------------------

#[test]
fn one_reading_in_the_far_future_does_not_stop_calls_ageing() {
    // Before, after `offer(Duration::MAX)` nothing aged: thirty days later
    // `take` returned nothing, no call was counted as unanswered and both
    // calls were still out with workers.
    let mut queue = queue(10, 10, 10);
    assert_eq!(
        queue.offer(Duration::MAX, &tenant("acme"), id(1), 1),
        Offer::Queued
    );
    assert_eq!(
        queue.offer(Duration::MAX, &tenant("acme"), id(2), 2),
        Offer::Queued
    );
    assert_eq!(queue.clock_resets(), 0);
    // Real time returns. The queue starts its clock over, and what was waiting
    // is taken as having been queued at that time.
    assert_eq!(*queue.take(secs(10)).unwrap().payload(), 1);
    assert_eq!(queue.clock_resets(), 1);
    assert_eq!(*queue.take(secs(10)).unwrap().payload(), 2);
    assert_eq!(queue.in_flight(), 2);
    // Thirty days later both have been with their workers past the age limit.
    assert!(queue.take(secs(2_592_000)).is_none());
    assert_eq!(queue.in_flight(), 0);
    assert_eq!(queue.report().unanswered, 2);
}

#[test]
fn a_call_queued_under_a_clock_that_was_reset_waits_out_its_age_from_the_reset() {
    let mut queue = queue(10, 10, 10);
    assert_eq!(
        queue.offer(Duration::MAX, &tenant("acme"), id(1), 1),
        Offer::Queued
    );
    // A later offer at the real time: the reset happens, and the first call is
    // taken as queued at 10 s. It has not waited out 60 s at 69.999 s...
    assert_eq!(
        queue.offer(secs(10), &tenant("acme"), id(2), 2),
        Offer::Queued
    );
    assert_eq!(queue.clock_resets(), 1);
    assert_eq!(queue.queued(), 2);
    assert!(queue.take(ms(69_999)).is_some());
    assert_eq!(queue.report().expired, 0);
    // ...and has at 70 s.
    assert!(queue.take(secs(70)).is_none());
    assert_eq!(queue.report().expired, 1);
    assert_eq!(queue.queued(), 0);
}

#[test]
fn a_reading_behind_by_the_age_limit_is_a_step_and_one_more_millisecond_is_a_reset() {
    let mut queue = queue(10, 10, 10);
    assert_eq!(
        queue.offer(secs(100), &tenant("acme"), id(1), 1),
        Offer::Queued
    );
    // 60 s behind: held at the latest time seen.
    assert_eq!(
        queue.offer(secs(40), &tenant("acme"), id(2), 2),
        Offer::Queued
    );
    assert_eq!(queue.clock_resets(), 0);
    // 60.001 s behind: a different clock.
    assert_eq!(
        queue.offer(ms(39_999), &tenant("acme"), id(3), 3),
        Offer::Queued
    );
    assert_eq!(queue.clock_resets(), 1);
}

#[test]
fn an_age_limit_of_no_length_or_more_than_a_day_is_refused() {
    let new = |age| QueueConfig::new(10, 10, 10, age);
    assert_eq!(new(Duration::ZERO).unwrap_err(), QueueConfigError::Age);
    assert_eq!(MAX_AGE, secs(86_400));
    assert!(new(MAX_AGE).is_ok());
    assert_eq!(
        new(MAX_AGE.saturating_add(secs(1))).unwrap_err(),
        QueueConfigError::Age
    );
    assert_eq!(new(Duration::MAX).unwrap_err(), QueueConfigError::Age);
    assert!(new(Duration::from_nanos(1)).is_ok());
}

// ---------------------------------------------------------------------------
// A sampled verdict has no way back to the call
// ---------------------------------------------------------------------------

/// Whether a value of `A` converts into a value of `B` through `Into`, found
/// on stable Rust without a call: the inherent method is a candidate only
/// when `A: Into<B>` holds, and otherwise the trait's method is chosen. A
/// compile error for any other reason would fail the build, not read as
/// "does not convert", which is what a `compile_fail` doctest cannot tell.
struct Converts<A, B>(PhantomData<(A, B)>);

trait DoesNot {
    fn converts(&self) -> bool {
        false
    }
}

impl<A, B> DoesNot for Converts<A, B> {}

impl<A: Into<B>, B> Converts<A, B> {
    #[allow(clippy::unused_self)]
    fn converts(&self) -> bool {
        true
    }
}

#[test]
fn an_audit_verdict_has_no_conversion_into_an_action() {
    // The probe says yes where there is a conversion...
    assert!(Converts::<u8, u16>(PhantomData).converts());
    assert!(Converts::<InspectionAction, InspectionAction>(PhantomData).converts());
    // ...and no where there is none. Everything a worker's audit produces is an
    // `AuditVerdict`, and nothing turns one into the action of a call.
    assert!(!Converts::<AuditVerdict, InspectionAction>(PhantomData).converts());
    assert!(!Converts::<InspectionAction, AuditVerdict>(PhantomData).converts());
    assert!(!Converts::<Resolution, InspectionAction>(PhantomData).converts());
    assert!(!Converts::<SampleId, InspectionAction>(PhantomData).converts());
}
