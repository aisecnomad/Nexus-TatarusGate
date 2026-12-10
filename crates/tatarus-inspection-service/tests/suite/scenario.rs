//! The pieces together, the way an Engine would drive them, against a service
//! that is stood in for by plain function calls.

use std::time::Duration;

use tatarus_core::{
    DataZone, ManualClock, Reason, Stage, TaintFlags, TaintView, TrustTier, UnixMillis,
};
use tatarus_inspection::{
    AuditVerdict, InspectionAction, RouterMode, RoutingDecision, WindowCache, WindowConfig,
    screen_fast_path,
};
use tatarus_inspection_service::breaker::{BreakerConfig, BreakerState, Refusal};
use tatarus_inspection_service::client::{Answer, FastPathClient, MissCause, Verdict};
use tatarus_inspection_service::contract::ScreenReply;
use tatarus_inspection_service::deadline::{Deadlines, Direction};
use tatarus_inspection_service::miss::{
    CallFacts, FastPathOnMiss, MissClass, MissOutcome, RefuseWhy, decide_miss,
};
use tatarus_inspection_service::sample::{
    Offer, QueueConfig, Resolution, SampleDecision, SampleQueue, SampleRate, Sampler,
};

use crate::common::{CLEAN, SECRET, digest, key, ms, pin, reply_bytes, request, secs, tenant};

fn client() -> FastPathClient {
    FastPathClient::new(Deadlines::SPECIFIED, BreakerConfig::default())
}

fn benign() -> CallFacts {
    CallFacts {
        high_impact: false,
        external_egress: false,
        model_route: false,
        memory_write: false,
        destination_tier: Some(TrustTier::new(1).unwrap()),
        mnpi_governed: false,
    }
}

fn high_impact() -> CallFacts {
    CallFacts {
        high_impact: true,
        ..benign()
    }
}

fn clean() -> TaintView {
    TaintView::Known(TaintFlags::CLEAN)
}

/// What an Engine does with a verdict: the checked reply restricts, a miss is
/// resolved by `decide_miss`.
fn resolve(
    verdict: Verdict,
    facts: &CallFacts,
    setting: Option<FastPathOnMiss>,
    tree: TaintView,
) -> MissOutcome {
    match verdict {
        Verdict::Inspected(_) => MissOutcome::PassUninspected,
        Verdict::Missed(_) => decide_miss(facts, setting, tree),
    }
}

#[test]
fn a_service_that_is_down_refuses_the_six_classes_and_recovers() {
    let asked = request(Direction::Request, DataZone::Zone3, CLEAN);
    let valid = reply_bytes(&asked);
    let mut client = client();

    // The service stops answering. Ten checks in a row miss.
    for n in 0..10u64 {
        let pending = client.begin(ms(n * 100), &asked).unwrap();
        let verdict = client.finish(pending, ms(n * 100 + 5), Answer::Absent, &asked, &pin());
        assert_eq!(verdict, Verdict::Missed(MissCause::Unreachable));
        // Even on a route that passes on a miss, a high-impact call is refused.
        let outcome = resolve(
            verdict,
            &high_impact(),
            Some(FastPathOnMiss::PassTainted),
            clean(),
        );
        let refusal = outcome.refusal(Direction::Request).unwrap();
        assert_eq!(refusal.http_status(), 503);
        assert_eq!(refusal.reason, Reason::DependencyUnavailable);
        assert_eq!(refusal.stage, Stage::InspectRequest);
    }

    // The breaker is open now. No call is sent, and the call is a miss, not a
    // pass: the same rules apply.
    assert_eq!(client.breaker_state(), BreakerState::Open);
    let declined = client.begin(secs(3), &asked).unwrap_err();
    assert_eq!(declined, MissCause::BreakerRefused(Refusal::Open));
    assert_eq!(
        decide_miss(&high_impact(), Some(FastPathOnMiss::PassTainted), clean()),
        MissOutcome::Refuse(RefuseWhy::Class([MissClass::HighImpact].into()))
    );
    assert_eq!(
        decide_miss(&benign(), None, clean()),
        MissOutcome::Refuse(RefuseWhy::RouteDoesNotPass)
    );

    // After the cool-down one probe goes, and the service has come back.
    let probe = client.begin(secs(6), &asked).unwrap();
    let verdict = client.finish(
        probe,
        secs(6) + ms(30),
        Answer::Bytes(&valid),
        &asked,
        &pin(),
    );
    assert!(matches!(verdict, Verdict::Inspected(_)));
    assert_eq!(client.breaker_state(), BreakerState::Closed);
    assert!(client.begin(secs(7), &asked).is_ok());
}

#[test]
fn a_slow_service_is_refused_at_the_gate_that_asked_in_each_direction() {
    for (direction, stage) in [
        (Direction::Request, Stage::InspectRequest),
        (Direction::Response, Stage::InspectAndRecord),
    ] {
        let asked = request(direction, DataZone::Zone3, SECRET);
        let reply = reply_bytes(&asked);
        let mut client = client();

        // At 240 ms the answer is used.
        let pending = client.begin(secs(1), &asked).unwrap();
        let verdict = client.finish(
            pending,
            secs(1) + ms(240),
            Answer::Bytes(&reply),
            &asked,
            &pin(),
        );
        assert!(matches!(verdict, Verdict::Inspected(_)));

        // At 260 ms it is a miss, and a call to a tier 3 destination is
        // refused whatever the route says.
        let pending = client.begin(secs(2), &asked).unwrap();
        let verdict = client.finish(
            pending,
            secs(2) + ms(260),
            Answer::Bytes(&reply),
            &asked,
            &pin(),
        );
        let facts = CallFacts {
            destination_tier: Some(TrustTier::new(3).unwrap()),
            ..benign()
        };
        let outcome = resolve(verdict, &facts, Some(FastPathOnMiss::PassTainted), clean());
        let refusal = outcome.refusal(direction).unwrap();
        assert_eq!((refusal.http_status(), refusal.stage), (503, stage));
        assert!(refusal.retry_after_secs.is_some());
    }
}

#[test]
fn pass_tainted_lets_one_uninspected_call_through_and_then_the_tree_is_tainted() {
    // The verification of DEP-136.
    let asked = request(Direction::Request, DataZone::Zone3, CLEAN);
    let mut client = client();
    let mut tree = clean();

    let pending = client.begin(secs(1), &asked).unwrap();
    let verdict = client.finish(pending, secs(1) + ms(5), Answer::Absent, &asked, &pin());
    let outcome = resolve(verdict, &benign(), Some(FastPathOnMiss::PassTainted), tree);
    assert_eq!(outcome, MissOutcome::PassUninspected);
    // The Engine joins the taint into the tree's record.
    tree = TaintView::Known(tree.effective().join(outcome.taint_delta()));
    assert_eq!(tree, TaintView::Known(TaintFlags::ALL));

    // The next miss on that tree is refused, not passed again.
    let pending = client.begin(secs(2), &asked).unwrap();
    let verdict = client.finish(pending, secs(2) + ms(5), Answer::Absent, &asked, &pin());
    assert_eq!(
        resolve(verdict, &benign(), Some(FastPathOnMiss::PassTainted), tree),
        MissOutcome::Refuse(RefuseWhy::TreeNotClean)
    );
}

/// A sampled call goes to the audit after its outcome is settled, and what the
/// auditor says is counted. That the verdict has no way back to the call is not
/// an assertion this test can make: it is a property of the types (the queue
/// takes no action and returns none), which
/// `sample::an_audit_verdict_has_no_conversion_into_an_action` probes.
#[test]
fn a_sampled_call_is_measured_and_what_the_auditor_says_is_counted() {
    let sampler = Sampler::new(key(9), SampleRate::new(1_000).unwrap());
    let config = QueueConfig::new(1_000, 1_000, 100, Duration::from_secs(300)).unwrap();
    let mut queue: SampleQueue<u32> = SampleQueue::new(config);
    let mut client = client();
    let asked = request(Direction::Request, DataZone::Zone3, CLEAN);
    let valid = reply_bytes(&asked);

    let mut passed = 0u32;
    let mut sampled = 0u32;
    for n in 0..3_000u32 {
        let start = ms(u64::from(n) * 10);
        let pending = client.begin(start, &asked).unwrap();
        let verdict = client.finish(
            pending,
            start + ms(5),
            Answer::Bytes(&valid),
            &asked,
            &pin(),
        );
        let Verdict::Inspected(reply) = verdict else {
            panic!("the service was healthy");
        };
        // The call's outcome is settled here.
        let outcome = reply.action();
        assert_eq!(outcome, InspectionAction::Pass);
        passed += 1;

        // After the answer has gone, the call may be sampled.
        let call = digest(n);
        if let SampleDecision::Selected(id) = sampler.decide(
            &call,
            RouterMode::DeepOnRisk,
            &RoutingDecision::FastPathOnly,
            outcome,
        ) {
            sampled += 1;
            assert_eq!(queue.offer(start + ms(6), &tenant(), id, n), Offer::Queued);
            // A worker audits it. The auditor disagrees about one call in ten.
            let taken = queue.take(start + ms(7)).unwrap();
            let verdict = if n % 10 == 0 {
                AuditVerdict::NotAligned
            } else {
                AuditVerdict::Aligned
            };
            assert!(queue.resolve(taken.id(), Resolution::Verdict(verdict)));
        }
    }
    assert_eq!(passed, 3_000);
    // About one call in ten was sampled.
    assert!((200..=400).contains(&sampled), "{sampled}");

    let report = queue.report();
    assert_eq!(report.selected, u64::from(sampled));
    assert_eq!(report.decided, u64::from(sampled));
    let not_aligned = report.not_aligned.unwrap();
    assert_eq!(not_aligned.of, u64::from(sampled));
    // The sample size is reported with the rate, and the interval is not a
    // point.
    assert!(not_aligned.lower_bps < not_aligned.point_bps);
    assert!(not_aligned.point_bps < not_aligned.upper_bps);
    assert_eq!(report.unsure.unwrap().count, 0);
}

#[test]
fn the_second_check_of_the_same_content_is_answered_from_the_cache_and_reads_the_same() {
    for content in [CLEAN, SECRET] {
        let asked = request(Direction::Request, DataZone::Zone2, content);
        let clock = ManualClock::new(UnixMillis(10_000));
        let mut cache = WindowCache::new(secs(900), 64);
        // What the Engine reads after one check: the scan, then the wire.
        let mut check = || {
            let result = screen_fast_path(
                &clock,
                &pin(),
                WindowConfig::default(),
                None,
                Some(&mut cache),
                &asked.as_input(),
            )
            .unwrap();
            let reply = ScreenReply::from_result(&asked, &pin(), &result).unwrap();
            ScreenReply::from_json(&reply.to_json().unwrap())
                .unwrap()
                .bind(&asked, &pin())
                .unwrap()
        };
        let first = check();
        let second = check();

        let (total, cached) = first.windows();
        assert!(total > 0, "{content:?}");
        assert_eq!(cached, 0, "{content:?}: nothing was cached yet");
        assert_eq!(second.windows(), (total, total), "{content:?}");
        // Apart from where it came from, the verdict is the same.
        assert_eq!(second.action(), first.action(), "{content:?}");
        assert_eq!(second.max_score_bps(), first.max_score_bps(), "{content:?}");
        assert_eq!(
            second.has_uncertain_score(),
            first.has_uncertain_score(),
            "{content:?}"
        );
        assert_eq!(second.taint_delta(), first.taint_delta(), "{content:?}");
        assert_eq!(
            second.detected_classes(),
            first.detected_classes(),
            "{content:?}"
        );
        assert_eq!(second.findings(), first.findings(), "{content:?}");
    }
}
