//! One check from admission to verdict: the deadline, the breaker and the
//! reading of the reply, without a service.

use std::time::Duration;

use serde_json::{Value, json};
use tatarus_core::DataZone;
use tatarus_inspection::InspectionAction;
use tatarus_inspection_service::breaker::{BreakerConfig, BreakerState, Refusal};
use tatarus_inspection_service::client::{Answer, FastPathClient, MissCause, Verdict};
use tatarus_inspection_service::contract::{ReplyError, ScreenRequest};
use tatarus_inspection_service::deadline::{Deadlines, Direction};

use crate::common::{CLEAN, SECRET, ms, other_pin, pin, reply_bytes, request, secs};

const DIRECTIONS: [Direction; 2] = [Direction::Request, Direction::Response];

fn client() -> FastPathClient {
    FastPathClient::new(Deadlines::SPECIFIED, BreakerConfig::default())
}

/// One check that starts at `start` and ends `elapsed` later.
fn check(
    client: &mut FastPathClient,
    start: Duration,
    elapsed: Duration,
    request: &ScreenRequest,
    answer: Answer<'_>,
) -> Verdict {
    let pending = client.begin(start, request).unwrap();
    client.finish(
        pending,
        start.saturating_add(elapsed),
        answer,
        request,
        &pin(),
    )
}

#[test]
fn an_answer_at_240_ms_is_used_and_one_at_260_ms_is_a_miss_in_each_direction() {
    // The verification of DEP-133.
    for direction in DIRECTIONS {
        let request = request(direction, DataZone::Zone3, SECRET);
        let reply = reply_bytes(&request);

        let mut client = client();
        let verdict = check(
            &mut client,
            secs(1),
            ms(240),
            &request,
            Answer::Bytes(&reply),
        );
        let Verdict::Inspected(read) = verdict else {
            panic!("{direction:?}: an answer at 240 ms was not used");
        };
        assert_eq!(read.action(), InspectionAction::Block);

        let verdict = check(
            &mut client,
            secs(2),
            ms(260),
            &request,
            Answer::Bytes(&reply),
        );
        assert_eq!(verdict, Verdict::Missed(MissCause::Late), "{direction:?}");
    }
}

#[test]
fn the_deadline_is_applied_at_the_millisecond() {
    for direction in DIRECTIONS {
        let request = request(direction, DataZone::Zone3, CLEAN);
        let reply = reply_bytes(&request);
        let mut client = client();
        for (elapsed, in_time) in [
            (0, true),
            (1, true),
            (249, true),
            (250, false),
            (251, false),
        ] {
            let verdict = check(
                &mut client,
                secs(1),
                ms(elapsed),
                &request,
                Answer::Bytes(&reply),
            );
            assert_eq!(
                matches!(verdict, Verdict::Inspected(_)),
                in_time,
                "{direction:?} {elapsed} ms"
            );
            if !in_time {
                assert_eq!(verdict, Verdict::Missed(MissCause::Late));
            }
        }
    }
}

#[test]
fn each_direction_uses_its_own_deadline() {
    let deadlines = Deadlines::new(ms(100), ms(400)).unwrap();
    let mut client = FastPathClient::new(deadlines, BreakerConfig::default());
    assert_eq!(client.deadlines(), &deadlines);

    let req = request(Direction::Request, DataZone::Zone3, CLEAN);
    let res = request(Direction::Response, DataZone::Zone3, CLEAN);
    let req_reply = reply_bytes(&req);
    let res_reply = reply_bytes(&res);

    let pending = client.begin(secs(1), &req).unwrap();
    assert_eq!(pending.deadline(), ms(100));
    let verdict = client.finish(
        pending,
        secs(1) + ms(200),
        Answer::Bytes(&req_reply),
        &req,
        &pin(),
    );
    assert_eq!(verdict, Verdict::Missed(MissCause::Late));

    let pending = client.begin(secs(2), &res).unwrap();
    assert_eq!(pending.deadline(), ms(400));
    let verdict = client.finish(
        pending,
        secs(2) + ms(200),
        Answer::Bytes(&res_reply),
        &res,
        &pin(),
    );
    assert!(matches!(verdict, Verdict::Inspected(_)));

    let pending = client.begin(secs(3), &res).unwrap();
    let verdict = client.finish(
        pending,
        secs(3) + ms(400),
        Answer::Bytes(&res_reply),
        &res,
        &pin(),
    );
    assert_eq!(verdict, Verdict::Missed(MissCause::Late));
}

#[test]
fn a_late_reply_is_not_read_even_when_it_is_valid() {
    let request = request(Direction::Request, DataZone::Zone3, CLEAN);
    let valid = reply_bytes(&request);
    let mut client = client();
    assert_eq!(
        check(
            &mut client,
            secs(1),
            ms(260),
            &request,
            Answer::Bytes(&valid)
        ),
        Verdict::Missed(MissCause::Late)
    );
    // Nor is garbage looked at: it is late, and that is the whole answer.
    assert_eq!(
        check(
            &mut client,
            secs(2),
            ms(260),
            &request,
            Answer::Bytes(b"not json")
        ),
        Verdict::Missed(MissCause::Late)
    );
    assert_eq!(
        check(&mut client, secs(3), ms(260), &request, Answer::Absent),
        Verdict::Missed(MissCause::Late)
    );
}

#[test]
fn no_answer_in_time_is_unreachable() {
    let request = request(Direction::Request, DataZone::Zone3, CLEAN);
    let mut client = client();
    assert_eq!(
        check(&mut client, secs(1), ms(5), &request, Answer::Absent),
        Verdict::Missed(MissCause::Unreachable)
    );
}

#[test]
fn a_reply_that_is_refused_says_why() {
    let asked = request(Direction::Request, DataZone::Zone3, CLEAN);
    let other = request(Direction::Request, DataZone::Zone3, SECRET);
    let mut client = client();

    let mut run = |bytes: &[u8]| check(&mut client, secs(1), ms(10), &asked, Answer::Bytes(bytes));

    assert_eq!(
        run(b"not json"),
        Verdict::Missed(MissCause::InvalidReply(ReplyError::Malformed))
    );
    assert_eq!(
        run(&reply_bytes(&other)),
        Verdict::Missed(MissCause::InvalidReply(ReplyError::RequestMismatch))
    );

    let from_other_detector = tatarus_inspection_service::contract::ScreenReply::from_result(
        &asked,
        &other_pin(),
        &crate::common::scan(&asked),
    )
    .unwrap()
    .to_json()
    .unwrap();
    assert_eq!(
        run(&from_other_detector),
        Verdict::Missed(MissCause::InvalidReply(ReplyError::PinMismatch))
    );

    let mut v: Value = serde_json::from_slice(&reply_bytes(&asked)).unwrap();
    v["max_score_bps"] = json!(10_001);
    assert_eq!(
        run(&serde_json::to_vec(&v).unwrap()),
        Verdict::Missed(MissCause::InvalidReply(ReplyError::ScoreOutOfRange))
    );
}

#[test]
fn every_kind_of_miss_is_a_failure_of_the_service() {
    let request = request(Direction::Request, DataZone::Zone3, CLEAN);
    let valid = reply_bytes(&request);
    type Case<'a> = (&'a str, Duration, Answer<'a>);
    let cases: [Case<'_>; 3] = [
        ("late", ms(300), Answer::Bytes(&valid)),
        ("unreachable", ms(10), Answer::Absent),
        ("invalid", ms(10), Answer::Bytes(b"{}")),
    ];
    for (name, elapsed, answer) in cases {
        let mut client = client();
        for n in 0..10u64 {
            let verdict = check(&mut client, ms(n), elapsed, &request, answer);
            assert!(matches!(verdict, Verdict::Missed(_)), "{name}");
        }
        assert_eq!(client.breaker_mut().state(), BreakerState::Open, "{name}");
        assert_eq!(
            client.begin(secs(1), &request).unwrap_err(),
            MissCause::BreakerRefused(Refusal::Open),
            "{name}"
        );
    }
}

#[test]
fn a_reply_that_says_block_is_a_healthy_service() {
    let request = request(Direction::Request, DataZone::Zone3, SECRET);
    let blocked = reply_bytes(&request);
    let mut client = client();
    for n in 0..50u64 {
        let verdict = check(
            &mut client,
            ms(n),
            ms(10),
            &request,
            Answer::Bytes(&blocked),
        );
        let Verdict::Inspected(read) = verdict else {
            panic!("a block reply was not used");
        };
        assert_eq!(read.action(), InspectionAction::Block);
    }
    assert_eq!(client.breaker_mut().state(), BreakerState::Closed);
    assert_eq!(client.breaker_mut().counts(ms(50)).failures, 0);
    assert_eq!(client.breaker_mut().counts(ms(50)).calls, 50);
}

#[test]
fn a_clock_that_runs_backwards_makes_the_check_late() {
    let request = request(Direction::Request, DataZone::Zone3, CLEAN);
    let valid = reply_bytes(&request);
    let mut client = client();
    let pending = client.begin(secs(10), &request).unwrap();
    let verdict = client.finish(pending, secs(9), Answer::Bytes(&valid), &request, &pin());
    assert_eq!(verdict, Verdict::Missed(MissCause::Late));
}

#[test]
fn an_open_breaker_sends_nothing_and_a_probe_that_succeeds_ends_the_outage() {
    let request = request(Direction::Request, DataZone::Zone3, CLEAN);
    let valid = reply_bytes(&request);
    let mut client = client();
    for n in 0..10u64 {
        let verdict = check(&mut client, ms(n), ms(300), &request, Answer::Absent);
        assert!(matches!(verdict, Verdict::Missed(_)));
    }
    assert_eq!(
        client.begin(secs(3), &request).unwrap_err(),
        MissCause::BreakerRefused(Refusal::Open)
    );
    // After the cool-down one probe goes, and a second waits for it.
    let probe = client.begin(secs(6), &request).unwrap();
    assert_eq!(
        client.begin(secs(6), &request).unwrap_err(),
        MissCause::BreakerRefused(Refusal::ProbeInFlight)
    );
    let verdict = client.finish(
        probe,
        secs(6) + ms(20),
        Answer::Bytes(&valid),
        &request,
        &pin(),
    );
    assert!(matches!(verdict, Verdict::Inspected(_)));
    assert_eq!(client.breaker_mut().state(), BreakerState::Closed);
    assert!(client.begin(secs(7), &request).is_ok());
}

#[test]
fn a_probe_that_misses_keeps_the_breaker_open() {
    let request = request(Direction::Request, DataZone::Zone3, CLEAN);
    let mut client = client();
    for n in 0..10u64 {
        let verdict = check(&mut client, ms(n), ms(300), &request, Answer::Absent);
        assert!(matches!(verdict, Verdict::Missed(_)));
    }
    let probe = client.begin(secs(6), &request).unwrap();
    let verdict = client.finish(probe, secs(6) + ms(300), Answer::Absent, &request, &pin());
    assert_eq!(verdict, Verdict::Missed(MissCause::Late));
    assert_eq!(client.breaker_mut().state(), BreakerState::Open);
    assert_eq!(
        client.begin(secs(7), &request).unwrap_err(),
        MissCause::BreakerRefused(Refusal::Open)
    );
}
