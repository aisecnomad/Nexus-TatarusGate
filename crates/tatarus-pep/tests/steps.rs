//! The step API, called the way an asynchronous adapter calls it.
//!
//! `decide` asks each dependency itself, so it cannot skip one or hand a
//! step another call's answer. An adapter that drives the steps can. These
//! tests do what such an adapter might do wrong and check that the call is
//! refused.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{
    PAYLOAD, RESERVATION, admitted, admitted_in, allow, call, copy_in, echo, edge_user, facts,
    harmless_tool, operation, ordinary_call, trace, workload,
};
use tatarus_core::{Outcome, Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Budget, Decider, EchoedTag, EngineReply, Freshness, PortFailure,
    Refused, RouteRules, TokenAnswer, Verdict, authenticate,
};

fn invalid_token(refused: &Refused) {
    assert_eq!(
        refused.refusal(),
        &Refusal::new(Reason::InvalidToken, Stage::VerifyTokens).with_trace(trace())
    );
    assert_eq!(refused.decider(), Decider::EnforcementPoint);
    assert_eq!(refused.budget(), Budget::Untouched);
    assert_eq!(refused.outcome(), None);
}

#[test]
fn a_workload_whose_token_nobody_verified_is_refused() {
    let call = ordinary_call();
    let step = authenticate(&call).unwrap();
    assert!(step.needs_token_verification());
    // The adapter skipped the verifier.
    invalid_token(&step.token(None).unwrap_err());
}

#[test]
fn a_workload_without_a_token_is_refused_whatever_the_adapter_reports() {
    let call = call(Some(workload()), false, harmless_tool());
    let answers = [
        None,
        Some(Ok(TokenAnswer::Valid(facts()))),
        Some(Err(PortFailure::Unavailable)),
    ];
    for answer in answers {
        let step = authenticate(&call).unwrap();
        assert!(!step.needs_token_verification());
        invalid_token(&step.token(answer).unwrap_err());
    }
}

#[test]
fn a_user_at_the_edge_is_refused_if_a_token_or_a_verifier_answer_is_present() {
    let with_token = call(Some(edge_user()), true, harmless_tool());
    let without = call(Some(edge_user()), false, harmless_tool());
    let valid = || Some(Ok(TokenAnswer::Valid(facts())));

    // A delegation token on a call that starts a tree was issued to someone
    // else, verified or not.
    for answer in [None, valid(), Some(Err(PortFailure::DeadlineExceeded))] {
        let step = authenticate(&with_token).unwrap();
        assert!(!step.needs_token_verification());
        invalid_token(&step.token(answer).unwrap_err());
    }
    // No token, yet the adapter reports a verified one: the facts would name
    // a tree this caller never proved it holds.
    invalid_token(&authenticate(&without).unwrap().token(valid()).unwrap_err());

    let step = authenticate(&without).unwrap().token(None).unwrap();
    assert_eq!(step.token(), None);
}

#[test]
fn the_steps_carry_the_token_facts_and_the_freshness_to_the_engine_request() {
    let call = ordinary_call();
    let step = authenticate(&call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap();
    assert_eq!(step.token(), Some(&facts()));
    let step = step.revocation(copy_in(Freshness::Warning)).unwrap();
    assert_eq!(step.token(), Some(&facts()));
    let step = step
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
        .route_rules(Ok(RouteRules::Pass))
        .unwrap();
    assert_eq!(step.token(), Some(&facts()));
    assert_eq!(step.freshness(), Freshness::Warning);
    assert!(step.tree_is_live());
    assert_eq!(step.abandon(), RESERVATION);
}

#[test]
fn every_call_gets_its_own_tag_and_no_tag_is_zero() {
    let call = ordinary_call();
    let first = admitted(&call);
    let second = admitted(&call);
    assert_ne!(first.tag(), second.tag());
    assert_ne!(first.tag().wire(), second.tag().wire());
    for tag in [first.tag(), second.tag()] {
        // The half chosen at random per process always has its top bit set,
        // so a reply whose tag was never filled in matches nothing.
        assert_eq!(tag.wire() >> 127, 1);
    }
    assert_eq!(first.tag().wire() >> 64, second.tag().wire() >> 64);
    assert_eq!(first.abandon(), RESERVATION);
    assert_eq!(second.abandon(), RESERVATION);
}

fn policy_error(refused: &Refused) {
    assert_eq!(
        refused.refusal(),
        &Refusal::new(Reason::PolicyError, Stage::Authorize).with_trace(trace())
    );
    assert_eq!(refused.decider(), Decider::EnforcementPoint);
    assert_eq!(refused.budget(), Budget::Release(RESERVATION));
    assert_eq!(refused.outcome(), Some(Outcome::NotSent));
    assert_eq!(
        refused.operation(),
        None,
        "a reply about another call opened nothing for this one"
    );
}

#[test]
fn an_allow_for_one_call_does_not_forward_another() {
    // Two calls are at the Engine at once and the adapter crosses their
    // replies. Neither is forwarded with the other's payload.
    let call_a = ordinary_call();
    let call_b = ordinary_call();
    let step_a = admitted(&call_a);
    let step_b = admitted(&call_b);
    let reply_for = |step: &Admitted<'_>| {
        Ok(EngineReply {
            tag: echo(step.tag()),
            answer: allow(harmless_tool()),
        })
    };
    let (reply_a, reply_b) = (reply_for(&step_a), reply_for(&step_b));

    for (step, crossed) in [(step_a, reply_b), (step_b, reply_a)] {
        let Verdict::Refuse(refused) = step.engine(crossed, |_, _, _| {
            panic!("unmatched allow must not reach the dispatch lookup")
        }) else {
            panic!("forwarded one call on the allow for another");
        };
        policy_error(&refused);
    }
}

#[test]
fn a_reply_whose_tag_is_off_by_anything_is_not_about_this_call() {
    let call = ordinary_call();
    for case in 0..6 {
        let step = admitted(&call);
        let wire = step.tag().wire();
        let stranger = match case {
            // A tag field that was never filled in.
            0 => 0,
            1 => wire.wrapping_add(1),
            2 => wire.wrapping_sub(1),
            // This call's counter under another process's random half.
            3 => wire ^ (1 << 64),
            // This process's random half with another counter.
            4 => wire ^ 1,
            // Only the counter, as a 64-bit Engine field would carry it.
            _ => wire & u128::from(u64::MAX),
        };
        assert_ne!(stranger, wire);
        let reply = Ok(EngineReply {
            tag: EchoedTag::from_wire(stranger),
            answer: allow(harmless_tool()),
        });
        let Verdict::Refuse(refused) = step.engine(reply, |_, _, _| copy_in(Freshness::Fresh))
        else {
            panic!("forwarded on a reply tagged {stranger}");
        };
        policy_error(&refused);
    }
}

#[test]
fn an_allow_with_the_calls_own_tag_is_forwarded() {
    let call = ordinary_call();
    let step = admitted(&call);
    let reply = Ok(EngineReply {
        tag: echo(step.tag()),
        answer: allow(harmless_tool()),
    });
    let Verdict::Forward(forward) = step.engine(reply, |_, _, _| copy_in(Freshness::Fresh)) else {
        panic!("not forwarded");
    };
    let (payload, dispatched) = forward.dispatch();
    assert_eq!(payload, PAYLOAD);
    let _closed = dispatched.not_sent();
}

#[test]
fn the_state_when_the_reply_arrives_is_judged_as_well_as_the_state_at_gate_2() {
    // An adapter driving the steps reports the node's state itself.
    let call = ordinary_call();
    for (at_gate_2, now, forwarded) in [
        (Freshness::Fresh, Freshness::Fresh, true),
        (Freshness::Fresh, Freshness::Contained, true),
        (Freshness::Fresh, Freshness::Unverified, false),
        (Freshness::Contained, Freshness::Fresh, true),
    ] {
        let step = admitted_in(&call, at_gate_2);
        let reply = Ok(EngineReply {
            tag: echo(step.tag()),
            answer: allow(harmless_tool()),
        });
        match step.engine(reply, |_, _, _| copy_in(now)) {
            Verdict::Forward(forward) => {
                assert!(forwarded, "{at_gate_2:?} then {now:?}");
                let _closed = forward.dispatch().1.not_sent();
            }
            Verdict::Refuse(refused) => {
                assert!(!forwarded, "{at_gate_2:?} then {now:?}");
                assert_eq!(refused.refusal().reason, Reason::StaleFreshness);
                assert_eq!(refused.budget(), Budget::Release(RESERVATION));
                assert_eq!(refused.operation(), Some(&operation()));
            }
            Verdict::Pause(paused) => panic!("{paused:?}"),
        }
    }
}

#[test]
fn giving_a_call_up_returns_the_reservation_to_release() {
    let call = ordinary_call();
    let reserved = authenticate(&call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(copy_in(Freshness::Fresh))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap();
    assert_eq!(reserved.abandon(), RESERVATION);
    assert_eq!(admitted(&call).abandon(), RESERVATION);
}
