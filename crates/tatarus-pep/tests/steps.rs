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
    PAYLOAD, RESERVATION, allow, call, edge_user, facts, harmless_tool, ordinary_call, trace,
    workload,
};
use tatarus_core::{Outcome, Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Budget, Call, CallTag, Decider, EngineReply, Freshness, Port,
    PortFailure, Refused, RevocationView, RouteRules, TokenAnswer, Verdict, authenticate,
};

fn current(freshness: Freshness) -> Port<RevocationView> {
    Ok(RevocationView {
        listed: false,
        freshness,
    })
}

/// Gates 1 to 3 for a workload call, every answer allowing.
fn admitted<'c>(call: &'c Call<'c>, freshness: Freshness) -> Admitted<'c> {
    authenticate(call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(current(freshness))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
        .route_rules(Ok(RouteRules::Pass))
        .unwrap()
}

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
    let step = step.revocation(current(Freshness::Warning)).unwrap();
    assert_eq!(step.token(), Some(&facts()));
    let step = step
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
        .route_rules(Ok(RouteRules::Pass))
        .unwrap();
    assert_eq!(step.token(), Some(&facts()));
    assert_eq!(step.freshness(), Freshness::Warning);
    assert_eq!(step.abandon(), RESERVATION);
}

#[test]
fn every_call_gets_its_own_tag() {
    let call = ordinary_call();
    let first = admitted(&call, Freshness::Fresh);
    let second = admitted(&call, Freshness::Fresh);
    assert_ne!(first.tag(), second.tag());
    assert_eq!(CallTag::echoed(first.tag().value()), first.tag());
    assert_eq!(first.abandon(), RESERVATION);
    assert_eq!(second.abandon(), RESERVATION);
}

#[test]
fn an_allow_for_one_call_does_not_forward_another() {
    // Two calls are at the Engine at once and the adapter crosses their
    // replies. Neither is forwarded with the other's payload.
    let call_a = ordinary_call();
    let call_b = ordinary_call();
    let step_a = admitted(&call_a, Freshness::Fresh);
    let step_b = admitted(&call_b, Freshness::Fresh);
    let reply_for = |step: &Admitted<'_>| {
        Ok(EngineReply {
            tag: step.tag(),
            answer: allow(harmless_tool()),
        })
    };
    let (reply_a, reply_b) = (reply_for(&step_a), reply_for(&step_b));

    for (step, crossed) in [(step_a, reply_b), (step_b, reply_a)] {
        let Verdict::Refuse(refused) = step.engine(crossed) else {
            panic!("forwarded one call on the allow for another");
        };
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::PolicyError, Stage::Authorize).with_trace(trace())
        );
        assert_eq!(refused.decider(), Decider::EnforcementPoint);
        assert_eq!(refused.budget(), Budget::Release(RESERVATION));
        assert_eq!(refused.outcome(), Some(Outcome::NotSent));
    }
}

#[test]
fn an_allow_with_the_calls_own_tag_is_forwarded() {
    let call = ordinary_call();
    let step = admitted(&call, Freshness::Fresh);
    let reply = Ok(EngineReply {
        tag: step.tag(),
        answer: allow(harmless_tool()),
    });
    let Verdict::Forward(forward) = step.engine(reply) else {
        panic!("not forwarded");
    };
    let (payload, dispatched) = forward.dispatch();
    assert_eq!(payload, PAYLOAD);
    let _closed = dispatched.not_sent();
}

#[test]
fn giving_a_call_up_returns_the_reservation_to_release() {
    let call = ordinary_call();
    let reserved = authenticate(&call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(current(Freshness::Fresh))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap();
    assert_eq!(reserved.abandon(), RESERVATION);
    assert_eq!(admitted(&call, Freshness::Fresh).abandon(), RESERVATION);
}
