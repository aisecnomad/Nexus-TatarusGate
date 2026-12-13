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
    ALL_STATES, FAILURES, PAYLOAD, RESERVATION, admitted, admitted_in, allow, call, cleared,
    copy_in, dangerous_tool, echo, edge_user, engine_then, facts, harmless_tool, operation,
    ordinary_call, trace, workload,
};
use tatarus_core::{ActionClass, ActionClasses, Effect, Outcome, Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Answered, Authenticated, Budget, Cleared, Completion, Decider,
    Delivery, Dispatched, EchoedTag, EngineReply, Forward, Freshness, Orphan, Paused, PortFailure,
    Refused, Reserved, RevocationView, RouteRules, Ruling, Target, TargetKind, TokenAnswer,
    TokenChecked, Verdict, Verified, authenticate,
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
    assert_eq!(step.abandon().budget(), Budget::Release(RESERVATION));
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
    let (first_tag, second_tag) = (first.tag(), second.tag());
    // A call given up names itself by the tag the Engine was sent.
    assert_eq!(first.abandon().tag(), first_tag);
    assert_eq!(second.abandon().tag(), second_tag);
}

/// An answer of admission that names a limit, as a function of the delay the
/// limiter gave.
type LimitAnswer = fn(Option<u32>) -> AdmissionAnswer;

/// The four limits admission can hit, each with the answer that names it.
const LIMITS: [(LimitAnswer, Reason); 4] = [
    (
        |retry_after_secs| AdmissionAnswer::RateLimited { retry_after_secs },
        Reason::RateLimited,
    ),
    (
        |retry_after_secs| AdmissionAnswer::CallBudgetExhausted { retry_after_secs },
        Reason::CallBudgetExhausted,
    ),
    (
        |retry_after_secs| AdmissionAnswer::BudgetExhausted { retry_after_secs },
        Reason::BudgetExhausted,
    ),
    (
        |retry_after_secs| AdmissionAnswer::Overloaded { retry_after_secs },
        Reason::Overloaded,
    ),
];

#[test]
fn a_limit_that_says_when_it_lifts_is_passed_on_up_to_five_minutes() {
    let call = ordinary_call();
    for (limit, reason) in LIMITS {
        let default = Refusal::new(reason, Stage::Admit).retry_after_secs;
        assert!(default.is_some(), "{reason}");
        for (sent, kept) in [
            (None, default),
            (Some(0), default),
            (Some(1), Some(1)),
            (Some(7), Some(7)),
            (Some(300), Some(300)),
            (Some(301), Some(300)),
            (Some(u32::MAX), Some(300)),
        ] {
            let refused = authenticate(&call)
                .unwrap()
                .token(Some(Ok(TokenAnswer::Valid(facts()))))
                .unwrap()
                .revocation(copy_in(Freshness::Fresh))
                .unwrap()
                .admit(Ok(limit(sent)))
                .unwrap_err();
            let mut told = Refusal::new(reason, Stage::Admit).with_trace(trace());
            told.retry_after_secs = kept;
            assert_eq!(refused.refusal(), &told, "{reason} {sent:?}");
            // The delay changes what the caller is told and nothing else.
            assert_eq!(refused.decider(), Decider::EnforcementPoint);
            assert_eq!(refused.budget(), Budget::Untouched);
            assert_eq!(refused.outcome(), None);
        }
    }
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
        // No `Cleared` comes out, so there is nothing to give a lookup to.
        let Ruling::Refuse(refused) = step.engine(crossed) else {
            panic!("went on with one call on the allow for another");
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
        let Verdict::Refuse(refused) = engine_then(step, reply, copy_in(Freshness::Fresh)) else {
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
    let Verdict::Forward(forward) = engine_then(step, reply, copy_in(Freshness::Fresh)) else {
        panic!("not forwarded");
    };
    let (payload, dispatched) = forward.dispatch();
    assert_eq!(payload.payload(), PAYLOAD.as_bytes());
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
        match engine_then(step, reply, copy_in(now)) {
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

/// A refusal gate 7 makes before anything was sent.
fn stopped_at_dispatch(refused: &Refused, reason: Reason) {
    assert_eq!(
        refused.refusal(),
        &Refusal::new(reason, Stage::Dispatch).with_trace(trace())
    );
    assert_eq!(refused.decider(), Decider::EnforcementPoint);
    assert_eq!(refused.budget(), Budget::Release(RESERVATION));
    assert_eq!(refused.outcome(), Some(Outcome::NotSent));
    assert_eq!(refused.operation(), Some(&operation()));
}

#[test]
fn an_allowed_call_names_what_the_node_must_look_up_again() {
    // The adapter read a harmless tool from the request. The Engine resolved
    // something else, and the lookup is about what the Engine resolved.
    let call = ordinary_call();
    let step = cleared(admitted(&call), dangerous_tool());
    assert_eq!(step.operation(), &operation());
    assert_eq!(step.target(), &dangerous_tool());
    assert_eq!(step.token(), Some(&facts()));
    assert!(!format!("{step:?}").contains(PAYLOAD));
    let given_up = step.abandon();
    assert_eq!(given_up.budget(), Budget::Release(RESERVATION));
    assert_eq!(given_up.outcome(), Some(Outcome::NotSent));
    assert_eq!(given_up.operation(), Some(&operation()));
}

#[test]
fn a_kill_that_arrived_while_the_engine_worked_stops_the_call() {
    let call = ordinary_call();
    for freshness in ALL_STATES {
        for tree_predates_heartbeat in [true, false] {
            let step = cleared(admitted(&call), harmless_tool());
            let refused = step
                .revocation(Ok(RevocationView {
                    listed: true,
                    freshness,
                    tree_predates_heartbeat,
                }))
                .unwrap_err();
            stopped_at_dispatch(&refused, Reason::Revoked);
        }
    }
}

#[test]
fn a_copy_that_cannot_be_read_again_stops_the_call() {
    let call = ordinary_call();
    for failure in FAILURES {
        let step = cleared(admitted(&call), harmless_tool());
        let refused = step.revocation(Err(failure)).unwrap_err();
        stopped_at_dispatch(&refused, Reason::StaleFreshness);
    }
}

#[test]
fn the_second_look_judges_the_engines_target_and_the_tree_as_it_is_now() {
    let call = ordinary_call();
    let now = |freshness, tree_predates_heartbeat| {
        Ok(RevocationView {
            listed: false,
            freshness,
            tree_predates_heartbeat,
        })
    };

    // A node past its budget still runs a harmless read on a live tree, and
    // not what the Engine resolved to a destructive tool.
    let step = cleared(admitted(&call), harmless_tool());
    let forward = step.revocation(now(Freshness::Restricted, true)).unwrap();
    assert_eq!(forward.operation(), &operation());
    let _closed = forward.dispatch().1.not_sent();
    let step = cleared(admitted(&call), dangerous_tool());
    let refused = step
        .revocation(now(Freshness::Restricted, true))
        .unwrap_err();
    stopped_at_dispatch(&refused, Reason::StaleFreshness);

    // The copy now says the tree began after its last heartbeat. Past the
    // budget that tree does not count as live, whatever gate 2 saw.
    let step = cleared(admitted(&call), harmless_tool());
    let refused = step
        .revocation(now(Freshness::Restricted, false))
        .unwrap_err();
    stopped_at_dispatch(&refused, Reason::StaleFreshness);

    // A copy that is fresh now does not undo a stale state at gate 2.
    let step = cleared(admitted_in(&call, Freshness::Restricted), dangerous_tool());
    let refused = step.revocation(now(Freshness::Fresh, true)).unwrap_err();
    stopped_at_dispatch(&refused, Reason::StaleFreshness);
}

#[test]
fn a_model_request_that_enables_a_hosted_tool_is_judged_as_the_tool() {
    // The adapter saw a model route. The Engine found that the request
    // enables a registered hosted tool that fetches from the internet, and
    // resolved the call as `Allowed::target` says it must: a tool, in the
    // classes of the route and of the hosted tool together.
    let model_route = Target {
        audience: Some(common::audience()),
        kind: TargetKind::Model,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::ReadOnly,
    };
    let with_hosted_fetch = Target {
        audience: Some(common::audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[
            ActionClass::InternalRecord,
            ActionClass::ExternalSink,
        ])),
        effect: Effect::ReadOnly,
    };
    let external_model = Target {
        kind: TargetKind::Model,
        ..with_hosted_fetch.clone()
    };
    let call = call(Some(workload()), true, model_route.clone());

    for stale in [
        Freshness::Restricted,
        Freshness::SustainedPartition,
        Freshness::Contained,
    ] {
        // The model alone still answers a live tree on a node past its
        // budget.
        let step = cleared(admitted_in(&call, stale), model_route.clone());
        let forward = step.revocation(copy_in(stale)).unwrap();
        let _closed = forward.dispatch().1.not_sent();

        // The combined hosted-tool classes and a model route with the same
        // classes are both refused.
        for target in [&with_hosted_fetch, &external_model] {
            let step = cleared(admitted_in(&call, stale), target.clone());
            let refused = step.revocation(copy_in(stale)).unwrap_err();
            stopped_at_dispatch(&refused, Reason::StaleFreshness);
        }
    }
}

#[test]
fn only_an_allow_goes_on_to_the_second_look() {
    let call = ordinary_call();
    for failure in FAILURES {
        let step = admitted(&call);
        match step.engine::<&str>(Err(failure)) {
            Ruling::Refuse(refused) => {
                assert_eq!(refused.budget(), Budget::Release(RESERVATION));
                assert_eq!(refused.outcome(), Some(Outcome::NotSent));
                assert_eq!(refused.operation(), None);
            }
            other @ (Ruling::Allow(_) | Ruling::Pause(_)) => panic!("{failure:?}: {other:?}"),
        }
    }
}

#[test]
fn every_step_and_result_can_be_held_across_a_wait_on_any_thread() {
    // An asynchronous adapter holds a step, or a reference to one, while it
    // waits for a dependency, and its runtime may move the wait to another
    // thread. A step that could not go would force such an adapter to keep
    // the call's state outside these types.
    fn crosses<T: Send + Sync>() {}
    crosses::<Authenticated<'static>>();
    crosses::<TokenChecked<'static>>();
    crosses::<Verified<'static>>();
    crosses::<Reserved<'static>>();
    crosses::<Admitted<'static>>();
    crosses::<Ruling<'static, String>>();
    crosses::<Cleared<'static, String>>();
    crosses::<Verdict>();
    crosses::<Forward>();
    crosses::<tatarus_pep::AuthorizedDispatch>();
    crosses::<Dispatched>();
    crosses::<Answered>();
    crosses::<Completion<String>>();
    crosses::<Delivery<String>>();
    crosses::<Refused>();
    crosses::<Paused>();
    crosses::<Orphan>();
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
    assert_eq!(reserved.abandon().budget(), Budget::Release(RESERVATION));
    assert_eq!(
        admitted(&call).abandon().budget(),
        Budget::Release(RESERVATION)
    );
}

#[test]
fn the_engine_destination_and_request_digest_are_mandatory_and_cannot_be_swapped() {
    for failure in ["unknown", "redirected", "changed bytes"] {
        let mut call = ordinary_call();
        let tatarus_pep::EngineAnswer::Allow(mut allowed) = allow(harmless_tool()) else {
            panic!("fixture must allow");
        };
        match failure {
            "unknown" => {
                call.target.audience = None;
                allowed.target.audience = None;
            }
            "redirected" => {
                allowed.target.audience = Some(
                    tatarus_core::ResourceUri::parse("https://elsewhere.example.org").unwrap(),
                );
            }
            _ => allowed.payload = "other bytes",
        }
        let step = admitted(&call);
        let reply = EngineReply {
            tag: echo(step.tag()),
            answer: tatarus_pep::EngineAnswer::Allow(allowed),
        };
        let Verdict::Refuse(mut refused) = engine_then(step, Ok(reply), copy_in(Freshness::Fresh))
        else {
            panic!("unexpected dispatch on {failure}");
        };
        assert_eq!(refused.refusal().reason, Reason::PolicyError);
        assert_eq!(refused.operation(), Some(&operation()));
        assert_eq!(refused.outcome(), Some(Outcome::NotSent));
        assert_eq!(refused.budget(), Budget::Release(RESERVATION));
        assert!(refused.take_debt().is_some());
    }
}

#[test]
fn the_authorized_bytes_are_frozen_before_the_intent_and_the_transport_sees_one_decision() {
    // A second read from this adapter would yield a different body.
    struct Changing(std::cell::Cell<bool>);
    impl AsRef<[u8]> for Changing {
        fn as_ref(&self) -> &[u8] {
            if self.0.replace(true) {
                b"replacement"
            } else {
                PAYLOAD.as_bytes()
            }
        }
    }
    let call = ordinary_call();
    let step = admitted(&call);
    let request_digest = tatarus_crypto::sha256(PAYLOAD.as_bytes());
    let policy_version = tatarus_crypto::sha256(b"platform:7");
    let reply = EngineReply {
        tag: echo(step.tag()),
        answer: tatarus_pep::EngineAnswer::Allow(tatarus_pep::Allowed {
            target: harmless_tool(),
            operation: operation(),
            payload: Changing(std::cell::Cell::new(false)),
            request_digest,
            policy_version,
            registry_version: 43,
        }),
    };
    let Verdict::Forward(forward) = engine_then(step, Ok(reply), copy_in(Freshness::Fresh)) else {
        panic!("expected a forward");
    };
    assert_eq!(forward.payload_digest(), request_digest);
    let (request, dispatched) = forward.dispatch();
    assert_eq!(request.payload(), PAYLOAD.as_bytes());
    assert_eq!(request.payload_digest(), request_digest);
    assert_eq!(request.audience(), &common::audience());
    assert_eq!(request.operation(), dispatched.operation());
    assert_eq!(request.policy_version(), policy_version);
    assert_eq!(request.registry_version(), 43);
    assert!(!format!("{request:?}").contains(PAYLOAD));
    assert!(dispatched.not_sent().take_debt().is_some());
}
