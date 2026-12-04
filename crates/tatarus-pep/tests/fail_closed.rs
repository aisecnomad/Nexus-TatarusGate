//! A call is forwarded only when every step allows it.
//!
//! These tests script every dependency of the hook and enumerate what each
//! one can answer, including the three ways it can fail to answer. They
//! check four things about every case: whether the call is forwarded, what
//! the caller is told, which dependencies were asked, and what happens to
//! the budget reservation.

// Test helpers outside `#[test]` functions assert too, which the workspace
// lints allow only inside test functions.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::time::Duration;

use common::{
    ALL_STATES, FAILURES, ORDER, OTHER_TRACE, PAYLOAD, RESERVATION, Script, TOKEN, allow, call,
    dangerous_tool, edge_user, every_target, facts, forward_to, harmless_tool, operation,
    ordinary_call, other_operation, run, ticket, trace, workload,
};
use proptest::prelude::*;
use tatarus_core::{
    ActionClass, ActionClasses, Effect, Outcome, Reason, ReasonKind, Refusal, Stage, TraceId,
};
use tatarus_pep::{
    AdmissionAnswer, Budget, Call, Caller, Completion, Decider, EngineAnswer, Freshness, Pending,
    Port, PortFailure, ResponseAnswer, ResponseReply, RevocationView, RouteRules, Target,
    TargetKind, TokenAnswer, Verdict,
};

/// What a refused call looked like.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    reason: Reason,
    stage: Stage,
    decider: Decider,
    budget: Budget,
    outcome: Option<Outcome>,
    asked: Vec<&'static str>,
}

fn refused(call: &Call<'_>, script: Script) -> Seen {
    let (verdict, asked) = run(call, script);
    match verdict {
        Verdict::Refuse(refused) => {
            assert_eq!(refused.refusal().trace_id.as_ref(), Some(&trace()));
            Seen {
                reason: refused.refusal().reason,
                stage: refused.refusal().stage,
                decider: refused.decider(),
                budget: refused.budget(),
                outcome: refused.outcome(),
                asked,
            }
        }
        Verdict::Forward(_) => panic!("forwarded a call that must be refused"),
        Verdict::Pause(_) => panic!("paused a call that must be refused"),
    }
}

/// A refusal the enforcement point decided before the Engine was asked.
fn local(reason: Reason, stage: Stage, budget: Budget, asked: usize) -> Seen {
    Seen {
        reason,
        stage,
        decider: Decider::EnforcementPoint,
        budget,
        outcome: None,
        asked: ORDER[..asked].to_vec(),
    }
}

/// A refusal the enforcement point decided on the Engine's reply. The
/// reservation is released and the Engine is told that nothing was sent.
fn after_engine(reason: Reason, stage: Stage) -> Seen {
    Seen {
        reason,
        stage,
        decider: Decider::EnforcementPoint,
        budget: Budget::Release(RESERVATION),
        outcome: Some(Outcome::NotSent),
        asked: ORDER.to_vec(),
    }
}

#[test]
fn a_call_that_every_step_allows_is_forwarded() {
    let (verdict, asked) = run(&ordinary_call(), Script::allowing());
    let Verdict::Forward(forward) = verdict else {
        panic!("not forwarded: {verdict:?}");
    };
    assert_eq!(forward.operation(), &operation());
    assert_eq!(forward.target(), &harmless_tool());
    assert_eq!(asked, ORDER);
    let (payload, dispatched) = forward.dispatch();
    assert_eq!(payload, PAYLOAD);
    assert_eq!(dispatched.operation(), &operation());
    let _closed = dispatched.not_sent();
}

#[test]
fn a_call_with_no_proved_caller_is_refused_before_anything_is_asked() {
    for token in [false, true] {
        let seen = refused(&call(None, token, harmless_tool()), Script::allowing());
        assert_eq!(
            seen,
            local(
                Reason::Unauthenticated,
                Stage::Authenticate,
                Budget::Untouched,
                0
            )
        );
    }
}

#[test]
fn a_workload_without_a_token_is_refused_and_the_verifier_is_not_asked() {
    let seen = refused(
        &call(Some(workload()), false, harmless_tool()),
        Script::allowing(),
    );
    assert_eq!(
        seen,
        local(
            Reason::InvalidToken,
            Stage::VerifyTokens,
            Budget::Untouched,
            0
        )
    );
}

#[test]
fn a_user_at_the_edge_needs_no_token_and_must_not_present_one() {
    let (verdict, asked) = run(
        &call(Some(edge_user()), false, harmless_tool()),
        Script::allowing(),
    );
    let Verdict::Forward(forward) = verdict else {
        panic!("not forwarded: {verdict:?}");
    };
    let _closed = forward.dispatch().1.not_sent();
    assert_eq!(asked, ORDER[1..]);

    let seen = refused(
        &call(Some(edge_user()), true, harmless_tool()),
        Script::allowing(),
    );
    assert_eq!(
        seen,
        local(
            Reason::InvalidToken,
            Stage::VerifyTokens,
            Budget::Untouched,
            0
        )
    );
}

#[test]
fn a_bad_token_is_a_401_and_a_verifier_that_is_down_is_an_outage() {
    let cases = [
        (Ok(TokenAnswer::Invalid), Reason::InvalidToken, 401),
        (Ok(TokenAnswer::ProofRequired), Reason::ProofRequired, 401),
        (Ok(TokenAnswer::TreeExpired), Reason::TreeExpired, 401),
        (Err(PortFailure::Malformed), Reason::InvalidToken, 401),
        (
            Err(PortFailure::Unavailable),
            Reason::DependencyUnavailable,
            503,
        ),
        (
            Err(PortFailure::DeadlineExceeded),
            Reason::DependencyUnavailable,
            503,
        ),
    ];
    for (answer, reason, status) in cases {
        let script = Script {
            token: answer,
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            local(reason, Stage::VerifyTokens, Budget::Untouched, 1)
        );
        assert_eq!(seen.reason.http_status(), status);
    }
}

#[test]
fn a_listed_call_is_revoked_whatever_the_freshness() {
    for freshness in ALL_STATES {
        let script = Script {
            revocation: Ok(RevocationView {
                listed: true,
                freshness,
            }),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            local(Reason::Revoked, Stage::VerifyTokens, Budget::Untouched, 2)
        );
    }
}

#[test]
fn a_revocation_copy_that_cannot_be_read_is_an_outage_for_every_call() {
    for failure in FAILURES {
        let script = Script {
            revocation: Err(failure),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            local(
                Reason::StaleFreshness,
                Stage::VerifyTokens,
                Budget::Untouched,
                2
            )
        );
        assert_eq!(seen.reason.http_status(), 503);
    }
}

#[test]
fn a_stale_copy_refuses_what_the_ladder_refuses_as_an_outage() {
    let script = Script {
        revocation: Ok(RevocationView {
            listed: false,
            freshness: Freshness::Restricted,
        }),
        ..Script::allowing()
    };
    let seen = refused(
        &call(Some(workload()), true, dangerous_tool()),
        script.clone(),
    );
    assert_eq!(
        seen,
        local(
            Reason::StaleFreshness,
            Stage::VerifyTokens,
            Budget::Untouched,
            2
        )
    );

    let (verdict, _) = run(&ordinary_call(), script);
    let Verdict::Forward(forward) = verdict else {
        panic!("not forwarded: {verdict:?}");
    };
    let _closed = forward.dispatch().1.not_sent();
}

#[test]
fn every_answer_of_admission_but_admitted_refuses_and_reserves_nothing() {
    let cases = [
        (Ok(AdmissionAnswer::RateLimited), Reason::RateLimited),
        (
            Ok(AdmissionAnswer::CallBudgetExhausted),
            Reason::CallBudgetExhausted,
        ),
        (
            Ok(AdmissionAnswer::BudgetExhausted),
            Reason::BudgetExhausted,
        ),
        (Ok(AdmissionAnswer::Overloaded), Reason::Overloaded),
        (Err(PortFailure::Unavailable), Reason::DependencyUnavailable),
        (
            Err(PortFailure::DeadlineExceeded),
            Reason::DependencyUnavailable,
        ),
        (Err(PortFailure::Malformed), Reason::DependencyUnavailable),
    ];
    for (answer, reason) in cases {
        let script = Script {
            admission: answer,
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(seen, local(reason, Stage::Admit, Budget::Untouched, 3));
    }
}

#[test]
fn a_route_rule_that_does_not_hold_denies_and_an_evaluator_that_is_down_is_an_outage() {
    let cases = [
        (Ok(RouteRules::Fail), Reason::RouteForbidden, 403),
        (Err(PortFailure::Malformed), Reason::RouteForbidden, 403),
        (
            Err(PortFailure::Unavailable),
            Reason::DependencyUnavailable,
            503,
        ),
        (
            Err(PortFailure::DeadlineExceeded),
            Reason::DependencyUnavailable,
            503,
        ),
    ];
    for (answer, reason, status) in cases {
        let script = Script {
            rules: answer,
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            local(reason, Stage::Admit, Budget::Release(RESERVATION), 4)
        );
        assert_eq!(seen.reason.http_status(), status);
    }
}

#[test]
fn an_engine_that_is_down_or_late_is_an_outage_and_an_unusable_answer_is_a_deny() {
    let cases = [
        (PortFailure::Unavailable, Reason::DependencyUnavailable, 503),
        (
            PortFailure::DeadlineExceeded,
            Reason::DependencyUnavailable,
            503,
        ),
        (PortFailure::Malformed, Reason::PolicyError, 403),
    ];
    for (failure, reason, status) in cases {
        let script = Script {
            engine: Err(failure),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(seen, after_engine(reason, Stage::Authorize));
        assert_eq!(seen.reason.http_status(), status);
    }
}

#[test]
fn a_reply_about_another_call_is_a_policy_error_whatever_it_says() {
    let pending = Pending {
        refusal: Refusal::new(Reason::ApprovalRequired, Stage::Dispatch),
        ticket: ticket(),
    };
    let answers = [
        allow(harmless_tool()),
        EngineAnswer::Refuse(Refusal::new(Reason::PolicyDenied, Stage::Authorize)),
        EngineAnswer::Pause(pending),
    ];
    for answer in answers {
        let script = Script {
            engine: Ok(answer.clone()),
            echo: false,
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            after_engine(Reason::PolicyError, Stage::Authorize),
            "{answer:?}"
        );
    }
}

#[test]
fn an_allow_for_a_target_the_ladder_refuses_is_not_forwarded() {
    // The adapter read a harmless target before the body was validated, so
    // gate 2 let the call through on a stale node. The Engine then resolved
    // a different one.
    for freshness in ALL_STATES {
        if !the_table_says_it_runs(freshness, &harmless_tool(), true) {
            // Gate 2 already refuses the target the adapter read.
            let script = Script {
                revocation: Ok(RevocationView {
                    listed: false,
                    freshness,
                }),
                ..Script::allowing()
            };
            assert_eq!(
                refused(&ordinary_call(), script),
                local(
                    Reason::StaleFreshness,
                    Stage::VerifyTokens,
                    Budget::Untouched,
                    2
                ),
                "{freshness:?}"
            );
            assert_eq!(freshness, Freshness::Unverified);
            continue;
        }
        for resolved in every_target() {
            let script = Script {
                revocation: Ok(RevocationView {
                    listed: false,
                    freshness,
                }),
                engine: Ok(allow(resolved.clone())),
                ..Script::allowing()
            };
            let (verdict, _) = run(&ordinary_call(), script.clone());
            if the_table_says_it_runs(freshness, &resolved, true) {
                let Verdict::Forward(forward) = verdict else {
                    panic!("{freshness:?} {resolved:?}: {verdict:?}");
                };
                assert_eq!(forward.target(), &resolved);
                let _closed = forward.dispatch().1.not_sent();
            } else {
                assert_eq!(
                    refused(&ordinary_call(), script),
                    after_engine(Reason::StaleFreshness, Stage::Dispatch),
                    "{freshness:?} {resolved:?}"
                );
            }
        }
    }
}

#[test]
fn a_refusal_from_the_engine_is_passed_on_with_the_calls_own_trace() {
    let from_engine = Refusal::new(Reason::PolicyDenied, Stage::Authorize)
        .with_trace(TraceId::parse(OTHER_TRACE).unwrap());
    let script = Script {
        engine: Ok(EngineAnswer::Refuse(from_engine)),
        ..Script::allowing()
    };
    let seen = refused(&ordinary_call(), script);
    assert_eq!(
        seen,
        Seen {
            reason: Reason::PolicyDenied,
            stage: Stage::Authorize,
            decider: Decider::Engine,
            budget: Budget::Release(RESERVATION),
            outcome: None,
            asked: ORDER.to_vec(),
        }
    );
}

/// The refusal the caller sees when the Engine answers `given`.
fn passed_on(given: Refusal) -> Refusal {
    let script = Script {
        engine: Ok(EngineAnswer::Refuse(given)),
        ..Script::allowing()
    };
    match run(&ordinary_call(), script).0 {
        Verdict::Refuse(refused) => {
            assert_eq!(refused.decider(), Decider::Engine);
            refused.refusal().clone()
        }
        other @ (Verdict::Forward(_) | Verdict::Pause(_)) => panic!("not refused: {other:?}"),
    }
}

#[test]
fn only_what_fits_the_reason_survives_from_an_engine_refusal() {
    // A denial never invites a retry and names no operation, whatever the
    // Engine put in those fields.
    let mut denial = Refusal::new(Reason::PolicyDenied, Stage::Authorize);
    denial.retry_after_secs = Some(1);
    denial.operation_id = Some(operation());
    let seen = passed_on(denial);
    assert_eq!(seen.retry_after_secs, None);
    assert_eq!(seen.operation_id, None);
    assert_eq!(seen.trace_id, Some(trace()));

    // An outage always says when to retry: the Engine's delay if it gave a
    // usable one, the default if it gave none or zero.
    let default = Refusal::new(Reason::DependencyUnavailable, Stage::Authorize).retry_after_secs;
    assert!(default.is_some_and(|secs| secs > 0));
    for (given, expected) in [(Some(30), Some(30)), (None, default), (Some(0), default)] {
        let mut outage = Refusal::new(Reason::DependencyUnavailable, Stage::Authorize);
        outage.retry_after_secs = given;
        outage.operation_id = Some(operation());
        let seen = passed_on(outage);
        assert_eq!(seen.retry_after_secs, expected, "{given:?}");
        assert_eq!(seen.operation_id, None);
    }
}

#[test]
fn an_open_operation_reported_by_the_engine_reaches_the_caller_with_its_id() {
    let given = Refusal::new(Reason::OutcomeUnknown, Stage::Dispatch).with_operation(operation());
    let seen = passed_on(given);
    assert_eq!(seen.reason, Reason::OutcomeUnknown);
    assert_eq!(seen.http_status(), 504);
    assert_eq!(seen.operation_id, Some(operation()));
    assert_eq!(seen.retry_after_secs, None);
}

#[test]
fn a_refusal_the_engine_cannot_have_made_is_a_policy_error() {
    let with_operation =
        |stage: Stage| Refusal::new(Reason::OutcomeUnknown, stage).with_operation(operation());
    let impossible = [
        // Gates the Engine does not run on a request.
        Refusal::new(Reason::PolicyDenied, Stage::Authenticate),
        Refusal::new(Reason::PolicyDenied, Stage::VerifyTokens),
        Refusal::new(Reason::PolicyDenied, Stage::Admit),
        Refusal::new(Reason::PolicyDenied, Stage::InspectAndRecord),
        // Reasons only the enforcement point gives.
        Refusal::new(Reason::Unauthenticated, Stage::Validate),
        Refusal::new(Reason::RouteForbidden, Stage::Authorize),
        Refusal::new(Reason::BackendUnavailable, Stage::Dispatch),
        Refusal::new(Reason::ResponseWithheld, Stage::InspectRequest),
        // "Held" without a ticket.
        Refusal::new(Reason::ApprovalRequired, Stage::Dispatch),
        Refusal::new(Reason::ApprovalPendingGroup, Stage::Dispatch),
        // An unknown outcome that names no operation, or comes from a gate
        // that sends nothing.
        Refusal::new(Reason::OutcomeUnknown, Stage::Dispatch),
        with_operation(Stage::Validate),
        with_operation(Stage::Authorize),
        with_operation(Stage::InspectRequest),
    ];
    for refusal in impossible {
        let script = Script {
            engine: Ok(EngineAnswer::Refuse(refusal.clone())),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            after_engine(Reason::PolicyError, Stage::Authorize),
            "{refusal:?}"
        );
    }
}

#[test]
fn a_pause_carries_the_ticket_and_releases_the_reservation() {
    for reason in [Reason::ApprovalRequired, Reason::ApprovalPendingGroup] {
        let mut refusal = Refusal::new(reason, Stage::Dispatch)
            .with_trace(TraceId::parse(OTHER_TRACE).unwrap())
            .with_operation(operation());
        refusal.retry_after_secs = Some(5);
        let pending = Pending {
            refusal,
            ticket: ticket(),
        };
        let script = Script {
            engine: Ok(EngineAnswer::Pause(pending)),
            ..Script::allowing()
        };
        let (verdict, asked) = run(&ordinary_call(), script);
        let Verdict::Pause(paused) = verdict else {
            panic!("not paused: {verdict:?}");
        };
        assert_eq!(
            paused.refusal(),
            &Refusal::new(reason, Stage::Dispatch).with_trace(trace())
        );
        assert_eq!(paused.ticket(), &ticket());
        assert_eq!(paused.release(), RESERVATION);
        assert_eq!(asked, ORDER);
    }
}

#[test]
fn a_pause_whose_reason_is_not_held_for_approval_is_a_policy_error() {
    for reason in Reason::ALL {
        if reason.kind() == ReasonKind::Pending {
            continue;
        }
        let pending = Pending {
            refusal: Refusal::new(*reason, Stage::Dispatch),
            ticket: ticket(),
        };
        let script = Script {
            engine: Ok(EngineAnswer::Pause(pending)),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            after_engine(Reason::PolicyError, Stage::Authorize),
            "{reason}"
        );
    }
}

#[test]
fn a_pause_from_a_gate_the_engine_does_not_run_is_a_policy_error() {
    let stages = [
        Stage::Authenticate,
        Stage::VerifyTokens,
        Stage::Admit,
        Stage::InspectAndRecord,
    ];
    for stage in stages {
        let pending = Pending {
            refusal: Refusal::new(Reason::ApprovalRequired, stage),
            ticket: ticket(),
        };
        let script = Script {
            engine: Ok(EngineAnswer::Pause(pending)),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            after_engine(Reason::PolicyError, Stage::Authorize),
            "{stage}"
        );
    }
}

#[test]
fn what_counts_as_high_impact_state_changing_and_a_new_delegation() {
    for target in every_target() {
        let in_a_high_impact_class = target.classes.iter().any(ActionClass::is_high_impact);
        let (high_impact, state_changing) = match target.kind {
            // A model route has no action class of its own and changes nothing.
            TargetKind::Model => (false, false),
            TargetKind::Tool | TargetKind::Agent => {
                (in_a_high_impact_class, target.effect != Effect::ReadOnly)
            }
        };
        assert_eq!(target.is_high_impact(), high_impact, "{target:?}");
        assert_eq!(target.is_state_changing(), state_changing, "{target:?}");
        assert_eq!(
            target.is_new_delegation(),
            target.kind == TargetKind::Agent,
            "{target:?}"
        );
    }
    let unknown = Target::unknown();
    assert!(unknown.is_high_impact());
    assert!(unknown.is_state_changing());
    assert!(unknown.is_new_delegation());
    assert_eq!(unknown.effect, Effect::Destructive);
}

#[test]
fn a_503_is_given_for_an_outage_and_for_nothing_else() {
    // Each failure at each dependency, and whether the documented table
    // makes it an outage. A dependency that is down or late always is; an
    // unusable answer is one only where the dependency holds state.
    for (port, name) in ORDER.into_iter().enumerate() {
        for failure in FAILURES {
            let mut script = Script::allowing();
            match port {
                0 => script.token = Err(failure),
                1 => script.revocation = Err(failure),
                2 => script.admission = Err(failure),
                3 => script.rules = Err(failure),
                _ => script.engine = Err(failure),
            }
            let is_outage = match failure {
                PortFailure::Unavailable | PortFailure::DeadlineExceeded => true,
                PortFailure::Malformed => name == "revocation" || name == "admit",
            };
            let seen = refused(&ordinary_call(), script);
            assert_eq!(
                seen.reason.kind() == ReasonKind::Outage,
                is_outage,
                "{name} {failure:?}"
            );
            assert_eq!(
                seen.reason.http_status() == 503,
                is_outage,
                "{name} {failure:?}"
            );
        }
    }
}

// ---- After the call is sent ------------------------------------------------

fn read_only() -> Target {
    harmless_tool()
}

fn writing() -> Target {
    let mut target = harmless_tool();
    target.effect = Effect::Additive;
    target
}

fn model() -> Target {
    let mut target = dangerous_tool();
    target.kind = TargetKind::Model;
    target
}

#[test]
fn a_backend_that_was_not_reached_may_be_retried_and_releases_the_reservation() {
    for target in [read_only(), writing(), model()] {
        let refused = forward_to(target).dispatch().1.not_sent();
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::BackendUnavailable, Stage::Dispatch).with_trace(trace())
        );
        assert_eq!(refused.refusal().http_status(), 503);
        assert_eq!(refused.budget(), Budget::Release(RESERVATION));
        assert_eq!(refused.outcome(), Some(Outcome::NotSent));
        assert_eq!(refused.decider(), Decider::EnforcementPoint);
    }
}

#[test]
fn a_state_changing_call_that_got_no_answer_names_its_operation_and_must_not_be_retried() {
    let refused = forward_to(writing()).dispatch().1.no_answer();
    assert_eq!(
        refused.refusal(),
        &Refusal::new(Reason::OutcomeUnknown, Stage::Dispatch)
            .with_trace(trace())
            .with_operation(operation())
    );
    assert_eq!(refused.refusal().http_status(), 504);
    assert_eq!(refused.refusal().retry_after_secs, None);
    assert_eq!(refused.budget(), Budget::Hold(RESERVATION));
    assert_eq!(refused.outcome(), Some(Outcome::Unknown));
    assert_eq!(refused.decider(), Decider::EnforcementPoint);
}

#[test]
fn a_call_that_changes_nothing_and_got_no_answer_may_be_retried() {
    for target in [read_only(), model()] {
        let refused = forward_to(target).dispatch().1.no_answer();
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::BackendUnavailable, Stage::Dispatch).with_trace(trace())
        );
        assert_eq!(refused.refusal().http_status(), 503);
        assert!(refused.refusal().retry_after_secs.is_some());
        assert_eq!(
            refused.budget(),
            Budget::Hold(RESERVATION),
            "the backend may have done the work"
        );
        assert_eq!(refused.outcome(), Some(Outcome::Unknown));
        assert_eq!(refused.decider(), Decider::EnforcementPoint);
    }
}

fn release(response: &'static str) -> Port<ResponseReply<&'static str>> {
    Ok(ResponseReply {
        operation: operation(),
        answer: ResponseAnswer::Release(response),
    })
}

#[test]
fn a_response_is_delivered_only_on_an_explicit_release_of_this_operation() {
    for target in [read_only(), writing()] {
        let answered = forward_to(target).dispatch().1.answered();
        assert_eq!(answered.operation(), &operation());
        let Completion::Deliver(delivery) = answered.record(release("masked response")) else {
            panic!("an explicit release was not delivered");
        };
        assert_eq!(delivery.operation(), &operation());
        assert_eq!(delivery.settled(), RESERVATION);
        assert_eq!(delivery.into_response(), "masked response");
    }
}

#[test]
fn a_response_the_engine_withholds_is_recorded_and_settled_by_the_engine() {
    for target in [read_only(), writing()] {
        let reply = Ok(ResponseReply::<&str> {
            operation: operation(),
            answer: ResponseAnswer::Withhold,
        });
        let Completion::Withhold(refused) =
            forward_to(target).dispatch().1.answered().record(reply)
        else {
            panic!("delivered a withheld response");
        };
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::ResponseWithheld, Stage::InspectAndRecord).with_trace(trace())
        );
        assert_eq!(refused.decider(), Decider::Engine);
        assert_eq!(refused.budget(), Budget::Settled(RESERVATION));
        assert_eq!(refused.outcome(), None);
    }
}

/// Every reply at gate 8 that is not a usable answer about this operation.
fn unusable_replies() -> Vec<(Port<ResponseReply<&'static str>>, Reason)> {
    vec![
        (Err(PortFailure::Unavailable), Reason::DependencyUnavailable),
        (
            Err(PortFailure::DeadlineExceeded),
            Reason::DependencyUnavailable,
        ),
        (Err(PortFailure::Malformed), Reason::ResponseWithheld),
        // A release, and a withhold, of some other operation's response.
        (
            Ok(ResponseReply {
                operation: other_operation(),
                answer: ResponseAnswer::Release("another call's response"),
            }),
            Reason::ResponseWithheld,
        ),
        (
            Ok(ResponseReply {
                operation: other_operation(),
                answer: ResponseAnswer::Withhold,
            }),
            Reason::ResponseWithheld,
        ),
    ]
}

#[test]
fn without_a_usable_reply_at_gate_8_nothing_is_delivered() {
    for (reply, reason_when_nothing_changed) in unusable_replies() {
        // A call that changed nothing: an outage may be retried, an unusable
        // reply is a refusal.
        let Completion::Withhold(refused) = forward_to(read_only())
            .dispatch()
            .1
            .answered()
            .record(reply.clone())
        else {
            panic!("delivered a response on {reply:?}");
        };
        assert_eq!(
            refused.refusal(),
            &Refusal::new(reason_when_nothing_changed, Stage::InspectAndRecord).with_trace(trace()),
            "{reply:?}"
        );

        // A call that may have changed state: the caller is told the outcome
        // is unknown and which operation to resolve.
        let Completion::Withhold(unknown) = forward_to(writing())
            .dispatch()
            .1
            .answered()
            .record(reply.clone())
        else {
            panic!("delivered a response on {reply:?}");
        };
        assert_eq!(
            unknown.refusal(),
            &Refusal::new(Reason::OutcomeUnknown, Stage::InspectAndRecord)
                .with_trace(trace())
                .with_operation(operation()),
            "{reply:?}"
        );

        for refused in [refused, unknown] {
            assert_eq!(refused.decider(), Decider::EnforcementPoint, "{reply:?}");
            assert_eq!(refused.budget(), Budget::Hold(RESERVATION), "{reply:?}");
            assert_eq!(refused.outcome(), Some(Outcome::Unknown), "{reply:?}");
        }
    }
}

// ---- Secrets are not printed ---------------------------------------------------

#[test]
fn a_presented_token_is_never_printed() {
    let call = ordinary_call();
    let printed = format!("{call:?} {:?}", call.token);
    assert!(!printed.contains("secret-token-text"), "{printed}");
    assert!(printed.contains("<redacted>"));
    assert_eq!(call.token.unwrap().expose(), TOKEN);
}

#[test]
fn the_payload_and_the_response_are_never_printed() {
    let answer = allow(harmless_tool());
    let verdict = run(&ordinary_call(), Script::allowing()).0;
    let reply = release("response-with-customer-data");
    let printed = format!("{answer:?} {verdict:?} {reply:?}");
    let Verdict::Forward(forward) = verdict else {
        panic!("not forwarded: {verdict:?}");
    };
    let completion = forward.dispatch().1.answered().record(reply);
    let printed = format!("{printed} {completion:?}");
    assert!(!printed.contains("next-hop-credential"), "{printed}");
    assert!(!printed.contains("customer-data"), "{printed}");
    assert_eq!(printed.matches("<redacted>").count(), 4, "{printed}");
    assert!(matches!(completion, Completion::Deliver(_)));
}

// ---- The freshness ladder ----------------------------------------------------

/// The specification's table, written out a second time and independently of
/// `Freshness::permits`: for each state, the list of what still runs.
fn the_table_says_it_runs(state: Freshness, target: &Target, tree_live: bool) -> bool {
    let model = target.kind == TargetKind::Model;
    let plain_tool = target.kind == TargetKind::Tool
        && target
            .classes
            .iter()
            .all(|c| c == ActionClass::InternalRecord);
    let read_only_tool = plain_tool && target.effect == Effect::ReadOnly;
    let additive_internal_write = plain_tool && target.effect == Effect::Additive;
    match state {
        Freshness::Fresh | Freshness::Warning => true,
        // "Model routes, read-only tools, and additive internal writes on
        // trees that are already live", with the live tree required of all
        // three.
        Freshness::Restricted | Freshness::SustainedPartition => {
            tree_live && (model || read_only_tool || additive_internal_write)
        }
        // "Model routes and read-only tools on live trees."
        Freshness::Contained => tree_live && (model || read_only_tool),
        // No row: a node that has no list it can trust runs nothing.
        Freshness::Unverified => false,
    }
}

#[test]
fn the_ladder_permits_exactly_what_the_specification_lists() {
    let mut checked = 0_u32;
    for state in ALL_STATES {
        for target in every_target() {
            for tree_live in [false, true] {
                assert_eq!(
                    state.permits(&target, tree_live),
                    the_table_says_it_runs(state, &target, tree_live),
                    "{state:?} {target:?} live={tree_live}"
                );
                checked += 1;
            }
        }
    }
    assert_eq!(checked, 6 * 36 * 2);
}

#[test]
fn the_ladder_rows_read_as_the_specification_words_them() {
    // Spot checks written from the table's text, one per phrase, so that a
    // mistake shared by `permits` and the helper above still shows.
    let internal = || ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord]));
    let tool = |effect: Effect, classes: ActionClasses| Target {
        kind: TargetKind::Tool,
        classes,
        effect,
    };
    let agent = Target {
        kind: TargetKind::Agent,
        classes: internal(),
        effect: Effect::ReadOnly,
    };
    let payment = tool(
        Effect::ReadOnly,
        ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
    );
    let note = tool(Effect::Additive, internal());
    let delete = tool(Effect::Destructive, internal());
    let lookup = tool(Effect::ReadOnly, internal());

    // Restricted: "high-impact calls and new delegations" are refused.
    assert!(!Freshness::Restricted.permits(&payment, true));
    assert!(!Freshness::Restricted.permits(&agent, true));
    // "Additive internal writes on trees that are already live" run.
    assert!(Freshness::Restricted.permits(&note, true));
    assert!(!Freshness::Restricted.permits(&delete, true));
    // "Model routes, read-only tools" run on a live tree, and a stale node
    // starts no new tree for anything.
    assert!(Freshness::Restricted.permits(&lookup, true));
    assert!(Freshness::Restricted.permits(&model(), true));
    for target in [&lookup, &note, &model()] {
        assert!(!Freshness::Restricted.permits(target, false));
        assert!(!Freshness::SustainedPartition.permits(target, false));
    }
    // Sustained partition: "as above".
    assert!(Freshness::SustainedPartition.permits(&note, true));
    assert!(!Freshness::SustainedPartition.permits(&payment, true));
    // Contained: "every write, and every new tree" is refused.
    assert!(!Freshness::Contained.permits(&note, true));
    assert!(!Freshness::Contained.permits(&lookup, false));
    assert!(Freshness::Contained.permits(&lookup, true));
    assert!(Freshness::Contained.permits(&model(), true));
    assert!(!Freshness::Contained.permits(&model(), false));
    // Never verified: nothing, on any tree.
    assert!(!Freshness::Unverified.permits(&lookup, true));
    assert!(!Freshness::Unverified.permits(&model(), true));
}

#[test]
fn a_staler_state_never_permits_what_a_fresher_one_refuses() {
    for target in every_target() {
        for tree_live in [false, true] {
            let permitted: Vec<bool> = ALL_STATES
                .iter()
                .map(|s| s.permits(&target, tree_live))
                .collect();
            assert!(
                permitted.windows(2).all(|w| w[0] || !w[1]),
                "{target:?} live={tree_live}: {permitted:?}"
            );
        }
    }
}

#[test]
fn an_unknown_target_runs_only_while_the_copy_is_current() {
    for state in ALL_STATES {
        for tree_live in [false, true] {
            assert_eq!(
                state.permits(&Target::unknown(), tree_live),
                matches!(state, Freshness::Fresh | Freshness::Warning)
            );
        }
    }
}

#[test]
fn the_gateway_thresholds_are_the_specifications() {
    let ms = Duration::from_millis;
    let cases = [
        (Some(ms(0)), Freshness::Fresh),
        (Some(ms(2_499)), Freshness::Fresh),
        (Some(ms(2_500)), Freshness::Warning),
        (Some(ms(4_999)), Freshness::Warning),
        (Some(ms(5_000)), Freshness::Restricted),
        (Some(ms(29_999)), Freshness::Restricted),
        (Some(ms(30_000)), Freshness::SustainedPartition),
        (Some(ms(899_999)), Freshness::SustainedPartition),
        (Some(ms(900_000)), Freshness::Contained),
        (Some(Duration::MAX), Freshness::Contained),
        // A node that has never had a good heartbeat.
        (None, Freshness::Unverified),
    ];
    for (staleness, expected) in cases {
        assert_eq!(Freshness::at_gateway(staleness), expected, "{staleness:?}");
    }
}

// ---- Any combination of answers ----------------------------------------------

const ENGINE_STAGES: [Stage; 4] = [
    Stage::Validate,
    Stage::Authorize,
    Stage::InspectRequest,
    Stage::Dispatch,
];

fn failure() -> impl Strategy<Value = PortFailure> {
    prop::sample::select(FAILURES.to_vec())
}

fn port<T: Clone + std::fmt::Debug + 'static>(answers: Vec<T>) -> impl Strategy<Value = Port<T>> {
    prop_oneof![
        3 => prop::sample::select(answers).prop_map(Ok),
        1 => failure().prop_map(Err),
    ]
}

/// A refusal as an Engine might send it, including fields that do not fit
/// its reason.
fn any_refusal() -> impl Strategy<Value = Refusal> {
    let stage = prop::sample::select(vec![
        Stage::Authenticate,
        Stage::VerifyTokens,
        Stage::Admit,
        Stage::Validate,
        Stage::Authorize,
        Stage::InspectRequest,
        Stage::Dispatch,
        Stage::InspectAndRecord,
    ]);
    (
        prop::sample::select(Reason::ALL.to_vec()),
        stage,
        prop::option::of(0_u32..3),
        any::<bool>(),
    )
        .prop_map(|(reason, stage, retry_after, names_operation)| {
            let mut refusal = Refusal::new(reason, stage);
            if retry_after.is_some() {
                refusal.retry_after_secs = retry_after;
            }
            if names_operation {
                refusal.operation_id = Some(operation());
            }
            refusal
        })
}

fn any_engine_answer(claimed: Target) -> impl Strategy<Value = Port<EngineAnswer<&'static str>>> {
    prop_oneof![
        3 => Just(Ok(allow(claimed))),
        2 => prop::sample::select(every_target()).prop_map(|resolved| Ok(allow(resolved))),
        2 => any_refusal().prop_map(|r| Ok(EngineAnswer::Refuse(r))),
        2 => any_refusal().prop_map(|r| Ok(EngineAnswer::Pause(Pending { refusal: r, ticket: ticket() }))),
        1 => failure().prop_map(Err),
    ]
}

fn any_script(claimed: Target) -> impl Strategy<Value = Script> {
    let token = port(vec![
        TokenAnswer::Valid(facts()),
        TokenAnswer::Valid(facts()),
        TokenAnswer::Valid(facts()),
        TokenAnswer::Invalid,
        TokenAnswer::ProofRequired,
        TokenAnswer::TreeExpired,
    ]);
    let revocation = port(
        ALL_STATES
            .iter()
            .flat_map(|freshness| {
                [false, false, false, true].map(|listed| RevocationView {
                    listed,
                    freshness: *freshness,
                })
            })
            .collect(),
    );
    let admission = port(vec![
        AdmissionAnswer::Admitted(RESERVATION),
        AdmissionAnswer::Admitted(RESERVATION),
        AdmissionAnswer::Admitted(RESERVATION),
        AdmissionAnswer::RateLimited,
        AdmissionAnswer::CallBudgetExhausted,
        AdmissionAnswer::BudgetExhausted,
        AdmissionAnswer::Overloaded,
    ]);
    let rules = port(vec![RouteRules::Pass, RouteRules::Pass, RouteRules::Fail]);
    (
        token,
        revocation,
        admission,
        rules,
        any_engine_answer(claimed),
        prop::bool::weighted(0.9),
    )
        .prop_map(
            |(token, revocation, admission, rules, engine, echo)| Script {
                token,
                revocation,
                admission,
                rules,
                engine,
                echo,
                asked: Vec::new(),
            },
        )
}

fn any_case() -> impl Strategy<Value = (Call<'static>, Script)> {
    let caller = prop::sample::select(vec![
        Some(workload()),
        Some(workload()),
        Some(edge_user()),
        None,
    ]);
    let target = prop::sample::select(every_target());
    (caller, prop::bool::weighted(0.7), target).prop_flat_map(|(caller, token, target)| {
        any_script(target.clone())
            .prop_map(move |script| (call(caller.clone(), token, target.clone()), script))
    })
}

/// Whether every step allows this call, computed from the inputs alone.
fn every_step_allows(call: &Call<'_>, script: &Script) -> bool {
    let tree_live = match (&call.caller, call.token.is_some()) {
        (Some(Caller::Workload { .. }), true) => true,
        (Some(Caller::EdgeUser { .. }), false) => false,
        _ => return false,
    };
    // A workload's token must verify. Nobody verifies a token for a user at
    // the edge, who presents none.
    if tree_live && !matches!(script.token, Ok(TokenAnswer::Valid(_))) {
        return false;
    }
    let Ok(view) = script.revocation else {
        return false;
    };
    let allowed_by_engine = match &script.engine {
        // An allow counts only if it is about this call and the ladder still
        // permits the target the Engine resolved.
        Ok(EngineAnswer::Allow(allowed)) => {
            script.echo && the_table_says_it_runs(view.freshness, &allowed.target, tree_live)
        }
        Ok(EngineAnswer::Refuse(_) | EngineAnswer::Pause(_)) | Err(_) => false,
    };
    !view.listed
        && the_table_says_it_runs(view.freshness, &call.target, tree_live)
        && matches!(script.admission, Ok(AdmissionAnswer::Admitted(_)))
        && matches!(script.rules, Ok(RouteRules::Pass))
        && allowed_by_engine
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 20_000,
        failure_persistence: None,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7350),
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_call_is_forwarded_exactly_when_every_step_allows_it(
        (call, script) in any_case(),
    ) {
        let expected = every_step_allows(&call, &script);
        let (verdict, asked) = run(&call, script.clone());

        // The dependencies are asked in order, each at most once, and none
        // after the step that refused.
        let order: Vec<&str> = ORDER
            .iter()
            .copied()
            .filter(|name| asked.contains(name))
            .collect();
        prop_assert_eq!(&asked, &order);

        let reserved = asked.contains(&"admit")
            && matches!(script.admission, Ok(AdmissionAnswer::Admitted(_)));
        let engine_asked = asked.last().copied() == Some("engine");

        match verdict {
            Verdict::Forward(forward) => {
                prop_assert!(expected, "forwarded a call that a step refused");
                prop_assert!(engine_asked);
                // Not ending a forward is a bug in an adapter; end it here.
                let _closed = forward.dispatch().1.not_sent();
            }
            Verdict::Refuse(refused) => {
                prop_assert!(!expected, "refused a call that every step allows");
                let refusal = refused.refusal();
                let kind = refusal.reason.kind();
                let by_engine = refused.decider() == Decider::Engine;
                prop_assert_eq!(refusal.trace_id.as_ref(), Some(&trace()));
                prop_assert_eq!(
                    refused.budget(),
                    if reserved { Budget::Release(RESERVATION) } else { Budget::Untouched }
                );
                // The Engine is told nothing was sent exactly when it was
                // asked and did not make the decision itself.
                prop_assert_eq!(
                    refused.outcome(),
                    (engine_asked && !by_engine).then_some(Outcome::NotSent)
                );
                prop_assert_ne!(kind, ReasonKind::Pending);
                prop_assert_eq!(refusal.http_status() == 503, kind == ReasonKind::Outage);
                prop_assert_eq!(
                    refusal.retry_after_secs.is_some(),
                    refusal.reason.carries_retry_after()
                );
                prop_assert_ne!(refusal.retry_after_secs, Some(0));
                // Only an unknown outcome names an operation, and only the
                // Engine's dispatch gate can report one before a send.
                prop_assert_eq!(
                    refusal.operation_id.is_some(),
                    kind == ReasonKind::OutcomeUnknown
                );
                if kind == ReasonKind::OutcomeUnknown {
                    prop_assert!(by_engine);
                    prop_assert_eq!(refusal.stage, Stage::Dispatch);
                }
                if by_engine {
                    prop_assert!(ENGINE_STAGES.contains(&refusal.stage));
                    prop_assert!(engine_asked);
                } else if !engine_asked {
                    prop_assert!(refusal.stage.gate() <= 3);
                }
            }
            Verdict::Pause(paused) => {
                prop_assert!(!expected, "paused a call that every step allows");
                let refusal = paused.refusal();
                prop_assert_eq!(refusal.reason.kind(), ReasonKind::Pending);
                prop_assert!(ENGINE_STAGES.contains(&refusal.stage));
                prop_assert_eq!(refusal.trace_id.as_ref(), Some(&trace()));
                prop_assert_eq!(refusal.retry_after_secs, None);
                prop_assert_eq!(&refusal.operation_id, &None);
                prop_assert_eq!(paused.release(), RESERVATION);
                prop_assert!(engine_asked);
            }
        }
    }
}
