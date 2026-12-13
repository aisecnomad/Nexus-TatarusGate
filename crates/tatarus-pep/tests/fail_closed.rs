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
    copy_in, dangerous_tool, echo, edge_user, engine_then, every_target, facts, forward_to,
    harmless_tool, not_echo, operation, ordinary_call, other_operation, run, ticket, trace,
    workload,
};
use proptest::prelude::*;
use tatarus_core::{
    ActionClass, ActionClasses, Effect, OperationId, Outcome, Reason, ReasonKind, Refusal, Stage,
    TraceId,
};
use tatarus_pep::{
    AdmissionAnswer, Answered, Budget, Call, Caller, Completion, Decider, EchoedTag, EngineAnswer,
    Freshness, Pending, Port, PortFailure, ResponseAnswer, ResponseReply, RevocationView,
    RouteRules, Target, TargetKind, TokenAnswer, Verdict,
};

/// What a refused call looked like.
#[derive(Debug, PartialEq, Eq)]
struct Seen {
    reason: Reason,
    stage: Stage,
    decider: Decider,
    budget: Budget,
    outcome: Option<Outcome>,
    operation: Option<OperationId>,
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
                operation: refused.operation().cloned(),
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
        operation: None,
        asked: ORDER[..asked].to_vec(),
    }
}

/// A refusal the enforcement point decided on the Engine's reply, when that
/// reply opened no operation for this call. The reservation is released and
/// the Engine is told that nothing was sent.
fn after_engine(reason: Reason, stage: Stage) -> Seen {
    Seen {
        reason,
        stage,
        decider: Decider::EnforcementPoint,
        budget: Budget::Release(RESERVATION),
        outcome: Some(Outcome::NotSent),
        operation: None,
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
    assert_eq!(payload.payload(), PAYLOAD.as_bytes());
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
                tree_predates_heartbeat: true,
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
        revocation: copy_in(Freshness::Restricted),
        at_dispatch: copy_in(Freshness::Restricted),
        ..Script::allowing()
    };
    for target in [dangerous_tool(), model()] {
        let seen = refused(&call(Some(workload()), true, target), script.clone());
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

    for target in [harmless_tool(), internal_model()] {
        let script = Script {
            engine: Ok(allow(target.clone())),
            ..script.clone()
        };
        let (verdict, _) = run(&call(Some(workload()), true, target.clone()), script);
        let Verdict::Forward(forward) = verdict else {
            panic!("{target:?} not forwarded: {verdict:?}");
        };
        assert_eq!(forward.target(), &target);
        let _closed = forward.dispatch().1.not_sent();
    }
}

/// An additive internal write: the one call the specification's ladder still
/// runs on a live tree while the node is partitioned.
fn internal_note() -> Target {
    Target {
        audience: Some(common::audience()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::Additive,
    }
}

#[test]
fn a_node_with_a_stale_heartbeat_writes_nothing_however_small() {
    let writer = call(Some(workload()), true, internal_note());
    for stale in [
        Freshness::Restricted,
        Freshness::SustainedPartition,
        Freshness::Contained,
    ] {
        // The ladder would let this write run until the node is contained.
        // The path refuses it at gate 2, as an outage, and asks nobody else.
        let script = Script {
            revocation: copy_in(stale),
            at_dispatch: copy_in(stale),
            engine: Ok(allow(internal_note())),
            ..Script::allowing()
        };
        let seen = refused(&writer, script);
        assert_eq!(
            seen,
            local(
                Reason::StaleFreshness,
                Stage::VerifyTokens,
                Budget::Untouched,
                2
            ),
            "{stale:?}"
        );
        assert_eq!(seen.reason.http_status(), 503);

        // The heartbeat went stale while the Engine worked: the write it
        // allowed is not dispatched, and the Engine hears it was not sent.
        let script = Script {
            revocation: copy_in(Freshness::Fresh),
            at_dispatch: copy_in(stale),
            engine: Ok(allow(internal_note())),
            ..Script::allowing()
        };
        assert_eq!(
            refused(&writer, script),
            Seen {
                operation: Some(operation()),
                ..after_engine(Reason::StaleFreshness, Stage::Dispatch)
            },
            "{stale:?}"
        );

        // A read on a live tree still runs.
        let script = Script {
            revocation: copy_in(stale),
            at_dispatch: copy_in(stale),
            ..Script::allowing()
        };
        let (verdict, _) = run(&ordinary_call(), script);
        let Verdict::Forward(forward) = verdict else {
            panic!("{stale:?}: {verdict:?}");
        };
        let _closed = forward.dispatch().1.not_sent();
    }
    // With a heartbeat inside the budget the same write is forwarded.
    for fresh in [Freshness::Fresh, Freshness::Warning] {
        let script = Script {
            revocation: copy_in(fresh),
            at_dispatch: copy_in(fresh),
            engine: Ok(allow(internal_note())),
            ..Script::allowing()
        };
        let (verdict, _) = run(&writer, script);
        let Verdict::Forward(forward) = verdict else {
            panic!("{fresh:?}: {verdict:?}");
        };
        assert_eq!(forward.target(), &internal_note());
        let _closed = forward.dispatch().1.not_sent();
    }
}

#[test]
fn every_answer_of_admission_but_admitted_refuses_and_reserves_nothing() {
    let cases = [
        (
            Ok(AdmissionAnswer::RateLimited {
                retry_after_secs: None,
            }),
            Reason::RateLimited,
        ),
        (
            Ok(AdmissionAnswer::CallBudgetExhausted {
                retry_after_secs: Some(60),
            }),
            Reason::CallBudgetExhausted,
        ),
        (
            Ok(AdmissionAnswer::BudgetExhausted {
                retry_after_secs: None,
            }),
            Reason::BudgetExhausted,
        ),
        (
            Ok(AdmissionAnswer::Overloaded {
                retry_after_secs: Some(0),
            }),
            Reason::Overloaded,
        ),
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
        if !the_path_lets_it_run(freshness, &harmless_tool(), true) {
            // Gate 2 already refuses the target the adapter read.
            let script = Script {
                revocation: copy_in(freshness),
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
                revocation: copy_in(freshness),
                engine: Ok(allow(resolved.clone())),
                ..Script::allowing()
            };
            let (verdict, _) = run(&ordinary_call(), script.clone());
            if the_path_lets_it_run(freshness, &resolved, true) {
                let Verdict::Forward(forward) = verdict else {
                    panic!("{freshness:?} {resolved:?}: {verdict:?}");
                };
                assert_eq!(forward.target(), &resolved);
                let _closed = forward.dispatch().1.not_sent();
            } else {
                // The Engine allowed the call and so opened an operation.
                // It must hear that the operation was not sent.
                assert_eq!(
                    refused(&ordinary_call(), script),
                    Seen {
                        operation: Some(operation()),
                        ..after_engine(Reason::StaleFreshness, Stage::Dispatch)
                    },
                    "{freshness:?} {resolved:?}"
                );
            }
        }
    }
}

#[test]
fn a_copy_that_went_stale_while_the_engine_worked_stops_what_the_staler_state_refuses() {
    for at_gate_2 in ALL_STATES {
        if at_gate_2 == Freshness::Unverified {
            continue;
        }
        for now in ALL_STATES {
            for resolved in every_target() {
                let script = Script {
                    revocation: copy_in(at_gate_2),
                    at_dispatch: copy_in(now),
                    engine: Ok(allow(resolved.clone())),
                    ..Script::allowing()
                };
                // Each state is asked on its own: the call runs only if the
                // table lets it run in both.
                let runs = the_path_lets_it_run(at_gate_2, &resolved, true)
                    && the_path_lets_it_run(now, &resolved, true);
                let (verdict, _) = run(&ordinary_call(), script.clone());
                if runs {
                    let Verdict::Forward(forward) = verdict else {
                        panic!("{at_gate_2:?} then {now:?} {resolved:?}: {verdict:?}");
                    };
                    let _closed = forward.dispatch().1.not_sent();
                } else {
                    assert_eq!(
                        refused(&ordinary_call(), script),
                        Seen {
                            operation: Some(operation()),
                            ..after_engine(Reason::StaleFreshness, Stage::Dispatch)
                        },
                        "{at_gate_2:?} then {now:?} {resolved:?}"
                    );
                }
            }
        }
    }
    // Gate 2 saw a warning. At dispatch even a read in a high-impact
    // class must stop, including when the Engine resolved a model route.
    for target in [dangerous_tool(), model()] {
        let script = Script {
            revocation: copy_in(Freshness::Warning),
            at_dispatch: copy_in(Freshness::Restricted),
            engine: Ok(allow(target)),
            ..Script::allowing()
        };
        let seen = refused(&ordinary_call(), script);
        assert_eq!(
            seen,
            Seen {
                operation: Some(operation()),
                ..after_engine(Reason::StaleFreshness, Stage::Dispatch)
            }
        );
        assert_eq!(seen.reason.http_status(), 503);
    }
}

#[test]
fn a_newly_revoked_or_unverified_dispatch_closes_the_intent() {
    let cases = [
        (
            Ok(RevocationView {
                listed: true,
                freshness: Freshness::Fresh,
                tree_predates_heartbeat: true,
            }),
            Reason::Revoked,
        ),
        (Err(PortFailure::Unavailable), Reason::StaleFreshness),
        (Err(PortFailure::Malformed), Reason::StaleFreshness),
    ];
    for (at_dispatch, reason) in cases {
        let script = Script {
            at_dispatch,
            ..Script::allowing()
        };
        assert_eq!(
            refused(&ordinary_call(), script),
            Seen {
                operation: Some(operation()),
                ..after_engine(reason, Stage::Dispatch)
            }
        );
    }

    // A copy that now says the tree began after its last heartbeat refuses
    // even a harmless read, in every state from restricted on, although gate 2
    // let the call through. A fresh copy or a warning does not.
    for freshness in ALL_STATES {
        let script = Script {
            at_dispatch: Ok(RevocationView {
                listed: false,
                freshness,
                tree_predates_heartbeat: false,
            }),
            ..Script::allowing()
        };
        if matches!(freshness, Freshness::Fresh | Freshness::Warning) {
            let (verdict, _) = run(&ordinary_call(), script);
            let Verdict::Forward(forward) = verdict else {
                panic!("{freshness:?}: {verdict:?}");
            };
            let _closed = forward.dispatch().1.not_sent();
        } else {
            assert_eq!(
                refused(&ordinary_call(), script),
                Seen {
                    operation: Some(operation()),
                    ..after_engine(Reason::StaleFreshness, Stage::Dispatch)
                },
                "{freshness:?}"
            );
        }
    }
}

#[test]
fn a_tree_that_began_after_the_copy_went_quiet_is_a_new_tree() {
    // The token verifies. The stale copy still cannot say whether the tree
    // should exist.
    for freshness in ALL_STATES {
        let script = Script {
            revocation: Ok(RevocationView {
                listed: false,
                freshness,
                tree_predates_heartbeat: false,
            }),
            ..Script::allowing()
        };
        let (verdict, _) = run(&ordinary_call(), script.clone());
        if matches!(freshness, Freshness::Fresh | Freshness::Warning) {
            let Verdict::Forward(forward) = verdict else {
                panic!("{freshness:?}: {verdict:?}");
            };
            let _closed = forward.dispatch().1.not_sent();
        } else {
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
        }
    }

    // A user at the edge has no tree yet, whatever the view claims.
    let script = Script {
        revocation: copy_in(Freshness::Restricted),
        ..Script::allowing()
    };
    assert_eq!(
        refused(&call(Some(edge_user()), false, harmless_tool()), script),
        Seen {
            // Nobody verifies a token for a user at the edge.
            asked: vec!["revocation"],
            ..local(
                Reason::StaleFreshness,
                Stage::VerifyTokens,
                Budget::Untouched,
                2
            )
        }
    );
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
            operation: None,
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
    // A throttle is treated the same way. Neither passes on more than five
    // minutes.
    let delays = [
        (Some(30), Some(30)),
        (None, default),
        (Some(0), default),
        (Some(300), Some(300)),
        (Some(301), Some(300)),
        (Some(u32::MAX), Some(300)),
    ];
    for reason in [Reason::DependencyUnavailable, Reason::RateLimited] {
        for (given, expected) in delays {
            let mut retryable = Refusal::new(reason, Stage::Authorize);
            retryable.retry_after_secs = given;
            retryable.operation_id = Some(operation());
            let seen = passed_on(retryable);
            assert_eq!(seen.reason, reason);
            assert_eq!(seen.retry_after_secs, expected, "{reason} {given:?}");
            assert_eq!(seen.operation_id, None);
        }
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
        // Reasons of a gate that has not run yet.
        Refusal::new(Reason::PolicyDenied, Stage::Validate),
        Refusal::new(Reason::InspectionBlocked, Stage::Authorize),
        Refusal::new(Reason::ApprovalDenied, Stage::Validate),
        Refusal::new(Reason::ApprovalVoid, Stage::InspectRequest),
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
    let held = [Reason::ApprovalRequired, Reason::ApprovalPendingGroup];
    let stages = [Stage::Authorize, Stage::InspectRequest, Stage::Dispatch];
    for (reason, stage) in held.into_iter().flat_map(|r| stages.map(|s| (r, s))) {
        let mut refusal = Refusal::new(reason, stage)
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
            &Refusal::new(reason, stage).with_trace(trace())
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
fn a_pause_from_a_gate_that_cannot_require_approval_is_a_policy_error() {
    // Gates 1 to 3 and gate 8 are not the Engine's on a request, and gate 4
    // only validates.
    let stages = [
        Stage::Authenticate,
        Stage::VerifyTokens,
        Stage::Admit,
        Stage::Validate,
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
fn what_counts_as_high_impact_as_needing_resolution_and_as_a_new_delegation() {
    for target in every_target() {
        let in_a_high_impact_class = target.classes.iter().any(ActionClass::is_high_impact);
        let must_resolve = target.effect != Effect::ReadOnly || in_a_high_impact_class;
        assert_eq!(
            target.is_high_impact(),
            in_a_high_impact_class,
            "{target:?}"
        );
        assert_eq!(
            target.outcome_must_be_resolved(),
            must_resolve,
            "{target:?}"
        );
        assert_eq!(
            target.is_new_delegation(),
            target.kind == TargetKind::Agent,
            "{target:?}"
        );
    }
    let unknown = Target::unknown();
    assert!(unknown.is_high_impact());
    assert!(unknown.outcome_must_be_resolved());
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

/// A model route that only reads, in every high-impact class.
fn model() -> Target {
    let mut target = dangerous_tool();
    target.kind = TargetKind::Model;
    target.effect = Effect::ReadOnly;
    target
}

/// A model route that only reads and is in no high-impact class.
fn internal_model() -> Target {
    let mut target = harmless_tool();
    target.kind = TargetKind::Model;
    target
}

/// A tool that only reads, in a high-impact class.
fn sensitive_read() -> Target {
    let mut target = dangerous_tool();
    target.effect = Effect::ReadOnly;
    target
}

#[test]
fn a_backend_that_was_not_reached_may_be_retried_and_releases_the_reservation() {
    for target in [read_only(), writing(), model(), sensitive_read()] {
        let refused = forward_to(target).dispatch().1.not_sent();
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::BackendUnavailable, Stage::Dispatch).with_trace(trace())
        );
        assert_eq!(refused.refusal().http_status(), 503);
        assert_eq!(refused.budget(), Budget::Release(RESERVATION));
        assert_eq!(refused.outcome(), Some(Outcome::NotSent));
        assert_eq!(
            refused.operation(),
            Some(&operation()),
            "the Engine opened an operation and must hear that nothing was sent"
        );
        assert_eq!(refused.decider(), Decider::EnforcementPoint);
    }
}

#[test]
fn a_call_whose_outcome_matters_and_got_no_answer_names_its_operation_and_must_not_be_retried() {
    // A model route in a high-impact class is one of them: its prompt left
    // the node, and a retry could send it again or to another provider.
    for target in [writing(), sensitive_read(), dangerous_tool(), model()] {
        let refused = forward_to(target).dispatch().1.no_answer();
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
        assert_eq!(refused.operation(), Some(&operation()));
        assert_eq!(refused.decider(), Decider::EnforcementPoint);
    }
}

#[test]
fn a_call_that_changes_nothing_and_got_no_answer_may_be_retried() {
    for target in [read_only(), internal_model()] {
        let refused = forward_to(target).dispatch().1.no_answer();
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::BackendUnavailable, Stage::Dispatch).with_trace(trace()),
            "the caller is not told an operation it has nothing to resolve for"
        );
        assert_eq!(refused.refusal().http_status(), 503);
        assert!(refused.refusal().retry_after_secs.is_some());
        assert_eq!(
            refused.budget(),
            Budget::Hold(RESERVATION),
            "the backend may have done the work"
        );
        assert_eq!(refused.outcome(), Some(Outcome::Unknown));
        assert_eq!(
            refused.operation(),
            Some(&operation()),
            "the Engine still hears how its operation ended"
        );
        assert_eq!(refused.decider(), Decider::EnforcementPoint);
    }
}

/// A call to `target` whose backend answered.
fn answered(target: Target) -> Answered {
    forward_to(target).dispatch().1.answered()
}

fn reply_to(
    answered: &Answered,
    answer: ResponseAnswer<&'static str>,
) -> Port<ResponseReply<&'static str>> {
    Ok(ResponseReply {
        tag: echo(answered.tag()),
        operation: answered.operation().clone(),
        answer,
    })
}

#[test]
fn a_response_is_delivered_only_on_an_explicit_release_for_this_call_and_operation() {
    for target in [read_only(), writing()] {
        let answered = answered(target);
        assert_eq!(answered.operation(), &operation());
        let reply = reply_to(&answered, ResponseAnswer::Release("masked response"));
        let Completion::Deliver(delivery) = answered.record(reply) else {
            panic!("an explicit release was not delivered");
        };
        assert_eq!(delivery.operation(), &operation());
        assert_eq!(delivery.settled(), RESERVATION);
        assert_eq!(delivery.into_response(), "masked response");
    }
}

#[test]
fn the_response_side_carries_the_tag_the_request_side_minted() {
    let call = ordinary_call();
    let mut script = Script::allowing();
    let step = common::admitted(&call);
    let tag = step.tag();
    let reply = tatarus_pep::Ports::engine(&mut script, &call, &step);
    let Verdict::Forward(forward) = engine_then(step, reply, copy_in(Freshness::Fresh)) else {
        panic!("not forwarded");
    };
    assert_eq!(forward.dispatch().1.answered().tag(), tag);
}

#[test]
fn a_response_the_engine_withholds_is_recorded_and_settled_by_the_engine() {
    for target in [read_only(), writing()] {
        let answered = answered(target);
        let reply = reply_to(&answered, ResponseAnswer::Withhold);
        let Completion::Withhold(refused) = answered.record(reply) else {
            panic!("delivered a withheld response");
        };
        assert_eq!(
            refused.refusal(),
            &Refusal::new(Reason::ResponseWithheld, Stage::InspectAndRecord).with_trace(trace())
        );
        assert_eq!(refused.decider(), Decider::Engine);
        assert_eq!(refused.budget(), Budget::Settled(RESERVATION));
        assert_eq!(refused.outcome(), None);
        assert_eq!(refused.operation(), Some(&operation()));
    }
}

/// Every reply at gate 8 that is not a usable answer about this call, with
/// what the caller of a call that changed nothing is told.
fn unusable_replies(answered: &Answered) -> Vec<(Port<ResponseReply<&'static str>>, Reason)> {
    let reply = |tag, operation, answer| {
        Ok(ResponseReply {
            tag,
            operation,
            answer,
        })
    };
    let (this, other) = (echo(answered.tag()), not_echo(answered.tag()));
    let release = || ResponseAnswer::Release("another call's response");
    vec![
        (Err(PortFailure::Unavailable), Reason::DependencyUnavailable),
        (
            Err(PortFailure::DeadlineExceeded),
            Reason::DependencyUnavailable,
        ),
        (Err(PortFailure::Malformed), Reason::ResponseWithheld),
        // A release, and a withhold, of some other operation's response.
        (
            reply(this, other_operation(), release()),
            Reason::ResponseWithheld,
        ),
        (
            reply(this, other_operation(), ResponseAnswer::Withhold),
            Reason::ResponseWithheld,
        ),
        // The right operation in a reply about another send of it. An
        // operation that is sent again keeps its ID.
        (
            reply(other, operation(), release()),
            Reason::ResponseWithheld,
        ),
        (
            reply(other, operation(), ResponseAnswer::Withhold),
            Reason::ResponseWithheld,
        ),
        // A reply whose tag field was never filled in.
        (
            reply(EchoedTag::from_wire(0), operation(), release()),
            Reason::ResponseWithheld,
        ),
    ]
}

#[test]
fn without_a_usable_reply_at_gate_8_nothing_is_delivered() {
    let cases = unusable_replies(&answered(read_only())).len();
    for case in 0..cases {
        // A call that changed nothing: an outage may be retried, an unusable
        // reply is a refusal.
        let plain = answered(read_only());
        let (reply, reason_when_nothing_changed) = unusable_replies(&plain).swap_remove(case);
        let Completion::Withhold(refused) = plain.record(reply.clone()) else {
            panic!("delivered a response on {reply:?}");
        };
        assert_eq!(
            refused.refusal(),
            &Refusal::new(reason_when_nothing_changed, Stage::InspectAndRecord).with_trace(trace()),
            "{reply:?}"
        );
        assert_eq!(refused.budget(), Budget::Hold(RESERVATION), "{reply:?}");
        assert_eq!(refused.outcome(), Some(Outcome::Unknown), "{reply:?}");
        assert_eq!(refused.operation(), Some(&operation()), "{reply:?}");
        assert_eq!(refused.decider(), Decider::EnforcementPoint, "{reply:?}");

        // A call that may have changed state, and a high-impact read: the
        // caller is told the outcome is unknown and which operation to
        // resolve.
        for target in [writing(), sensitive_read(), model()] {
            let risky = answered(target);
            let (reply, _) = unusable_replies(&risky).swap_remove(case);
            let Completion::Withhold(unknown) = risky.record(reply.clone()) else {
                panic!("delivered a response on {reply:?}");
            };
            assert_eq!(
                unknown.refusal(),
                &Refusal::new(Reason::OutcomeUnknown, Stage::InspectAndRecord)
                    .with_trace(trace())
                    .with_operation(operation()),
                "{reply:?}"
            );
            assert_eq!(unknown.budget(), Budget::Hold(RESERVATION), "{reply:?}");
            assert_eq!(unknown.outcome(), Some(Outcome::Unknown), "{reply:?}");
            assert_eq!(unknown.operation(), Some(&operation()), "{reply:?}");
            assert_eq!(unknown.decider(), Decider::EnforcementPoint, "{reply:?}");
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
    let printed = format!("{answer:?} {verdict:?}");
    let Verdict::Forward(forward) = verdict else {
        panic!("not forwarded: {verdict:?}");
    };
    let answered = forward.dispatch().1.answered();
    let reply = reply_to(
        &answered,
        ResponseAnswer::Release("response-with-customer-data"),
    );
    let printed = format!("{printed} {reply:?}");
    let completion = answered.record(reply);
    let printed = format!("{printed} {completion:?}");
    assert!(!printed.contains("next-hop-credential"), "{printed}");
    assert!(!printed.contains("customer-data"), "{printed}");
    assert_eq!(printed.matches("<redacted>").count(), 4, "{printed}");
    assert!(matches!(completion, Completion::Deliver(_)));
}

// ---- The freshness ladder ----------------------------------------------------

/// The specification's table with the V17 ruling, written independently of
/// `Freshness::permits`.
fn the_table_says_it_runs(state: Freshness, target: &Target, tree_live: bool) -> bool {
    let internal_route = matches!(target.kind, TargetKind::Model | TargetKind::Tool)
        && target
            .classes
            .iter()
            .all(|c| c == ActionClass::InternalRecord);
    match state {
        Freshness::Fresh | Freshness::Warning => true,
        Freshness::Restricted | Freshness::SustainedPartition => {
            tree_live
                && internal_route
                && matches!(target.effect, Effect::ReadOnly | Effect::Additive)
        }
        Freshness::Contained => tree_live && internal_route && target.effect == Effect::ReadOnly,
        Freshness::Unverified => false,
    }
}

/// What the enforcement point lets through: the table above, less every
/// write on a node whose heartbeat is stale. The path has no partition mode
/// (ADR 0027, decision 5), so a node that cannot see a kill writes nothing.
fn the_path_lets_it_run(state: Freshness, target: &Target, tree_live: bool) -> bool {
    the_table_says_it_runs(state, target, tree_live)
        && (matches!(state, Freshness::Fresh | Freshness::Warning)
            || target.effect == Effect::ReadOnly)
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
        audience: Some(common::audience()),
        kind: TargetKind::Tool,
        classes,
        effect,
    };
    let agent = Target {
        audience: Some(common::audience()),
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
    let internal_model = internal_model();
    let external_model = Target {
        audience: Some(common::audience()),
        kind: TargetKind::Model,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::ExternalSink])),
        effect: Effect::ReadOnly,
    };

    // Restricted: "high-impact calls and new delegations" are refused.
    assert!(!Freshness::Restricted.permits(&payment, true));
    assert!(!Freshness::Restricted.permits(&agent, true));
    assert!(!Freshness::Restricted.permits(&external_model, true));
    // "Additive internal writes on trees that are already live" run.
    assert!(Freshness::Restricted.permits(&note, true));
    assert!(!Freshness::Restricted.permits(&delete, true));
    // Internal reads run on a live tree. A stale node starts no new tree.
    assert!(Freshness::Restricted.permits(&lookup, true));
    assert!(Freshness::Restricted.permits(&internal_model, true));
    for target in [&lookup, &note, &internal_model] {
        assert!(!Freshness::Restricted.permits(target, false));
        assert!(!Freshness::SustainedPartition.permits(target, false));
    }
    // Sustained partition: "as above".
    assert!(Freshness::SustainedPartition.permits(&note, true));
    assert!(!Freshness::SustainedPartition.permits(&payment, true));
    assert!(!Freshness::SustainedPartition.permits(&external_model, true));
    // Contained: "every write, and every new tree" is refused.
    assert!(!Freshness::Contained.permits(&note, true));
    assert!(!Freshness::Contained.permits(&lookup, false));
    assert!(Freshness::Contained.permits(&lookup, true));
    assert!(Freshness::Contained.permits(&internal_model, true));
    assert!(!Freshness::Contained.permits(&internal_model, false));
    assert!(!Freshness::Contained.permits(&external_model, true));
    // Model routes have the same effect limits as tools.
    let model_that = |effect: Effect| Target {
        effect,
        ..internal_model.clone()
    };
    for state in [Freshness::Restricted, Freshness::SustainedPartition] {
        assert!(
            state.permits(&model_that(Effect::Additive), true),
            "{state:?}"
        );
        assert!(
            !state.permits(&model_that(Effect::Destructive), true),
            "{state:?}"
        );
    }
    assert!(!Freshness::Contained.permits(&model_that(Effect::Additive), true));
    assert!(!Freshness::Contained.permits(&model_that(Effect::Destructive), true));
    assert!(Freshness::Warning.permits(&model_that(Effect::Destructive), false));
    assert!(Freshness::Warning.permits(&external_model, true));
    // Never verified: nothing, on any tree.
    assert!(!Freshness::Unverified.permits(&lookup, true));
    assert!(!Freshness::Unverified.permits(&internal_model, true));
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
        prop::option::of(prop_oneof![0_u32..3, Just(300), Just(301), Just(u32::MAX)]),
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

fn any_revocation() -> impl Strategy<Value = Port<RevocationView>> {
    port(
        ALL_STATES
            .iter()
            .flat_map(|freshness| {
                [
                    (false, true),
                    (false, true),
                    (false, true),
                    (false, false),
                    (true, true),
                ]
                .map(|(listed, tree_predates_heartbeat)| RevocationView {
                    listed,
                    freshness: *freshness,
                    tree_predates_heartbeat,
                })
            })
            .collect(),
    )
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
    let admission = port(vec![
        AdmissionAnswer::Admitted(RESERVATION),
        AdmissionAnswer::Admitted(RESERVATION),
        AdmissionAnswer::Admitted(RESERVATION),
        AdmissionAnswer::RateLimited {
            retry_after_secs: None,
        },
        AdmissionAnswer::CallBudgetExhausted {
            retry_after_secs: Some(60),
        },
        AdmissionAnswer::BudgetExhausted {
            retry_after_secs: None,
        },
        AdmissionAnswer::Overloaded {
            retry_after_secs: Some(0),
        },
    ]);
    let rules = port(vec![RouteRules::Pass, RouteRules::Pass, RouteRules::Fail]);
    (
        token,
        any_revocation(),
        admission,
        rules,
        any_engine_answer(claimed),
        prop::bool::weighted(0.9),
        any_revocation(),
    )
        .prop_map(
            |(token, revocation, admission, rules, engine, echo, at_dispatch)| Script {
                token,
                revocation,
                admission,
                rules,
                engine,
                echo,
                at_dispatch,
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
    let has_token = match (&call.caller, call.token.is_some()) {
        (Some(Caller::Workload { .. }), true) => true,
        (Some(Caller::EdgeUser { .. }), false) => false,
        _ => return false,
    };
    // A workload's token must verify. Nobody verifies a token for a user at
    // the edge, who presents none.
    if has_token && !matches!(script.token, Ok(TokenAnswer::Valid(_))) {
        return false;
    }
    let Ok(view) = script.revocation else {
        return false;
    };
    // A tree is live to this node if the call proved it belongs to one and
    // the node's copy knew that tree before it went quiet.
    let tree_live = has_token && view.tree_predates_heartbeat;
    let allowed_by_engine = match &script.engine {
        // An allow counts only if it is about this call and the table lets
        // the target the Engine resolved run, both in the state gate 2 saw
        // and in the state when the reply arrived.
        Ok(EngineAnswer::Allow(allowed)) => {
            let Ok(current) = script.at_dispatch else {
                return false;
            };
            let dispatch_tree_live = tree_live && current.tree_predates_heartbeat;
            script.echo
                && !current.listed
                && the_path_lets_it_run(view.freshness, &allowed.target, dispatch_tree_live)
                && the_path_lets_it_run(current.freshness, &allowed.target, dispatch_tree_live)
        }
        Ok(EngineAnswer::Refuse(_) | EngineAnswer::Pause(_)) | Err(_) => false,
    };
    !view.listed
        && the_path_lets_it_run(view.freshness, &call.target, tree_live)
        && matches!(script.admission, Ok(AdmissionAnswer::Admitted(_)))
        && matches!(script.rules, Ok(RouteRules::Pass))
        && allowed_by_engine
}

/// A reply at gate 8, described by what is right and wrong about it.
#[derive(Debug, Clone)]
struct ResponseCase {
    target: Target,
    reply: Result<(bool, bool, bool), PortFailure>,
}

fn any_response_case() -> impl Strategy<Value = ResponseCase> {
    let reply = prop_oneof![
        4 => (prop::bool::weighted(0.8), prop::bool::weighted(0.8), prop::bool::weighted(0.7))
            .prop_map(Ok),
        1 => failure().prop_map(Err),
    ];
    (prop::sample::select(every_target()), reply)
        .prop_map(|(target, reply)| ResponseCase { target, reply })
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
                prop_assert!(refusal.retry_after_secs.is_none_or(|secs| secs <= 300));
                // The refusal names an operation to close exactly when the
                // Engine opened one for this call and the call then stopped
                // here.
                prop_assert_eq!(
                    refused.operation().is_some(),
                    engine_asked
                        && script.echo
                        && matches!(script.engine, Ok(EngineAnswer::Allow(_)))
                );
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
                prop_assert!(refusal.stage.gate() >= 5, "gate 4 cannot require approval");
                prop_assert_eq!(refusal.trace_id.as_ref(), Some(&trace()));
                prop_assert_eq!(refusal.retry_after_secs, None);
                prop_assert_eq!(&refusal.operation_id, &None);
                prop_assert_eq!(paused.release(), RESERVATION);
                prop_assert!(engine_asked);
            }
        }
    }

    #[test]
    fn a_response_is_delivered_exactly_on_a_release_for_this_call_and_operation(
        case in any_response_case(),
    ) {
        let answered = answered(case.target.clone());
        let must_resolve = case.target.effect != Effect::ReadOnly
            || case.target.classes.iter().any(ActionClass::is_high_impact);
        let reply = case.reply.map(|(this_call, this_operation, release)| ResponseReply {
            tag: if this_call { echo(answered.tag()) } else { not_echo(answered.tag()) },
            operation: if this_operation { operation() } else { other_operation() },
            answer: if release {
                ResponseAnswer::Release("released")
            } else {
                ResponseAnswer::Withhold
            },
        });
        let about_this_call = matches!(case.reply, Ok((true, true, _)));
        match answered.record(reply) {
            Completion::Deliver(delivery) => {
                prop_assert_eq!(case.reply, Ok((true, true, true)));
                prop_assert_eq!(delivery.operation(), &operation());
                prop_assert_eq!(delivery.into_response(), "released");
            }
            Completion::Withhold(refused) => {
                prop_assert_ne!(case.reply, Ok((true, true, true)));
                let refusal = refused.refusal();
                prop_assert_eq!(refusal.stage, Stage::InspectAndRecord);
                prop_assert_eq!(refused.operation(), Some(&operation()));
                if about_this_call {
                    // The Engine withheld it, recorded it and settled it.
                    prop_assert_eq!(refusal.reason, Reason::ResponseWithheld);
                    prop_assert_eq!(refused.decider(), Decider::Engine);
                    prop_assert_eq!(refused.budget(), Budget::Settled(RESERVATION));
                    prop_assert_eq!(refused.outcome(), None);
                } else {
                    prop_assert_eq!(refused.decider(), Decider::EnforcementPoint);
                    prop_assert_eq!(refused.budget(), Budget::Hold(RESERVATION));
                    prop_assert_eq!(refused.outcome(), Some(Outcome::Unknown));
                    prop_assert_eq!(
                        refusal.reason == Reason::OutcomeUnknown,
                        must_resolve
                    );
                    prop_assert_eq!(refusal.operation_id.is_some(), must_resolve);
                }
            }
        }
    }
}

#[test]
fn token_facts_actor_mismatch_is_refused_and_decide_watched_reports_orphans() {
    let other_actor =
        tatarus_core::SpiffeId::parse("spiffe://corp.example/ns/agents/sa/impostor").unwrap();
    let call = ordinary_call();
    let mismatch_script = Script {
        token: Ok(TokenAnswer::Valid(facts().with_actor(other_actor))),
        ..Script::allowing()
    };
    let seen = refused(&call, mismatch_script);
    assert_eq!(
        seen,
        local(
            Reason::InvalidToken,
            Stage::VerifyTokens,
            Budget::Untouched,
            1
        )
    );

    // Matching actor succeeds through `decide_watched`, and dropping the returned
    // `Forward` delivers an `Orphan` carrying the Gate 3 reservation and operation.
    let Some(Caller::Workload {
        id: matching_actor, ..
    }) = call.caller.as_ref()
    else {
        panic!("expected workload caller");
    };
    let matching_actor = matching_actor.clone();
    let mut ports = Script {
        token: Ok(TokenAnswer::Valid(facts().with_actor(matching_actor))),
        ..Script::allowing()
    };
    let reported = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink: tatarus_pep::OrphanSink = {
        let reported = std::sync::Arc::clone(&reported);
        std::sync::Arc::new(move |orphan| {
            reported.lock().unwrap().push(orphan);
            Ok(())
        })
    };
    let verdict = tatarus_pep::decide_watched(&call, &mut ports, sink);
    assert!(matches!(verdict, Verdict::Forward(_)));
    drop(verdict);
    let orphans = reported.lock().unwrap();
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].budget(), Budget::Release(RESERVATION));
    assert_eq!(orphans[0].operation(), Some(&operation()));
    assert_eq!(orphans[0].outcome(), Some(Outcome::NotSent));
}
