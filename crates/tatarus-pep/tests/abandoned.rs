//! A value that is dropped while it holds a reservation nobody has read is
//! counted.
//!
//! The counter is process-wide, so this file holds one test and nothing
//! else: no other test runs in this process to move the count.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use common::{
    RESERVATION, Script, admitted, allow, cleared, copy_in, echo, engine_then, facts, forward_to,
    harmless_tool, not_echo, operation, ordinary_call, run, ticket,
};
use tatarus_core::{Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Answered, Budget, Call, Completion, EngineAnswer, EngineReply, Freshness,
    Paused, Pending, PortFailure, Refused, Reserved, ResponseAnswer, ResponseReply, RevocationView,
    RouteRules, TokenAnswer, Verdict, abandoned, authenticate,
};

fn reserved<'c>(call: &'c Call<'c>) -> Reserved<'c> {
    authenticate(call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(copy_in(Freshness::Fresh))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
}

fn answered() -> Answered {
    forward_to(harmless_tool()).dispatch().1.answered()
}

fn paused(call: &Call<'_>) -> Paused {
    let script = Script {
        engine: Ok(EngineAnswer::Pause(Pending {
            refusal: Refusal::new(Reason::ApprovalRequired, Stage::Dispatch),
            ticket: ticket(),
        })),
        ..Script::allowing()
    };
    match run(call, script).0 {
        Verdict::Pause(paused) => paused,
        other @ (Verdict::Forward(_) | Verdict::Refuse(_)) => panic!("not paused: {other:?}"),
    }
}

/// Every refusal that still holds a reservation, each made afresh.
fn refusals_that_owe(call: &Call<'_>) -> Vec<(&'static str, Refused, Budget)> {
    let after_engine = |engine| {
        let script = Script {
            engine,
            ..Script::allowing()
        };
        match run(call, script).0 {
            Verdict::Refuse(refused) => refused,
            other @ (Verdict::Forward(_) | Verdict::Pause(_)) => panic!("not refused: {other:?}"),
        }
    };
    let crossed = {
        let step = admitted(call);
        let reply = Ok(EngineReply {
            tag: not_echo(step.tag()),
            answer: allow(harmless_tool()),
        });
        match engine_then(step, reply, copy_in(Freshness::Fresh)) {
            Verdict::Refuse(refused) => refused,
            other @ (Verdict::Forward(_) | Verdict::Pause(_)) => panic!("not refused: {other:?}"),
        }
    };
    let withheld = match answered().record::<&str>(Err(PortFailure::Unavailable)) {
        Completion::Withhold(refused) => refused,
        Completion::Deliver(_) => panic!("delivered"),
    };
    let release = Budget::Release(RESERVATION);
    let hold = Budget::Hold(RESERVATION);
    vec![
        (
            "route rules",
            reserved(call)
                .route_rules(Ok(RouteRules::Fail))
                .unwrap_err(),
            release,
        ),
        (
            "Engine refusal",
            after_engine(Ok(EngineAnswer::Refuse(Refusal::new(
                Reason::PolicyDenied,
                Stage::Authorize,
            )))),
            release,
        ),
        (
            "Engine down",
            after_engine(Err(PortFailure::Unavailable)),
            release,
        ),
        ("crossed reply", crossed, release),
        (
            "killed while the Engine worked",
            cleared(admitted(call), harmless_tool())
                .revocation(Ok(RevocationView {
                    listed: true,
                    freshness: Freshness::Fresh,
                    tree_predates_heartbeat: true,
                }))
                .unwrap_err(),
            release,
        ),
        (
            "copy unreadable after the allow",
            cleared(admitted(call), harmless_tool())
                .revocation(Err(PortFailure::Unavailable))
                .unwrap_err(),
            release,
        ),
        (
            "not sent",
            forward_to(harmless_tool()).dispatch().1.not_sent(),
            release,
        ),
        (
            "no answer",
            forward_to(harmless_tool()).dispatch().1.no_answer(),
            hold,
        ),
        ("no reply at gate 8", withheld, hold),
    ]
}

#[test]
fn only_a_value_dropped_with_an_unread_reservation_is_counted() {
    let call = ordinary_call();
    assert_eq!(abandoned(), 0);

    // Before gate 3 there is nothing to leak, and a refusal from gates 1 and
    // 2 holds nothing.
    drop(authenticate(&call).unwrap());
    drop(
        authenticate(&call)
            .unwrap()
            .token(Some(Ok(TokenAnswer::Valid(facts()))))
            .unwrap(),
    );
    drop(authenticate(&call).unwrap().token(None).unwrap_err());
    assert_eq!(abandoned(), 0);

    // Every way of finishing a call through the crate, with the adapter
    // reading what it owes.
    assert_eq!(reserved(&call).abandon(), RESERVATION);
    assert_eq!(admitted(&call).abandon(), RESERVATION);
    assert_eq!(
        cleared(admitted(&call), harmless_tool()).abandon(),
        (RESERVATION, operation())
    );
    for (name, refused, budget) in refusals_that_owe(&call) {
        assert_eq!(refused.budget(), budget, "{name}");
        drop(refused);
    }
    let pause = paused(&call);
    assert_eq!(pause.release(), RESERVATION);
    drop(pause);
    let delivered = {
        let answered = answered();
        let reply = Ok(ResponseReply {
            tag: echo(answered.tag()),
            operation: answered.operation().clone(),
            answer: ResponseAnswer::Release("response"),
        });
        answered.record(reply)
    };
    assert!(matches!(delivered, Completion::Deliver(_)));
    drop(delivered);
    let settled = {
        let answered = answered();
        let reply = Ok(ResponseReply::<&str> {
            tag: echo(answered.tag()),
            operation: answered.operation().clone(),
            answer: ResponseAnswer::Withhold,
        });
        answered.record(reply)
    };
    // The Engine settled this one: nothing is owed, read or not.
    assert!(matches!(settled, Completion::Withhold(_)));
    drop(settled);
    assert_eq!(abandoned(), 0, "a finished call was counted");

    // Every place a call can be dropped while it holds a reservation.
    let mut expected = 0;
    let mut dropped = |what: &str| {
        expected += 1;
        assert_eq!(abandoned(), expected, "{what}");
    };
    drop(reserved(&call));
    dropped("a reserved step");
    drop(admitted(&call));
    dropped("an admitted step");
    drop(cleared(admitted(&call), harmless_tool()));
    dropped("an allowed call the node had not looked up again");
    drop(forward_to(harmless_tool()));
    dropped("a forward");
    let (_payload, dispatched) = forward_to(harmless_tool()).dispatch();
    drop(dispatched);
    dropped("a dispatched call");
    drop(answered());
    dropped("an answered call");
    drop(paused(&call));
    dropped("a pause whose reservation was not read");
    for (name, refused, _) in refusals_that_owe(&call) {
        // Reading everything but the budget does not take the duty on.
        let _ = (
            refused.refusal(),
            refused.decider(),
            refused.outcome(),
            refused.operation(),
        );
        drop(refused);
        dropped(name);
    }
}
