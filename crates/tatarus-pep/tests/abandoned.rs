//! A value that is dropped while it holds a reservation nobody has taken on
//! is counted.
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

use std::panic::{AssertUnwindSafe, catch_unwind};

use common::{
    RESERVATION, Script, admitted, allow, cleared, copy_in, echo, engine_then, facts, forward_to,
    harmless_tool, not_echo, operation, ordinary_call, run, ticket,
};
use tatarus_core::{OperationId, Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Answered, Budget, Call, Completion, EngineAnswer, EngineReply,
    Freshness, Paused, Pending, Port, PortFailure, Ports, Refused, Reserved, ResponseAnswer,
    ResponseReply, RevocationView, RouteRules, Target, TokenAnswer, TokenFacts, Verdict, abandoned,
    authenticate, decide,
};

/// Dependencies that allow, until the one named `fails` is asked: that one
/// panics, as code that unwraps a poisoned lock does.
struct Failing {
    script: Script,
    fails: &'static str,
}

impl Failing {
    fn at(fails: &'static str) -> Self {
        Self {
            script: Script::allowing(),
            fails,
        }
    }

    fn asked(&self, port: &'static str) {
        assert_ne!(self.fails, port, "the dependency failed");
    }
}

impl Ports<&'static str> for Failing {
    fn verify_token(&mut self, call: &Call<'_>) -> Port<TokenAnswer> {
        self.asked("verify_token");
        self.script.verify_token(call)
    }

    fn revocation(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<RevocationView> {
        self.asked("revocation");
        self.script.revocation(call, token)
    }

    fn admit(&mut self, call: &Call<'_>, token: Option<&TokenFacts>) -> Port<AdmissionAnswer> {
        self.asked("admit");
        self.script.admit(call, token)
    }

    fn route_rules(&mut self, call: &Call<'_>) -> Port<RouteRules> {
        self.asked("route_rules");
        self.script.route_rules(call)
    }

    fn engine(
        &mut self,
        call: &Call<'_>,
        admitted: &Admitted<'_>,
    ) -> Port<EngineReply<&'static str>> {
        self.asked("engine");
        self.script.engine(call, admitted)
    }

    fn revocation_at_dispatch(
        &mut self,
        call: &Call<'_>,
        token: Option<&TokenFacts>,
        operation: &OperationId,
        target: &Target,
    ) -> Port<RevocationView> {
        self.asked("revocation_at_dispatch");
        self.script
            .revocation_at_dispatch(call, token, operation, target)
    }
}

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
fn only_a_value_dropped_with_a_debt_nobody_took_is_counted() {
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
    let mut early = authenticate(&call).unwrap().token(None).unwrap_err();
    assert_eq!(early.budget(), Budget::Untouched);
    assert_eq!(early.take_debt(), None);
    drop(authenticate(&call).unwrap().token(None).unwrap_err());
    assert_eq!(abandoned(), 0);

    // Every way of finishing a call through the crate, with the adapter
    // reading what it owes.
    let release = Budget::Release(RESERVATION);
    assert_eq!(reserved(&call).abandon().budget(), release);
    assert_eq!(admitted(&call).abandon().budget(), release);
    let given_up = cleared(admitted(&call), harmless_tool()).abandon();
    assert_eq!(given_up.budget(), release);
    assert_eq!(given_up.operation(), Some(&operation()));
    for (name, mut refused, budget) in refusals_that_owe(&call) {
        // The debt says what the refusal says and is handed over once. A
        // refusal whose debt was taken owes nothing when it is dropped.
        let debt = refused.take_debt().unwrap();
        assert_eq!(debt.budget(), budget, "{name}");
        assert_eq!(debt.outcome(), refused.outcome(), "{name}");
        assert_eq!(debt.operation(), refused.operation(), "{name}");
        assert_eq!(refused.budget(), budget, "{name}");
        assert_eq!(refused.take_debt(), None, "{name}");
        drop(refused);
    }
    let mut pause = paused(&call);
    let debt = pause.take_debt().unwrap();
    assert_eq!(debt.budget(), Budget::Release(pause.release()));
    assert_eq!((debt.outcome(), debt.operation()), (None, None));
    assert_eq!(pause.take_debt(), None);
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
    // The Engine settled this one: nothing is owed, taken or not.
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
    dropped("a pause whose debt was not taken");
    for (name, refused, _) in refusals_that_owe(&call) {
        // Reading a refusal does not take its debt on.
        let _ = (
            refused.refusal(),
            refused.decider(),
            refused.budget(),
            refused.outcome(),
            refused.operation(),
        );
        drop(refused);
        dropped(name);
    }

    // A dependency that panics while the driver holds the call. Before gate
    // 3 answered, this crate holds nothing. After it, the unwind drops the
    // step and the call is counted. That includes the look at the
    // revocation copy after an allow, when an operation is already open.
    for port in ["verify_token", "revocation", "admit"] {
        let unwound = catch_unwind(AssertUnwindSafe(|| decide(&call, &mut Failing::at(port))));
        assert!(unwound.is_err(), "{port} did not fail");
        assert_eq!(abandoned(), expected, "{port}");
    }
    for port in ["route_rules", "engine", "revocation_at_dispatch"] {
        let unwound = catch_unwind(AssertUnwindSafe(|| decide(&call, &mut Failing::at(port))));
        assert!(unwound.is_err(), "{port} did not fail");
        expected += 1;
        assert_eq!(abandoned(), expected, "{port}");
    }
}
