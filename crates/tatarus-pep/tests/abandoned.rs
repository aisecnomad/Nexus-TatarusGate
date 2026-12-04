//! A call that is dropped while it holds a reservation is counted.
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
    RESERVATION, Script, allow, facts, forward_to, harmless_tool, operation, ordinary_call, run,
    ticket,
};
use tatarus_core::{Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Call, Completion, EngineAnswer, EngineReply, Freshness, Pending, PortFailure,
    Reserved, ResponseAnswer, ResponseReply, RevocationView, RouteRules, TokenAnswer, Verdict,
    abandoned, authenticate,
};

fn reserved<'c>(call: &'c Call<'c>) -> Reserved<'c> {
    authenticate(call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(Ok(RevocationView {
            listed: false,
            freshness: Freshness::Fresh,
        }))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
}

#[test]
fn only_a_call_dropped_with_a_reservation_is_counted() {
    let call = ordinary_call();
    assert_eq!(abandoned(), 0);

    // Before gate 3 there is nothing to leak.
    drop(authenticate(&call).unwrap());
    drop(
        authenticate(&call)
            .unwrap()
            .token(Some(Ok(TokenAnswer::Valid(facts()))))
            .unwrap(),
    );

    // Every way of finishing a call through the crate.
    assert_eq!(reserved(&call).abandon(), RESERVATION);
    let _refused = reserved(&call)
        .route_rules(Ok(RouteRules::Fail))
        .unwrap_err();
    let admitted = reserved(&call).route_rules(Ok(RouteRules::Pass)).unwrap();
    assert_eq!(admitted.abandon(), RESERVATION);
    let pause = EngineAnswer::Pause(Pending {
        refusal: Refusal::new(Reason::ApprovalRequired, Stage::Dispatch),
        ticket: ticket(),
    });
    let refuse = EngineAnswer::Refuse(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
    for engine in [Ok(pause), Ok(refuse), Err(PortFailure::Unavailable)] {
        let script = Script {
            engine,
            ..Script::allowing()
        };
        assert!(!matches!(run(&call, script).0, Verdict::Forward(_)));
    }
    let step = reserved(&call).route_rules(Ok(RouteRules::Pass)).unwrap();
    let crossed = Ok(EngineReply {
        tag: tatarus_pep::CallTag::echoed(step.tag().value().wrapping_add(1)),
        answer: allow(harmless_tool()),
    });
    assert!(matches!(step.engine(crossed), Verdict::Refuse(_)));
    let _not_sent = forward_to(harmless_tool()).dispatch().1.not_sent();
    let _no_answer = forward_to(harmless_tool()).dispatch().1.no_answer();
    let release = Ok(ResponseReply {
        operation: operation(),
        answer: ResponseAnswer::Release("response"),
    });
    let delivered = forward_to(harmless_tool())
        .dispatch()
        .1
        .answered()
        .record(release);
    assert!(matches!(delivered, Completion::Deliver(_)));
    let withheld = forward_to(harmless_tool())
        .dispatch()
        .1
        .answered()
        .record::<&str>(Err(PortFailure::Unavailable));
    assert!(matches!(withheld, Completion::Withhold(_)));
    assert_eq!(abandoned(), 0, "a finished call was counted");

    // Every place a call can be dropped while it holds a reservation.
    drop(reserved(&call));
    assert_eq!(abandoned(), 1);
    drop(reserved(&call).route_rules(Ok(RouteRules::Pass)).unwrap());
    assert_eq!(abandoned(), 2);
    drop(forward_to(harmless_tool()));
    assert_eq!(abandoned(), 3);
    let (_payload, dispatched) = forward_to(harmless_tool()).dispatch();
    drop(dispatched);
    assert_eq!(abandoned(), 4);
    drop(forward_to(harmless_tool()).dispatch().1.answered());
    assert_eq!(abandoned(), 5);
}
