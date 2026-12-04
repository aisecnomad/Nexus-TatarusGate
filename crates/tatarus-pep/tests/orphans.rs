//! A watched call that is dropped before it ended tells its sink what it
//! owed, and a watched call that ended tells it nothing.
//!
//! The counter of abandoned calls is process-wide, so this file holds one
//! test and nothing else: no other test runs in this process to move it.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::{Arc, Mutex};

use common::{
    RESERVATION, allow, cleared, copy_in, dangerous_tool, echo, engine_then, facts, forward_to,
    harmless_tool, not_echo, operation, ordinary_call, ticket, trace,
};
use tatarus_core::{Outcome, Reason, Refusal, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Answered, Budget, Call, CallTag, Completion, Dispatched,
    EngineAnswer, EngineReply, Forward, Freshness, Orphan, OrphanSink, Pending, PortFailure,
    Reserved, ResponseAnswer, ResponseReply, RouteRules, TokenAnswer, Verdict, abandoned,
    authenticate,
};

/// A sink that keeps what it is told, and the list it keeps it in.
fn recorder() -> (OrphanSink, Arc<Mutex<Vec<Orphan>>>) {
    let told = Arc::new(Mutex::new(Vec::new()));
    let sink: OrphanSink = {
        let told = Arc::clone(&told);
        Arc::new(move |orphan| {
            told.lock().unwrap().push(orphan);
            Ok(())
        })
    };
    (sink, told)
}

/// Takes everything the sink was told so far.
fn take(told: &Mutex<Vec<Orphan>>) -> Vec<Orphan> {
    std::mem::take(&mut *told.lock().unwrap())
}

/// Takes the tags of the calls a sink was asked about so far.
fn take_tags(asked: &Mutex<Vec<CallTag>>) -> Vec<CallTag> {
    std::mem::take(&mut *asked.lock().unwrap())
}

/// Gates 1 to 3, first half, with the call watched from the reservation on.
fn reserved<'c>(call: &'c Call<'c>, sink: &OrphanSink) -> Reserved<'c> {
    authenticate(call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(facts()))))
        .unwrap()
        .revocation(copy_in(Freshness::Fresh))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
        .watched(Arc::clone(sink))
}

fn admitted<'c>(call: &'c Call<'c>, sink: &OrphanSink) -> Admitted<'c> {
    reserved(call, sink)
        .route_rules(Ok(RouteRules::Pass))
        .unwrap()
}

/// The Engine's reply to `step`, about `step`'s own call.
fn reply(
    step: &Admitted<'_>,
    answer: EngineAnswer<&'static str>,
) -> Result<EngineReply<&'static str>, PortFailure> {
    Ok(EngineReply {
        tag: echo(step.tag()),
        answer,
    })
}

fn forward(call: &Call<'_>, sink: &OrphanSink) -> (CallTag, Forward<&'static str>) {
    let step = admitted(call, sink);
    let tag = step.tag();
    let reply = reply(&step, allow(harmless_tool()));
    match engine_then(step, reply, copy_in(Freshness::Fresh)) {
        Verdict::Forward(forward) => (tag, forward),
        other @ (Verdict::Refuse(_) | Verdict::Pause(_)) => panic!("not forwarded: {other:?}"),
    }
}

fn dispatched(call: &Call<'_>, sink: &OrphanSink) -> (CallTag, Dispatched) {
    let (tag, forward) = forward(call, sink);
    (tag, forward.dispatch().1)
}

fn answered(call: &Call<'_>, sink: &OrphanSink) -> (CallTag, Answered) {
    let (tag, dispatched) = dispatched(call, sink);
    (tag, dispatched.answered())
}

/// What the sink must have been told, once, about the call tagged `tag`.
fn assert_told(
    told: &Mutex<Vec<Orphan>>,
    what: &str,
    tag: CallTag,
    budget: Budget,
    outcome: Option<Outcome>,
    named: bool,
) {
    let orphans = take(told);
    assert_eq!(orphans.len(), 1, "{what}: {orphans:?}");
    assert_owes(&orphans[0], what, tag, budget, outcome, named);
}

/// What `orphan` must say about the call tagged `tag`.
fn assert_owes(
    orphan: &Orphan,
    what: &str,
    tag: CallTag,
    budget: Budget,
    outcome: Option<Outcome>,
    named: bool,
) {
    assert_eq!(orphan.tag(), tag, "{what}");
    assert_eq!(orphan.trace_id(), &trace(), "{what}");
    assert_eq!(orphan.budget(), budget, "{what}");
    assert_eq!(orphan.outcome(), outcome, "{what}");
    assert_eq!(orphan.operation(), named.then(operation).as_ref(), "{what}");
}

#[test]
fn a_dropped_call_tells_its_sink_once_and_a_finished_call_tells_it_nothing() {
    let call = ordinary_call();
    let (sink, told) = recorder();
    let release = Budget::Release(RESERVATION);
    let hold = Budget::Hold(RESERVATION);
    assert_eq!(abandoned(), 0);

    // ---- Every place a watched call can be dropped.

    // Gate 3 reserved and the Engine cannot have been asked: the step that
    // gives out the tag does not exist yet.
    drop(reserved(&call, &sink));
    let orphans = take(&told);
    assert_eq!(orphans.len(), 1);
    let first_tag = orphans[0].tag();
    assert_eq!(orphans[0].trace_id(), &trace());
    assert_eq!(orphans[0].budget(), release);
    assert_eq!(orphans[0].outcome(), None);
    assert_eq!(orphans[0].operation(), None);

    // The adapter may have asked the Engine. Nothing was sent to a backend,
    // and no operation is known here.
    let step = admitted(&call, &sink);
    let tag = step.tag();
    assert_ne!(tag, first_tag, "each call has its own tag");
    drop(step);
    assert_told(
        &told,
        "admitted",
        tag,
        release,
        Some(Outcome::NotSent),
        false,
    );

    // Allowed, and the node never looked at its revocation copy again.
    let step = admitted(&call, &sink);
    let tag = step.tag();
    drop(cleared(step, harmless_tool()));
    assert_told(&told, "cleared", tag, release, Some(Outcome::NotSent), true);

    // Allowed, and the payload never left the forward.
    let (tag, step) = forward(&call, &sink);
    drop(step);
    assert_told(&told, "forward", tag, release, Some(Outcome::NotSent), true);

    // The payload was taken. What reached the backend is not known here.
    let (tag, step) = dispatched(&call, &sink);
    drop(step);
    assert_told(&told, "dispatched", tag, hold, Some(Outcome::Unknown), true);

    // The backend answered and gate 8 never recorded it.
    let (tag, step) = answered(&call, &sink);
    drop(step);
    assert_told(&told, "answered", tag, hold, Some(Outcome::Unknown), true);

    assert_eq!(abandoned(), 0, "a call that told its sink was counted");

    // ---- A drop while the thread unwinds from a panic still tells the sink.
    let worker = {
        let sink = Arc::clone(&sink);
        std::thread::spawn(move || {
            let call = ordinary_call();
            let (_tag, _held) = dispatched(&call, &sink);
            panic!("the adapter failed while the call was out");
        })
    };
    assert!(worker.join().is_err());
    let orphans = take(&told);
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].budget(), hold);
    assert_eq!(orphans[0].outcome(), Some(Outcome::Unknown));
    assert_eq!(orphans[0].operation(), Some(&operation()));
    assert_eq!(abandoned(), 0);

    // The same when the adapter's look at its revocation copy panics after
    // an allow, as a poisoned lock would make it. The Engine has opened an
    // operation by then, and the sink is told which one to close.
    let worker = {
        let sink = Arc::clone(&sink);
        std::thread::spawn(move || {
            let call = ordinary_call();
            let _held = cleared(admitted(&call, &sink), dangerous_tool());
            panic!("the lock on the revocation copy is poisoned");
        })
    };
    assert!(worker.join().is_err());
    let orphans = take(&told);
    assert_eq!(orphans.len(), 1, "{orphans:?}");
    assert_eq!(orphans[0].budget(), release);
    assert_eq!(orphans[0].outcome(), Some(Outcome::NotSent));
    assert_eq!(orphans[0].operation(), Some(&operation()));
    assert_eq!(abandoned(), 0);

    // ---- Every way a watched call ends through the crate. The sink hears
    // nothing: the result carries the debt, and the adapter reads it.

    // A step given up on purpose hands back what a drop of the same step
    // tells the sink, so the two paths owe the same.
    let given_up = reserved(&call, &sink).abandon();
    assert_ne!(given_up.tag(), first_tag, "each call has its own tag");
    assert_owes(&given_up, "reserved", given_up.tag(), release, None, false);
    let step = admitted(&call, &sink);
    let tag = step.tag();
    let not_sent = Some(Outcome::NotSent);
    assert_owes(&step.abandon(), "admitted", tag, release, not_sent, false);
    let step = admitted(&call, &sink);
    let tag = step.tag();
    let given_up = cleared(step, harmless_tool()).abandon();
    assert_owes(&given_up, "cleared", tag, release, not_sent, true);

    let failed_rules = reserved(&call, &sink)
        .route_rules(Ok(RouteRules::Fail))
        .unwrap_err();
    assert_eq!(failed_rules.budget(), release);

    let engine_answers: [(&str, Result<EngineAnswer<&'static str>, PortFailure>); 4] = [
        ("Engine down", Err(PortFailure::Unavailable)),
        ("Engine unreadable", Err(PortFailure::Malformed)),
        (
            "Engine refusal",
            Ok(EngineAnswer::Refuse(Refusal::new(
                Reason::PolicyDenied,
                Stage::Authorize,
            ))),
        ),
        (
            "Engine pause",
            Ok(EngineAnswer::Pause(Pending {
                refusal: Refusal::new(Reason::ApprovalRequired, Stage::Dispatch),
                ticket: ticket(),
            })),
        ),
    ];
    for (name, answer) in engine_answers {
        let step = admitted(&call, &sink);
        let reply = answer.map(|answer| EngineReply {
            tag: echo(step.tag()),
            answer,
        });
        match engine_then(step, reply, copy_in(Freshness::Fresh)) {
            Verdict::Refuse(refused) => assert_eq!(refused.budget(), release, "{name}"),
            Verdict::Pause(paused) => assert_eq!(paused.release(), RESERVATION, "{name}"),
            Verdict::Forward(forward) => panic!("{name}: forwarded {forward:?}"),
        }
    }

    // A reply about another call, and an allow the node may no longer act on.
    let step = admitted(&call, &sink);
    let crossed = Ok(EngineReply {
        tag: not_echo(step.tag()),
        answer: allow(harmless_tool()),
    });
    match engine_then(step, crossed, copy_in(Freshness::Fresh)) {
        Verdict::Refuse(refused) => assert_eq!(refused.budget(), release),
        other @ (Verdict::Forward(_) | Verdict::Pause(_)) => panic!("crossed: {other:?}"),
    }
    let step = admitted(&call, &sink);
    let allowed = reply(&step, allow(dangerous_tool()));
    match engine_then(step, allowed, Err(PortFailure::Unavailable)) {
        Verdict::Refuse(refused) => {
            assert_eq!(refused.refusal().reason, Reason::StaleFreshness);
            assert_eq!(refused.budget(), release);
        }
        other @ (Verdict::Forward(_) | Verdict::Pause(_)) => panic!("stale: {other:?}"),
    }

    assert_eq!(dispatched(&call, &sink).1.not_sent().budget(), release);
    assert_eq!(dispatched(&call, &sink).1.no_answer().budget(), hold);

    let (_, step) = answered(&call, &sink);
    let released = Ok(ResponseReply {
        tag: echo(step.tag()),
        operation: step.operation().clone(),
        answer: ResponseAnswer::Release("response"),
    });
    match step.record(released) {
        Completion::Deliver(delivery) => assert_eq!(delivery.into_response(), "response"),
        Completion::Withhold(refused) => panic!("withheld: {refused:?}"),
    }
    let (_, step) = answered(&call, &sink);
    match step.record::<&str>(Err(PortFailure::DeadlineExceeded)) {
        Completion::Withhold(refused) => assert_eq!(refused.budget(), hold),
        Completion::Deliver(delivery) => panic!("delivered: {delivery:?}"),
    }

    assert_eq!(take(&told), [], "a call that ended told the sink");
    assert_eq!(abandoned(), 0, "a call that ended was counted");

    // ---- A forward from the synchronous driver has no sink until it is
    // given one, and a second sink replaces the first.
    let (first, told_first) = recorder();
    let unwatched = forward_to(harmless_tool());
    let both = unwatched.watched(first).watched(Arc::clone(&sink));
    let (_payload, held) = both.dispatch();
    drop(held);
    assert_eq!(take(&told_first), []);
    let orphans = take(&told);
    assert_eq!(orphans.len(), 1);
    assert_eq!(orphans[0].budget(), hold);
    assert_eq!(orphans[0].operation(), Some(&operation()));
    let rewatched = forward(&call, &sink).1.watched(Arc::clone(&sink));
    drop(rewatched);
    assert_eq!(take(&told).len(), 1, "one call is reported once");
    assert_eq!(abandoned(), 0);

    // ---- What is still counted.

    // A result has no sink. A refusal of a watched call whose reservation
    // nobody read is counted, and the sink hears nothing.
    drop(dispatched(&call, &sink).1.no_answer());
    assert_eq!(take(&told), []);
    assert_eq!(abandoned(), 1);

    // A sink that cannot take the debt gives it back, and the call is
    // counted: a queue that is full or closed must move the metric.
    let returned = Arc::new(Mutex::new(Vec::new()));
    let closed: OrphanSink = {
        let returned = Arc::clone(&returned);
        Arc::new(move |orphan: Orphan| {
            returned.lock().unwrap().push(orphan.tag());
            Err(orphan)
        })
    };
    let step = admitted(&call, &closed);
    let tag = step.tag();
    drop(step);
    assert_eq!(take_tags(&returned), [tag], "the sink was asked once");
    assert_eq!(abandoned(), 2);
    let (_payload, held) = forward_to(harmless_tool())
        .watched(Arc::clone(&closed))
        .dispatch();
    drop(held);
    assert_eq!(take_tags(&returned).len(), 1);
    assert_eq!(abandoned(), 3);

    // A sink that takes the debt after one that could not is not counted.
    drop(reserved(&call, &closed).watched(Arc::clone(&sink)));
    assert_eq!(take(&told).len(), 1);
    assert_eq!(take_tags(&returned), []);
    assert_eq!(abandoned(), 3);

    // A sink that panics has not been told. Where a panic unwinds, it
    // stops there and the call is counted.
    let failing: OrphanSink = Arc::new(|_| panic!("the queue is gone"));
    drop(reserved(&call, &failing));
    assert_eq!(abandoned(), 4);
    let (_payload, held) = forward_to(harmless_tool()).watched(failing).dispatch();
    drop(held);
    assert_eq!(abandoned(), 5);

    // The same while the thread that dropped the call is itself unwinding:
    // the thread's own panic goes on, and the call is counted.
    let worker = std::thread::spawn(|| {
        let failing: OrphanSink = Arc::new(|_| panic!("the queue is gone"));
        let call = ordinary_call();
        let _held = reserved(&call, &failing);
        panic!("the adapter failed while it held the call");
    });
    assert!(worker.join().is_err());
    assert_eq!(abandoned(), 6);
}
