//! A forward bound to the bytes it sends (CR-13).
//!
//! `Forward::bind` digests the payload a forward holds and carries the
//! digest with the WAL record of the decision. The egress point checks the
//! bytes it is given against that digest; these tests pin what this crate
//! promises about the binding itself: it is computed over exactly the bytes
//! that are dispatched, it changes when they change, and a bound forward
//! ends and is watched like a forward.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use std::sync::{Arc, Mutex};

use common::{
    PAYLOAD, RESERVATION, Script, allow, copy_in, dangerous_tool, forward_to, harmless_tool,
    operation, ordinary_call, run,
};
use tatarus_core::{Outcome, Reason, Sha256Digest, Stage};
use tatarus_pep::{
    Allowed, Budget, EngineAnswer, Freshness, IntentSeq, Orphan, OrphanSink, Verdict,
};

/// A stand-in for SHA-256, which this crate does not link: distinct inputs
/// give distinct digests for the inputs these tests use, and the input is
/// recorded so a test can see what was hashed.
fn test_digest(bytes: &[u8]) -> Sha256Digest {
    let mut acc = [0_u8; 32];
    acc[0] = u8::try_from(bytes.len() % 251).unwrap();
    for (at, byte) in bytes.iter().enumerate() {
        let slot = (at % 31).wrapping_add(1);
        acc[slot] = acc[slot].wrapping_mul(31).wrapping_add(*byte);
    }
    Sha256Digest::from_bytes(acc)
}

#[test]
fn the_binding_digests_exactly_the_bytes_that_are_dispatched() {
    let hashed = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
    let seen = Arc::clone(&hashed);
    let bound = forward_to(harmless_tool()).bind(IntentSeq(7), move |bytes| {
        seen.lock().unwrap().push(bytes.to_vec());
        test_digest(bytes)
    });

    let binding = bound.binding();
    assert_eq!(binding.intent(), IntentSeq(7));
    assert_eq!(bound.operation(), &operation());
    assert_eq!(bound.target(), &harmless_tool());

    let (payload, dispatched) = bound.dispatch();
    let hashed = hashed.lock().unwrap().clone();
    assert_eq!(
        hashed,
        vec![payload.as_bytes().to_vec()],
        "the hash saw the payload once"
    );
    assert_eq!(binding.digest(), test_digest(payload.as_bytes()));
    assert_eq!(payload, PAYLOAD);
    assert_eq!(dispatched.operation(), &operation());
}

#[test]
fn a_payload_that_differs_in_one_byte_has_another_binding() {
    const FLIPPED: &str = "canonical request with next-hop-credentiaL";
    assert_eq!(FLIPPED.len(), PAYLOAD.len());
    let other = Script {
        engine: Ok(EngineAnswer::Allow(Allowed {
            operation: operation(),
            target: harmless_tool(),
            payload: FLIPPED,
        })),
        ..Script::allowing()
    };
    let Verdict::Forward(flipped) = run(&ordinary_call(), other).0 else {
        panic!("not forwarded");
    };
    let same = forward_to(harmless_tool()).bind(IntentSeq(1), test_digest);
    let flipped = flipped.bind(IntentSeq(1), test_digest);
    assert_ne!(same.binding().digest(), flipped.binding().digest());
    assert_eq!(same.binding().intent(), flipped.binding().intent());
    drop(same.dispatch().1.not_sent().take_debt());
    drop(flipped.dispatch().1.not_sent().take_debt());
}

#[test]
fn two_forwards_of_the_same_bytes_have_the_same_binding() {
    let first = forward_to(harmless_tool()).bind(IntentSeq(3), test_digest);
    let second = forward_to(harmless_tool()).bind(IntentSeq(3), test_digest);
    assert_eq!(first.binding(), second.binding());
    drop(first.dispatch().1.not_sent().take_debt());
    drop(second.dispatch().1.not_sent().take_debt());
}

#[test]
fn a_bound_forward_ends_like_a_forward() {
    let bound = forward_to(dangerous_tool()).bind(IntentSeq(9), test_digest);
    let (_payload, dispatched) = bound.dispatch();
    let mut refused = dispatched.no_answer();
    assert_eq!(refused.refusal().reason, Reason::OutcomeUnknown);
    assert_eq!(refused.refusal().stage, Stage::Dispatch);
    assert_eq!(refused.budget(), Budget::Hold(RESERVATION));
    let debt = refused.take_debt().unwrap();
    assert_eq!(debt.outcome(), Some(Outcome::Unknown));
    assert_eq!(debt.operation(), Some(&operation()));
}

#[test]
fn a_bound_forward_dropped_before_dispatch_tells_its_sink_nothing_was_sent() {
    let told = Arc::new(Mutex::new(Vec::<Orphan>::new()));
    let sink: OrphanSink = {
        let told = Arc::clone(&told);
        Arc::new(move |orphan| {
            told.lock().unwrap().push(orphan);
            Ok(())
        })
    };
    let bound = forward_to(harmless_tool())
        .bind(IntentSeq(5), test_digest)
        .watched(sink);
    drop(bound);
    let told = told.lock().unwrap();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].outcome(), Some(Outcome::NotSent));
    assert_eq!(told[0].budget(), Budget::Release(RESERVATION));
    assert_eq!(told[0].operation(), Some(&operation()));
}

#[test]
fn a_forward_the_ladder_refuses_is_never_bound() {
    // The binding is made from a forward, and there is no forward for a call
    // the ladder refuses: the refusal arrives first.
    let script = Script {
        engine: Ok(allow(dangerous_tool())),
        at_dispatch: copy_in(Freshness::Contained),
        ..Script::allowing()
    };
    match run(&ordinary_call(), script).0 {
        Verdict::Refuse(mut refused) => {
            assert_eq!(refused.refusal().reason, Reason::StaleFreshness);
            drop(refused.take_debt());
        }
        other @ (Verdict::Forward(_) | Verdict::Pause(_)) => panic!("not refused: {other:?}"),
    }
}
