//! A request the enforcement point answers itself, such as `initialize` or
//! `tools/list`, ends at [`Admitted::answered`]. The Engine is never asked
//! and nothing is forwarded, but the call is still judged against the
//! revocation copy as it is now, and this crate settles its slot rather than
//! releasing it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};

use common::{
    ALL_STATES, RESERVATION, admitted, admitted_in, copy_in, every_target, ordinary_call, workload,
};
use tatarus_core::{Outcome, Reason, Stage};
use tatarus_pep::{
    AdmissionAnswer, Admitted, Budget, Decider, Freshness, Orphan, OrphanSink, PortFailure,
    RevocationView, RouteRules, TokenAnswer, authenticate,
};

#[test]
fn a_call_answered_by_the_gateway_keeps_its_slot_and_owes_the_engine_nothing() {
    let call = ordinary_call();
    let step = admitted(&call);
    let tag = step.tag();
    let owed = step.answered(copy_in(Freshness::Fresh)).unwrap();
    assert_eq!(
        owed.budget(),
        Budget::Settled(RESERVATION),
        "the slot stays taken: a released slot would let the request repeat without limit"
    );
    assert_eq!(owed.outcome(), None);
    assert_eq!(owed.operation(), None);
    assert_eq!(owed.tag(), tag);
}

#[test]
fn a_kill_seen_after_admission_refuses_the_answer_and_releases_the_slot() {
    let call = ordinary_call();
    let killed = Ok(RevocationView {
        listed: true,
        freshness: Freshness::Fresh,
        tree_predates_heartbeat: true,
    });
    let refused = admitted(&call).answered(killed).unwrap_err();
    assert_eq!(refused.refusal().reason, Reason::Revoked);
    assert_eq!(refused.refusal().stage, Stage::Dispatch);
    assert_eq!(refused.budget(), Budget::Release(RESERVATION));
    assert_eq!(refused.outcome(), Some(Outcome::NotSent));
    assert_eq!(refused.operation(), None);
    assert_eq!(refused.decider(), Decider::EnforcementPoint);
}

#[test]
fn a_revocation_copy_that_cannot_be_read_is_an_outage() {
    let call = ordinary_call();
    for failure in [
        PortFailure::Unavailable,
        PortFailure::DeadlineExceeded,
        PortFailure::Malformed,
    ] {
        let refused = admitted(&call).answered(Err(failure)).unwrap_err();
        assert_eq!(refused.refusal().reason, Reason::StaleFreshness);
        assert_eq!(refused.budget(), Budget::Release(RESERVATION));
    }
}

/// The answer obeys the same ladder a dispatch obeys, for every target and
/// every state the copy can be in, on a live tree and on one that is not.
#[test]
fn the_ladder_judges_an_answer_as_it_judges_a_dispatch() {
    for target in every_target() {
        let call = common::call(Some(workload()), true, target.clone());
        for now in ALL_STATES {
            for predates in [true, false] {
                let view = Ok(RevocationView {
                    listed: false,
                    freshness: now,
                    tree_predates_heartbeat: predates,
                });
                // Gate 2 saw a fresh copy; the answer is judged on the copy as
                // it is when the answer is given.
                let answered = admitted_in(&call, Freshness::Fresh).answered(view);
                let permitted = now.permits_without_stale_writes(&target, predates);
                assert_eq!(answered.is_ok(), permitted, "{target:?} {now:?} {predates}");
                if let Err(refused) = answered {
                    assert_eq!(refused.refusal().reason, Reason::StaleFreshness);
                }
            }
        }
    }
}

/// A call given up at this step is told to its sink like any other, and one
/// that was answered is not told a second time.
#[test]
fn an_answered_call_is_not_also_reported_as_abandoned() {
    let told: Arc<Mutex<Vec<Orphan>>> = Arc::new(Mutex::new(Vec::new()));
    let sink: OrphanSink = {
        let told = told.clone();
        Arc::new(move |orphan| {
            told.lock().unwrap().push(orphan);
            Ok(())
        })
    };
    let call = ordinary_call();
    let step: Admitted<'_> = authenticate(&call)
        .unwrap()
        .token(Some(Ok(TokenAnswer::Valid(common::facts()))))
        .unwrap()
        .revocation(copy_in(Freshness::Fresh))
        .unwrap()
        .admit(Ok(AdmissionAnswer::Admitted(RESERVATION)))
        .unwrap()
        .watched(sink)
        .route_rules(Ok(RouteRules::Pass))
        .unwrap();
    let owed = step.answered(copy_in(Freshness::Fresh)).unwrap();
    assert_eq!(owed.budget(), Budget::Settled(RESERVATION));
    assert!(told.lock().unwrap().is_empty());
}
