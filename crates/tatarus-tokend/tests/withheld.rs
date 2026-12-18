//! A token whose record is not on the Receipt WAL is withheld, and what its mint committed is
//! taken back where it can be taken back exactly.
//!
//! The service commits a mint's state before the record is written, because the record is made
//! from the mint. A record that cannot be written leaves a mint that nobody holds, and what it
//! committed would stay: a root's tree, with the pod bound to it, would refuse that pod's next
//! root for as long as the process runs, and a renewal would refuse the renewal of the token it
//! replaced. A root and a renewal were secret until then and are taken back whole; an exchange is
//! charged to its tree and stays so, which the log line says.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use http::StatusCode;
use tatarus_core::{Reason, Stage};
use tatarus_crypto::sha256;
use tatarus_token_api::wire::RenewBody;
use tatarus_tokend::wire::{EXCHANGE_PATH, RENEW_PATH, ROOT_PATH, TokenResponse};

use common::*;

/// The request deadline of the endpoint in the tests that make the log slow.
const DEADLINE: Duration = Duration::from_millis(250);

/// A root by the edge for a planner on `pod`. The planner is under `PerTxnPod` isolation, so a
/// pod serves one tree.
async fn root(world: &World, pod: u32) -> (StatusCode, Bytes) {
    world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), pod))
        .await
}

/// The specialist renews `token`, a token addressed to itself.
async fn renew(world: &World, token: &TokenResponse) -> (StatusCode, Bytes) {
    world
        .harness
        .post(
            &world.specialist,
            RENEW_PATH,
            &RenewBody {
                subject_token: token.access_token.clone(),
                audience: name("specialist-agent"),
            },
        )
        .await
}

/// The specialist exchanges `token` for one toward the payments backend.
async fn exchange(world: &World, token: &TokenResponse) -> (StatusCode, Bytes) {
    world
        .harness
        .post(
            &world.specialist,
            EXCHANGE_PATH,
            &exchange_body(token.access_token.clone(), None),
        )
        .await
}

fn assert_withheld(status: StatusCode, body: &Bytes) {
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let refusal = refusal(body);
    assert_eq!(refusal.reason, Reason::RecordUnavailable);
    assert_eq!(refusal.stage, Stage::Dispatch);
    assert!(refusal.retry_after_secs.is_some());
    assert_fixed_refusal(body);
    assert!(
        !String::from_utf8_lossy(body).contains("access_token"),
        "a token left with its record unwritten"
    );
}

#[tokio::test]
async fn a_root_whose_record_was_refused_leaves_its_pod_free_to_open_a_tree() {
    let world = World::start().await;
    let log = &world.harness.log;

    log.refuse.store(true, Ordering::SeqCst);
    let (status, body) = root(&world, 20).await;
    assert_withheld(status, &body);
    let line = line_for(&trace_of(&body));
    assert!(
        line.contains("the mint record could not be written; the root and its tree were withdrawn"),
        "{line}"
    );
    assert!(world.harness.records().is_empty());

    // The log is back. Had the first mint's tree stayed, the planner would still be bound to it on
    // that pod, and the pod would be refused for as long as the process runs.
    log.refuse.store(false, Ordering::SeqCst);
    let (status, body) = root(&world, 20).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(world.harness.records().len(), 1);

    // And that tree is the one the pod holds: a second is refused, as the isolation requires.
    let (status, body) = root(&world, 20).await;
    assert_eq!(
        status,
        StatusCode::FORBIDDEN,
        "{}",
        String::from_utf8_lossy(&body)
    );
}

#[tokio::test]
async fn a_root_whose_record_ran_out_of_time_is_taken_back_too() {
    let world = World::start_with_timeout(DEADLINE).await;
    *world.harness.log.delay.lock().unwrap() = Duration::from_millis(1_500);
    let (status, body) = root(&world, 21).await;
    assert_withheld(status, &body);
    let line = line_for(&trace_of(&body));
    assert!(
        line.contains(
            "the mint record was not acknowledged before the request deadline; \
             the root and its tree were withdrawn"
        ),
        "{line}"
    );

    *world.harness.log.delay.lock().unwrap() = Duration::ZERO;
    let (status, body) = root(&world, 21).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn a_renewal_whose_record_was_refused_leaves_its_token_renewable() {
    let world = World::start().await;
    let log = &world.harness.log;
    let token = world.self_root().await;

    log.refuse.store(true, Ordering::SeqCst);
    let (status, body) = renew(&world, &token).await;
    assert_withheld(status, &body);
    let line = line_for(&trace_of(&body));
    assert!(
        line.contains("the mint record could not be written; the renewal was withdrawn"),
        "{line}"
    );

    // Had the renewal stayed, the token would be marked renewed and the caller turned away,
    // with no successor to use.
    log.refuse.store(false, Ordering::SeqCst);
    let (status, body) = renew(&world, &token).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let successor: TokenResponse = serde_json::from_slice(&body).unwrap();
    assert_ne!(successor.jti, token.jti);

    // One renewal of a token stands, as it always did.
    let (status, _) = renew(&world, &token).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_exchange_whose_record_was_refused_stays_charged_and_the_log_says_so() {
    let world = World::start().await;
    let log = &world.harness.log;
    let root: TokenResponse = serde_json::from_slice(&root(&world, 22).await.1).unwrap();

    log.refuse.store(true, Ordering::SeqCst);
    let (status, body) = exchange(&world, &root).await;
    assert_withheld(status, &body);
    let line = line_for(&trace_of(&body));
    assert!(
        line.contains(
            "the mint record could not be written; the exchange stays charged to its tree"
        ),
        "{line}"
    );

    // The tree mints again once the log is back. What stays is the charge, which is the one
    // thing that cannot be taken back exactly.
    log.refuse.store(false, Ordering::SeqCst);
    let (status, body) = exchange(&world, &root).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test]
async fn revocation_during_wal_withholds_non_cumulative_root_and_exchange() {
    use tatarus_core::Subject;
    use tatarus_token_service::{RevocationSelector, RevocationSet};

    let world = World::start().await;

    // 1. Non-cumulative root mint: a revocation arrives while the WAL write is in flight.
    // Even though the WAL acknowledges the record, the post-WAL currency check must
    // withhold the token and release the pod binding.
    let (arrived, ack) = world.harness.log.hold_next();
    let root_call = root(&world, 25);
    let revoke_task = async {
        arrived.await.unwrap();
        world
            .harness
            .revocation
            .set
            .lock()
            .unwrap()
            .insert(RevocationSelector::Subject(Subject::Service(spiffe(
                "finance",
                "scheduler",
            ))));
        ack.send(()).unwrap();
    };
    let ((status, body), ()) = tokio::join!(root_call, revoke_task);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::DependencyUnavailable);
    assert_fixed_refusal(&body);
    assert!(!String::from_utf8_lossy(&body).contains("access_token"));

    // Clear the revocation: because the root was withheld and withdrawn, pod 25 is free.
    *world.harness.revocation.set.lock().unwrap() = RevocationSet::new();
    let (status, body) = root(&world, 25).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let minted_root: TokenResponse = serde_json::from_slice(&body).unwrap();

    // 2. Non-cumulative exchange: a revocation arrives while the WAL write is in flight.
    // The token must be withheld even though the backend has no cumulative limits.
    let (arrived, ack) = world.harness.log.hold_next();
    let ex_call = exchange(&world, &minted_root);
    let revoke_task = async {
        arrived.await.unwrap();
        world
            .harness
            .revocation
            .set
            .lock()
            .unwrap()
            .insert(RevocationSelector::Subject(Subject::Service(spiffe(
                "finance",
                "scheduler",
            ))));
        ack.send(()).unwrap();
    };
    let ((status, body), ()) = tokio::join!(ex_call, revoke_task);
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::DependencyUnavailable);
    assert_fixed_refusal(&body);
    assert!(!String::from_utf8_lossy(&body).contains("access_token"));
}
