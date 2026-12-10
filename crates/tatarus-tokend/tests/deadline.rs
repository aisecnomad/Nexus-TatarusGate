//! What a request has, from the moment the endpoint starts on it, to be answered.
//!
//! The deadline is for the whole request: reading the body, waiting for the service, minting, and
//! the mint record. It used to cover only the body, so a slow Receipt WAL or a stalled Key
//! Manager could hold a request, and release its token, long after the caller had given up. What
//! is under test is that no token leaves after the deadline, that a request that only waited is
//! shed and mints nothing, and that a mint is cleared by a revocation set read when the mint
//! starts and not before the wait for it.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{Method, StatusCode};
use tatarus_core::{Reason, Stage};
use tatarus_crypto::sha256;
use tatarus_tokend::ROTATE_AFTER;
use tatarus_tokend::wire::{HEALTH_PATH, ROOT_PATH};

use common::*;

/// The request deadline the endpoints in these tests have.
const DEADLINE: Duration = Duration::from_millis(250);

/// A root mint by the edge for a planner on `pod` (each tree needs a pod of its own).
async fn mint(world: &World, pod: u32) -> (StatusCode, Bytes) {
    world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), pod))
        .await
}

#[tokio::test]
async fn a_record_that_outlasts_the_request_deadline_withholds_the_token() {
    let world = World::start_with_timeout(DEADLINE).await;
    let log = &world.harness.log;

    // A slow log that answers inside the deadline still releases the token: the bound is the
    // request's time, not a speed.
    *log.delay.lock().unwrap() = Duration::from_millis(40);
    let (status, body) = mint(&world, 10).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(world.harness.records().len(), 1);

    // One that does not is answered at the deadline, with no token, and not when the log is done.
    *log.delay.lock().unwrap() = Duration::from_millis(1_500);
    let started = Instant::now();
    let (status, body) = mint(&world, 11).await;
    let took = started.elapsed();
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let refusal = refusal(&body);
    assert_eq!(refusal.reason, Reason::RecordUnavailable);
    assert_eq!(refusal.stage, Stage::Dispatch);
    assert!(refusal.retry_after_secs.is_some());
    assert_fixed_refusal(&body);
    assert!(
        !String::from_utf8_lossy(&body).contains("access_token"),
        "a token left with its record unconfirmed"
    );
    assert!(
        took < Duration::from_millis(900),
        "answered after {took:?}, with a deadline of {DEADLINE:?}"
    );
    // The operator's line says why, under the trace the caller was given.
    let line = line_for(&trace_of(&body));
    assert!(
        line.contains("not acknowledged before the request deadline"),
        "{line}"
    );

    // The record was abandoned with the request, and not finished behind the caller's back: a
    // log that kept going would hold work for requests that are over.
    tokio::time::sleep(Duration::from_millis(1_700)).await;
    assert_eq!(
        world.harness.records().len(),
        1,
        "the record of a withheld token was written after the answer"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_that_waited_for_the_service_past_its_deadline_is_shed_and_mints_nothing() {
    let world = World::start_with_timeout(DEADLINE).await;
    let harness = &world.harness;

    // The working key is due, and the Key Manager is slow: replacing the key holds the service's
    // lock for much longer than a request has.
    harness
        .clock
        .set(T0.plus(ROTATE_AFTER + Duration::from_secs(1)));
    *harness.keys.delay.lock().unwrap() = Duration::from_millis(900);
    let endpoint = harness.endpoint.clone();
    let rotation = tokio::task::spawn_blocking(move || endpoint.rotate_working_key_if_due());
    while !harness.keys.waiting.load(Ordering::SeqCst) {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }

    // The request's own time runs out while it waits for the lock. It is shed as the service
    // being busy, which the caller may retry: not as a malformed request, which it may not.
    // The second request has a body that is too large to have arrived while the service was
    // stalled, because the connection's flow control holds it back until the service reads: it
    // is shed all the same, without the service reading what is left of it.
    let large_body = vec![b' '; 1 << 20];
    let (small, large) = tokio::join!(
        mint(&world, 10),
        harness.send(&world.edge, Method::POST, ROOT_PATH, large_body)
    );
    for (status, body) in [small, large] {
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
        let refusal = refusal(&body);
        assert_eq!(refusal.reason, Reason::Overloaded);
        assert_eq!(refusal.stage, Stage::Admit);
        assert!(refusal.retry_after_secs.is_some());
        assert_fixed_refusal(&body);
        let line = line_for(&trace_of(&body));
        assert!(
            line.contains("the request deadline passed before the mint could start"),
            "{line}"
        );
    }
    assert!(harness.records().is_empty(), "something was minted");

    // Nothing was committed for it: the same request, sent when the service is free, mints.
    rotation.await.unwrap().unwrap();
    *harness.keys.delay.lock().unwrap() = Duration::ZERO;
    let (status, body) = mint(&world, 10).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    assert_eq!(harness.records().len(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_revocation_set_is_read_under_the_lock_the_mint_runs_under() {
    let world = World::start().await;
    let harness = &world.harness;
    let common::GateHandle { entered, release } = harness.revocation.hold_next();

    let minting = mint(&world, 10);
    let probing = async {
        // The mint has reached the revocation read, and is stopped inside it.
        tokio::task::spawn_blocking(move || entered.recv_timeout(PATIENCE))
            .await
            .unwrap()
            .expect("the mint never reached the revocation read");

        // The set it will use is the one it reads now, and it is read with the service locked, so
        // that a kill that arrives while a request waits for the service is seen by the request.
        // The service is therefore not answering anyone while it is read: not even a health check.
        let answered = tokio::time::timeout(
            Duration::from_millis(300),
            harness.send(&world.edge, Method::GET, HEALTH_PATH, Vec::new()),
        )
        .await;
        assert!(
            answered.is_err(),
            "the service answered while a mint was reading the revocation set"
        );
        release.send(()).unwrap();
    };
    let ((status, body), ()) = tokio::join!(minting, probing);
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mint_that_overruns_the_deadline_before_its_record_starts_is_withheld() {
    let world = World::start_with_timeout(DEADLINE).await;
    let harness = &world.harness;
    let common::GateHandle { entered, release } = harness.revocation.hold_next();

    // The revocation read, which the mint starts with, takes longer than the request has. The
    // request is on time when it takes the lock and over when the mint is made, and its record
    // is not even tried: a log that answers at once would otherwise release a token that the
    // caller has given up on.
    let stalling = tokio::task::spawn_blocking(move || {
        entered.recv_timeout(PATIENCE).unwrap();
        std::thread::sleep(DEADLINE + Duration::from_millis(150));
        release.send(()).unwrap();
    });
    let (status, body) = mint(&world, 10).await;
    stalling.await.unwrap();

    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    let refusal = refusal(&body);
    assert_eq!(refusal.reason, Reason::RecordUnavailable);
    assert_eq!(refusal.stage, Stage::Dispatch);
    assert_fixed_refusal(&body);
    assert!(
        !String::from_utf8_lossy(&body).contains("access_token"),
        "a token left after its request was over"
    );
    assert!(harness.records().is_empty());
    let line = line_for(&trace_of(&body));
    assert!(
        line.contains("the request deadline passed before the mint record could be written"),
        "{line}"
    );
    // The mint was made, and nobody holds its token: the tree it opened is taken back with the
    // pod bound to it, so the same pod opens one when the service is quick again.
    assert!(
        line.contains("the root and its tree were withdrawn"),
        "{line}"
    );
    let (status, body) = mint(&world, 10).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}
