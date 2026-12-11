//! The working key that signs the Token Service's tokens.
//!
//! The Key Manager certifies it for twelve hours and the service mints nothing once that
//! certificate ends. What is under test is what the process does about that: replace the key at
//! half its life, say in the health check when it has not been able to, and publish the
//! certificates a verifier pins, so that what the service mints verifies and what a replaced key
//! signed stops verifying when its grace ends.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use bytes::Bytes;
use http::{Method, StatusCode};
use tatarus_core::{Clock, Reason, ResourceUri, UnixMillis};
use tatarus_crypto::sha256;
use tatarus_token::{IssuerKeys, TokenError, verify};
use tatarus_token_service::SUPERSEDED_KEY_GRACE;
use tatarus_tokend::wire::{
    HEALTH_PATH, HealthBody, KEYS_PATH, KeysBody, ROOT_PATH, TokenResponse,
};
use tatarus_tokend::{ROTATE_AFTER, Rotation, RotationError, rotate_working_keys};
use tatarus_trust::{WorkingKeyClass, verify_key_certificate};

use common::*;

const HOUR: Duration = Duration::from_secs(60 * 60);
const SECOND: Duration = Duration::from_secs(1);

/// Moves the service's clock to `offset` after the harness's start, and returns the time.
fn at(world: &World, offset: Duration) -> UnixMillis {
    let now = T0.plus(offset);
    world.harness.clock.set(now);
    now
}

async fn health(world: &World) -> (StatusCode, Bytes) {
    world
        .harness
        .send(&world.edge, Method::GET, HEALTH_PATH, Vec::new())
        .await
}

/// A root mint by the edge for a planner on `pod` (each tree needs a pod of its own).
async fn mint(world: &World, pod: u32) -> (StatusCode, Bytes) {
    world
        .harness
        .post(&world.edge, ROOT_PATH, &root_body(sha256(b"planner"), pod))
        .await
}

/// What a verifier pins from what the service publishes: each certificate checked against the
/// roots it has pinned, as of `now`. Returns how many the service published as well.
async fn published(world: &World, who: &Workload, now: UnixMillis) -> (usize, IssuerKeys) {
    let (status, body) = world
        .harness
        .send(who, Method::GET, KEYS_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let keys: KeysBody = serde_json::from_slice(&body).unwrap();
    let certified: Vec<_> = keys
        .certificates
        .iter()
        .map(|envelope| {
            verify_key_certificate(
                envelope,
                &world.harness.roots,
                WorkingKeyClass::TokenSigning,
                now,
            )
            .unwrap()
        })
        .collect();
    let count = certified.len();
    let pinned = IssuerKeys::certified(
        ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
        &world.harness.server_id,
        certified,
    )
    .unwrap();
    (count, pinned)
}

#[tokio::test]
async fn a_service_that_is_never_given_a_new_key_stops_minting_when_the_first_ends_and_health_warns_first()
 {
    let world = World::start().await;

    // An hour in, the key has eleven hours left.
    at(&world, HOUR);
    let (status, body) = health(&world).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let healthy: HealthBody = serde_json::from_slice(&body).unwrap();
    assert_eq!(healthy.working_key_valid_secs, 11 * 60 * 60);

    // In the last hour health refuses, while the service still mints: a replica can be taken out
    // of rotation before it can mint nothing.
    at(&world, 11 * HOUR + SECOND);
    let (status, body) = health(&world).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::DependencyUnavailable);
    let (status, body) = mint(&world, 40).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let minted = world.harness.records().len();

    // The key's certificate ends and nothing is minted.
    at(&world, 12 * HOUR + SECOND);
    let (status, body) = mint(&world, 41).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(refusal(&body).reason, Reason::DependencyUnavailable);
    assert_eq!(world.harness.records().len(), minted, "a refusal minted");

    // A replacement ends it, and health says what the new key has.
    let now = world.harness.clock.now();
    assert_eq!(
        world.harness.endpoint.rotate_working_key_if_due().unwrap(),
        Rotation::Rotated {
            valid_until: now.plus(12 * HOUR)
        }
    );
    let (status, body) = mint(&world, 42).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, body) = health(&world).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let healthy: HealthBody = serde_json::from_slice(&body).unwrap();
    assert_eq!(healthy.working_key_valid_secs, 12 * 60 * 60);
}

#[tokio::test]
async fn the_key_is_replaced_at_half_its_life_and_what_is_published_verifies_what_is_minted() {
    let world = World::start().await;
    let h = &world.harness;
    let specialist = &world.specialist;

    // At the start there is one key, and a token it signed verifies under what is published.
    let first: TokenResponse = world.root_on(40).await;
    let (count, original) = published(&world, specialist, T0).await;
    assert_eq!(count, 1);
    verify(&first.access_token, &original, T0).unwrap();

    // One second short of half its life, nothing is done.
    at(&world, ROTATE_AFTER - SECOND);
    assert_eq!(
        h.endpoint.rotate_working_key_if_due().unwrap(),
        Rotation::NotDue
    );

    // At half, the key is replaced, and the new certificate covers twelve hours from then.
    let now = at(&world, ROTATE_AFTER);
    assert_eq!(
        h.endpoint.rotate_working_key_if_due().unwrap(),
        Rotation::Rotated {
            valid_until: now.plus(12 * HOUR)
        }
    );
    // Once replaced it is not due again.
    assert_eq!(
        h.endpoint.rotate_working_key_if_due().unwrap(),
        Rotation::NotDue
    );

    // The certificate of the key that was replaced is still published for its grace, so what it
    // signed still verifies, and the new key's certificate is published beside it.
    let (count, both) = published(&world, specialist, now).await;
    assert_eq!(count, 2);
    verify(&first.access_token, &both, T0).unwrap();
    let second = world.root_on(41).await;
    verify(&second.access_token, &both, now).unwrap();
    // A verifier that pinned only the first key cannot verify a token of the second.
    assert!(matches!(
        verify(&second.access_token, &original, now),
        Err(TokenError::UnknownKey)
    ));

    // When the grace ends only the new certificate is published, and what the old key signed has
    // no key to verify under.
    let later = at(&world, ROTATE_AFTER + SUPERSEDED_KEY_GRACE + SECOND);
    let (count, current) = published(&world, specialist, later).await;
    assert_eq!(count, 1);
    let third = world.root_on(42).await;
    verify(&third.access_token, &current, later).unwrap();
    assert!(matches!(
        verify(&first.access_token, &current, T0),
        Err(TokenError::UnknownKey)
    ));
}

#[tokio::test]
async fn the_keys_are_for_the_workloads_the_catalog_names_and_for_no_one_else() {
    let world = World::start().await;
    let h = &world.harness;
    let payments = h.workload(&spiffe("finance", "payments-mcp"), pod(5));

    // The edge, the gateway, an agent and the backend a token is for all check tokens.
    for who in [&world.edge, &world.egress, &world.specialist, &payments] {
        let (count, _) = published(&world, who, T0).await;
        assert_eq!(count, 1, "{}", who.id);
    }
    // A workload the catalog does not name gets nothing.
    let (status, body) = h
        .send(&world.stranger, Method::GET, KEYS_PATH, Vec::new())
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(refusal(&body).reason, Reason::RouteForbidden);
    assert_fixed_refusal(&body);
    // The route reads and nothing else.
    let (status, body) = h
        .send(&world.specialist, Method::POST, KEYS_PATH, b"{}".to_vec())
        .await;
    assert!(status.is_client_error(), "{status}");
    assert_eq!(refusal(&body).reason, Reason::UnsupportedOperation);
}

#[tokio::test]
async fn a_replacement_the_key_manager_refuses_changes_nothing_and_is_tried_again() {
    let world = World::start().await;
    let h = &world.harness;
    let now = at(&world, ROTATE_AFTER + 60 * SECOND);

    h.keys.down.store(true, std::sync::atomic::Ordering::SeqCst);
    let error = h.endpoint.rotate_working_key_if_due().unwrap_err();
    assert!(matches!(error, RotationError::Refused(_)), "{error:?}");
    // The key in use is the one it was: it mints, and health counts down from its certificate.
    let (status, body) = mint(&world, 40).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let (status, body) = health(&world).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
    let counting: HealthBody = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        counting.working_key_valid_secs,
        12 * 60 * 60 - (ROTATE_AFTER + 60 * SECOND).as_secs()
    );
    let (count, _) = published(&world, &world.specialist, now).await;
    assert_eq!(count, 1, "a refused replacement published a certificate");

    // The Key Manager comes back, and the next try replaces the key.
    h.keys
        .down
        .store(false, std::sync::atomic::Ordering::SeqCst);
    assert_eq!(
        h.endpoint.rotate_working_key_if_due().unwrap(),
        Rotation::Rotated {
            valid_until: now.plus(12 * HOUR)
        }
    );
}

#[tokio::test]
async fn the_process_replaces_the_key_on_its_own() {
    let world = World::start().await;
    let now = at(&world, ROTATE_AFTER + 5 * SECOND);
    // The task's first turn is immediate.
    let task = tokio::spawn(rotate_working_keys(world.harness.endpoint.clone()));
    let mut count = 1;
    for _ in 0..500 {
        count = published(&world, &world.specialist, now).await.0;
        if count == 2 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    task.abort();
    assert_eq!(count, 2, "the task did not replace the key");
    let (status, body) = health(&world).await;
    assert_eq!(status, StatusCode::OK, "{}", String::from_utf8_lossy(&body));
}
