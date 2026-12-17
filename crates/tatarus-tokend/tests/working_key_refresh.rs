//! Public key refresh uses authenticated, bounded responses and verifies the
//! exact service under independent roots before replacing any verifier state.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use common::*;
use http::StatusCode;
use std::time::Duration;
use tatarus_net::ClientError;
use tatarus_token_api::{
    CallError, TokenServiceClient, WorkingKeysError, verified_working_certificates,
};
use tatarus_tokend::{ROTATE_AFTER, Rotation};
use tokio::time::Instant;

fn soon() -> Instant {
    Instant::now().checked_add(PATIENCE).unwrap()
}

#[tokio::test]
async fn authenticated_key_fetch_follows_rotation_and_filters_expired_grace() {
    let world = World::start().await;
    let h = &world.harness;
    let client = h.token_client(&world.egress);
    let first = client.keys(soon()).await.unwrap().certificates;
    let verified =
        verified_working_certificates(first.clone(), &h.roots, &h.server_id, T0).unwrap();
    assert_eq!(verified.len(), 1);
    h.clock.set(T0.plus(ROTATE_AFTER));
    assert!(matches!(
        h.endpoint.rotate_working_key_if_due().unwrap(),
        Rotation::Rotated { .. }
    ));
    let rotated = client.keys(soon()).await.unwrap().certificates;
    assert_eq!(
        verified_working_certificates(
            rotated.clone(),
            &h.roots,
            &h.server_id,
            T0.plus(ROTATE_AFTER)
        )
        .unwrap()
        .len(),
        2
    );
    let after_original_expiry = T0.plus(Duration::from_secs(13 * 3600));
    assert_eq!(
        verified_working_certificates(rotated, &h.roots, &h.server_id, after_original_expiry)
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        verified_working_certificates(first, &h.roots, &h.server_id, after_original_expiry),
        Err(WorkingKeysError::NoVerifiedKey)
    ));
    assert!(
        h.records().is_empty(),
        "key reads must not mint or append authority"
    );
}

#[tokio::test]
async fn key_fetch_never_sends_http_to_a_different_server_identity() {
    let world = World::start().await;
    let server = world
        .harness
        .scripted(Canned::json(StatusCode::OK, b"{}".to_vec()))
        .await;
    let client = TokenServiceClient::new(
        world.egress.client.clone(),
        server.address.clone(),
        spiffe("tatarus-system", "different-token-service"),
    );
    assert!(matches!(
        client.keys(soon()).await,
        Err(CallError::NotSent(ClientError::IdentityMismatch(_)))
    ));
    assert_eq!(server.requests(), 0);
}

#[tokio::test]
async fn certificate_set_bounds_identity_deduplication_and_bad_entries_are_fail_closed() {
    let world = World::start().await;
    let h = &world.harness;
    let certificates = h
        .token_client(&world.egress)
        .keys(soon())
        .await
        .unwrap()
        .certificates;
    let original = certificates.first().unwrap().clone();
    assert!(matches!(
        verified_working_certificates(Vec::new(), &h.roots, &h.server_id, T0),
        Err(WorkingKeysError::Size)
    ));
    assert!(matches!(
        verified_working_certificates(vec![original.clone(); 65], &h.roots, &h.server_id, T0),
        Err(WorkingKeysError::Size)
    ));
    assert_eq!(
        verified_working_certificates(vec![original.clone(); 64], &h.roots, &h.server_id, T0)
            .unwrap()
            .len(),
        1
    );
    assert!(matches!(
        verified_working_certificates(
            certificates,
            &h.roots,
            &spiffe("tatarus-system", "other"),
            T0
        ),
        Err(WorkingKeysError::NoVerifiedKey)
    ));
    let mut broken = original.clone();
    broken.payload.push(0);
    assert!(
        verified_working_certificates(vec![broken.clone()], &h.roots, &h.server_id, T0).is_err()
    );
    assert_eq!(
        verified_working_certificates(vec![broken, original], &h.roots, &h.server_id, T0)
            .unwrap()
            .len(),
        1
    );
}
