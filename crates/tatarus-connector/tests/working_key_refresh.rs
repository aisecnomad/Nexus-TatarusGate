//! Authenticated working-key replacement must retain unrelated trust decisions
//! and the single-spend cache across both successful and refused refreshes.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;
use common::{T0, World, backend, get_record, mcp};
use http::StatusCode;
use tatarus_crypto::SignatureAlgorithm;

#[tokio::test]
async fn rotation_accepts_new_keys_without_resetting_spent_credentials() {
    let world = World::new();
    let mut service = world.token_service();
    let connector = world.connector(&service, backend(world.clock.clone()));
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let request = get_record(1, "inv-2026-001");
    let first = world
        .bound(&mut service, &gateway, &agent, &request, None)
        .compact_jws;
    assert_eq!(
        connector
            .handle(mcp(&request, Some(&first)), &gateway)
            .await
            .status(),
        StatusCode::OK
    );
    service
        .rotate_working_key(SignatureAlgorithm::Es256, &world.km, T0)
        .unwrap();
    let next_request = get_record(2, "inv-2026-001");
    let next = world
        .bound(&mut service, &gateway, &agent, &next_request, None)
        .compact_jws;
    assert_eq!(
        connector
            .handle(mcp(&next_request, Some(&next)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    connector
        .authorizer()
        .refresh_working_certificates(
            service.published_working_certificates().to_vec(),
            &world.token_service,
            T0,
        )
        .unwrap();
    assert_eq!(
        connector
            .handle(mcp(&next_request, Some(&next)), &gateway)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        connector
            .handle(mcp(&request, Some(&first)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "refresh must not reset a spent read"
    );
    assert!(
        connector
            .authorizer()
            .refresh_working_certificates(Vec::new(), &world.token_service, T0)
            .is_err()
    );
    let third_request = get_record(3, "inv-2026-001");
    let third = world
        .bound(&mut service, &gateway, &agent, &third_request, None)
        .compact_jws;
    assert_eq!(
        connector
            .handle(mcp(&third_request, Some(&third)), &gateway)
            .await
            .status(),
        StatusCode::OK,
        "a rejected refresh retains the current valid keys"
    );
}

#[tokio::test]
async fn refresh_preserves_current_gateway_allowlist_and_decision_versions() {
    let world = World::new();
    let mut service = world.token_service();
    let connector = world.connector(&service, backend(world.clock.clone()));
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let request = get_record(1, "inv-2026-001");
    let credential = world
        .bound(&mut service, &gateway, &agent, &request, None)
        .compact_jws;
    let keys = service.published_working_certificates().to_vec();
    let mut restricted = world.trust(&service);
    restricted.forwarding_gateways.clear();
    connector.authorizer().replace_trust(restricted);
    connector
        .authorizer()
        .refresh_working_certificates(keys.clone(), &world.token_service, T0)
        .unwrap();
    assert!(connector.authorizer().forwarding_gateways().is_empty());
    assert_eq!(
        connector
            .handle(mcp(&request, Some(&credential)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    let mut advanced = world.trust(&service);
    advanced.versions.registry_version = 2;
    connector.authorizer().replace_trust(advanced);
    connector
        .authorizer()
        .refresh_working_certificates(keys, &world.token_service, T0)
        .unwrap();
    assert_eq!(
        connector
            .handle(mcp(&request, Some(&credential)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED,
        "key refresh must not roll back decision versions"
    );
}

#[test]
fn refresh_rejects_wrong_purpose_algorithm_future_certificates_and_foreign_roots() {
    use std::time::Duration;
    use tatarus_crypto::{RootKeyClass, SigningKey};
    use tatarus_trust::{CertificateRequest, WorkingKeyClass, issue_key_certificate};

    let world = World::new();
    let service = world.token_service();
    let authorizer = world.authorizer(&service);
    let signing = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let wrong_algorithm = issue_key_certificate(
        &world.km,
        RootKeyClass::Issuer,
        &world.token_service,
        CertificateRequest {
            class: WorkingKeyClass::TokenSigning,
            key: signing.public_key(),
            subject: world.token_service.clone(),
            pod_uid: None,
            issued_at: T0,
            not_before: T0,
            not_after: T0.plus(Duration::from_secs(3600)),
        },
    )
    .unwrap();
    assert!(
        authorizer
            .refresh_working_certificates(vec![wrong_algorithm.clone()], &world.token_service, T0)
            .is_err()
    );
    let mut mixed = service.published_working_certificates().to_vec();
    mixed.push(wrong_algorithm);
    assert_eq!(
        tatarus_token_api::verified_working_certificates(
            mixed,
            &world.roots,
            &world.token_service,
            T0
        )
        .unwrap()
        .len(),
        1,
        "an unusable algorithm must not poison an otherwise valid issuer key set"
    );
    let wrong_purpose = issue_key_certificate(
        &world.km,
        RootKeyClass::Freshness,
        &common::spiffe("tatarus-system", "freshness"),
        CertificateRequest {
            class: WorkingKeyClass::Freshness,
            key: signing.public_key(),
            subject: world.token_service.clone(),
            pod_uid: None,
            issued_at: T0,
            not_before: T0,
            not_after: T0.plus(Duration::from_secs(3600)),
        },
    )
    .unwrap();
    assert!(
        authorizer
            .refresh_working_certificates(vec![wrong_purpose], &world.token_service, T0)
            .is_err()
    );
    let mut future = world.token_service();
    let future_time = T0.plus(Duration::from_secs(3600));
    let not_yet_valid = future
        .rotate_working_key(SignatureAlgorithm::Es256, &world.km, future_time)
        .unwrap();
    assert!(
        authorizer
            .refresh_working_certificates(vec![not_yet_valid], &world.token_service, T0)
            .is_err()
    );
    let foreign = World::new().token_service();
    assert!(
        authorizer
            .refresh_working_certificates(
                foreign.published_working_certificates().to_vec(),
                &world.token_service,
                T0
            )
            .is_err()
    );
    assert!(
        authorizer
            .refresh_working_certificates(
                service.published_working_certificates().to_vec(),
                &world.token_service,
                T0
            )
            .is_ok()
    );
}

#[tokio::test]
async fn an_offline_key_service_cannot_postpone_gateway_removal_or_clear_replay_state() {
    let mut world = World::new();
    let mut service = world.token_service();
    let connector = world.connector(&service, backend(world.clock.clone()));
    let auth = connector.authorizer();
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let read = get_record(1, "inv-2026-001");
    let spent = world
        .bound(&mut service, &gateway, &agent, &read, None)
        .compact_jws;
    assert_eq!(
        connector
            .handle(mcp(&read, Some(&spent)), &gateway)
            .await
            .status(),
        StatusCode::OK
    );

    // Sign and verify a replacement catalog under the same roots. No fetch
    // runs between installing the new gateway set and enforcing it.
    let original = world.gateway.clone();
    world.gateway = common::spiffe("tatarus-system", "replacement");
    let restricted = tatarus_connector::TokenTrust::new(
        world.roots.clone(),
        Vec::new(),
        &world.catalog(),
        world.trust(&service).versions,
    );
    world.gateway = original;
    assert_eq!(
        auth.replace_trust_retaining_verified_keys(restricted, &world.token_service, T0),
        1
    );
    let next = get_record(2, "inv-2026-001");
    let fresh = world
        .bound(&mut service, &gateway, &agent, &next, None)
        .compact_jws;
    assert_eq!(
        connector
            .handle(mcp(&next, Some(&fresh)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    assert!(
        auth.refresh_working_certificates(Vec::new(), &world.token_service, T0)
            .is_err()
    );
    assert!(!auth.forwarding_gateways().contains(&world.gateway));

    let mut restored = world.trust(&service);
    restored.working_certificates.clear();
    assert_eq!(
        auth.replace_trust_retaining_verified_keys(restored, &world.token_service, T0),
        1
    );
    assert_eq!(
        connector
            .handle(mcp(&next, Some(&fresh)), &gateway)
            .await
            .status(),
        StatusCode::OK
    );
    assert_eq!(
        connector
            .handle(mcp(&read, Some(&spent)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn a_new_issuer_cannot_use_stale_or_file_keys_before_a_verified_refresh() {
    let old = World::new();
    let old_service = old.token_service();
    let connector = old.connector(&old_service, backend(old.clock.clone()));
    let mut world = World::new();
    // The replacement issuer advances the clock as it mints. Keep the
    // existing connector on that timeline across the key change.
    world.clock = old.clock.clone();
    let mut service = world.token_service();
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let request = get_record(3, "inv-2026-001");
    let credential = world
        .bound(&mut service, &gateway, &agent, &request, None)
        .compact_jws;
    let auth = connector.authorizer();

    // Even a valid key in the file input cannot substitute for the live
    // authority. Old keys cannot survive the change of trust roots either.
    assert_eq!(
        auth.replace_trust_retaining_verified_keys(world.trust(&service), &world.token_service, T0),
        0
    );
    assert!(
        auth.refresh_working_certificates(
            old_service.published_working_certificates().to_vec(),
            &world.token_service,
            T0
        )
        .is_err()
    );
    assert_eq!(
        connector
            .handle(mcp(&request, Some(&credential)), &gateway)
            .await
            .status(),
        StatusCode::UNAUTHORIZED
    );
    auth.refresh_working_certificates(
        service.published_working_certificates().to_vec(),
        &world.token_service,
        T0,
    )
    .unwrap();
    assert_eq!(
        connector
            .handle(mcp(&request, Some(&credential)), &gateway)
            .await
            .status(),
        StatusCode::OK
    );
}

#[tokio::test]
async fn try_replace_trust_rejects_version_rollback_and_accepts_monotonic_advance() {
    let world = World::new();
    let service = world.token_service();
    let connector = world.connector(&service, backend(world.clock.clone()));
    let auth = connector.authorizer();

    // Advance registry_version to 2 and platform policy bundle to 3.
    let mut advanced = world.trust(&service);
    advanced.versions.registry_version = 2;
    advanced
        .versions
        .policy_bundle_versions
        .insert(tatarus_core::Namespace::parse("platform").unwrap(), 3);
    auth.try_replace_trust(advanced.clone()).unwrap();

    // Equal generation reload succeeds (e.g. gateway set update within same generation).
    auth.try_replace_trust_retaining_verified_keys(advanced.clone(), &world.token_service, T0)
        .unwrap();

    // Rollback of registry_version (2 -> 1) is refused.
    let mut regressed_registry = advanced.clone();
    regressed_registry.versions.registry_version = 1;
    assert!(matches!(
        auth.try_replace_trust(regressed_registry),
        Err(tatarus_connector::TrustReloadError::DecisionVersionRegression { .. })
    ));

    // Rollback of platform policy bundle (3 -> 2) is refused.
    let mut regressed_policy = advanced;
    regressed_policy
        .versions
        .policy_bundle_versions
        .insert(tatarus_core::Namespace::parse("platform").unwrap(), 2);
    assert!(matches!(
        auth.try_replace_trust_retaining_verified_keys(regressed_policy, &world.token_service, T0),
        Err(tatarus_connector::TrustReloadError::DecisionVersionRegression { .. })
    ));

    // Same-version differing-content roots (version equivocation) must fail closed (`R2-L4`).
    let other_world = World::new();
    let other_service = other_world.token_service();
    let mut equivocating = other_world.trust(&other_service);
    equivocating.versions.registry_version = 2;
    equivocating
        .versions
        .policy_bundle_versions
        .insert(tatarus_core::Namespace::parse("platform").unwrap(), 3);
    assert!(matches!(
        auth.try_replace_trust(equivocating),
        Err(tatarus_connector::TrustReloadError::RootsEquivocation { .. })
    ));
}
