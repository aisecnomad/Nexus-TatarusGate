//! End-to-end mTLS tests for keyless cross-pod egress binding against `tatarus-tokend`.
//!
//! Proves that a processing server authenticating with its OWN SVID (without Envoy's private
//! key) can exchange a token bound (`cnf.x5t#S256`) to Envoy's attested public certificate
//! chain, and that rogue CAs, unregistered egress identities, missing actors, and mismatched
//! pod UIDs are refused fail-closed.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::time::Duration;

use http::StatusCode;
use tatarus_core::{ResourceUri, TrustDomain};
use tatarus_crypto::b64_encode;
use tatarus_devpki::DevCa;
use tatarus_token_service::Confirmation;
use tatarus_token_service::claims::verify_token_cryptography_and_profile;
use tatarus_tokend::AdmissionLimits;
use tatarus_tokend::wire::{ActorBody, EXCHANGE_PATH, EgressBody, ROOT_PATH, TokenResponse};

use common::*;

async fn start_two_gateway_harness() -> (Harness, Workload, Workload, Workload, Workload) {
    let mut catalog = catalog_doc();
    catalog
        .forwarding_gateways
        .insert(spiffe("tatarus-system", "gateway-processor"));
    let harness =
        Harness::with_catalog(Duration::from_secs(5), AdmissionLimits::default(), catalog).await;

    let edge = harness.workload(&spiffe("tatarus-system", "gateway-edge"), pod(1));
    let specialist = harness.workload(&spiffe("finance", "specialist-agent"), pod(2));
    let processor = harness.workload(&spiffe("tatarus-system", "gateway-processor"), pod(3));
    let envoy = harness.workload(&spiffe("tatarus-system", "gateway-egress"), pod(4));
    (harness, edge, specialist, processor, envoy)
}

async fn mint_specialist_root(
    harness: &Harness,
    edge: &Workload,
    specialist: &Workload,
) -> TokenResponse {
    let mut body = root_body(specialist.thumbprint, 2);
    body.entry_agent = name("specialist-agent");
    body.audience = name("specialist-agent");
    let (status, bytes) = harness.post(edge, ROOT_PATH, &body).await;
    assert_eq!(status, StatusCode::OK, "root mint failed: {bytes:?}");
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn processor_exchanges_token_bound_to_envoy_public_cert_without_envoy_private_key() {
    let (harness, edge, specialist, processor, envoy) = start_two_gateway_harness().await;
    let root = mint_specialist_root(&harness, &edge, &specialist).await;

    let mut req = exchange_body(
        root.access_token,
        Some(ActorBody {
            spiffe_id: specialist.id.clone(),
            pod_uid: specialist.pod.clone(),
            certificate_chain: vec![b64_encode(&specialist.leaf_der)],
            proof: None,
        }),
    );
    req.egress = Some(EgressBody {
        spiffe_id: envoy.id.clone(),
        pod_uid: envoy.pod.clone(),
        certificate_chain: vec![b64_encode(&envoy.leaf_der)],
    });

    // Processor connects using its OWN mTLS identity — it never presents Envoy's private key.
    let (status, bytes) = harness.post(&processor, EXCHANGE_PATH, &req).await;
    assert_eq!(status, StatusCode::OK, "keyless exchange failed: {bytes:?}");
    let exchanged: TokenResponse = serde_json::from_slice(&bytes).unwrap();

    // Fetch live working keys from the endpoint and verify the minted child token's cnf.
    let keys = harness
        .token_client(&processor)
        .keys(tokio::time::Instant::now() + Duration::from_secs(5))
        .await
        .unwrap();
    let verified = verify_token_cryptography_and_profile(
        Some(&exchanged.access_token),
        &ResourceUri::parse("https://tokens.tatarus.internal").unwrap(),
        &harness.server_id,
        &keys.certificates,
        &harness.roots,
        T0,
    )
    .unwrap();

    assert_eq!(
        verified.claims().cnf,
        Confirmation::SvidThumbprint(envoy.thumbprint)
    );
    assert_ne!(
        verified.claims().cnf,
        Confirmation::SvidThumbprint(processor.thumbprint)
    );
}

#[tokio::test]
async fn keyless_egress_refuses_missing_actor_rogue_ca_and_unregistered_egress() {
    let (harness, edge, specialist, processor, envoy) = start_two_gateway_harness().await;
    let root = mint_specialist_root(&harness, &edge, &specialist).await;

    // 1. `egress` without `actor` MUST be refused (400 Bad Request).
    let mut no_actor = exchange_body(root.access_token.clone(), None);
    no_actor.egress = Some(EgressBody {
        spiffe_id: envoy.id.clone(),
        pod_uid: envoy.pod.clone(),
        certificate_chain: vec![b64_encode(&envoy.leaf_der)],
    });
    let (status, _) = harness.post(&processor, EXCHANGE_PATH, &no_actor).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // 2. Forged `egress` chain from a rogue CA with matching SPIFFE ID MUST be refused.
    let rogue_ca = DevCa::generate(&TrustDomain::parse(DOMAIN).unwrap()).unwrap();
    let forged = rogue_ca
        .issue_workload(&envoy.id, Some(&envoy.pod), SVID_LIFETIME, T0)
        .unwrap();
    let mut rogue_req = exchange_body(
        root.access_token.clone(),
        Some(ActorBody {
            spiffe_id: specialist.id.clone(),
            pod_uid: specialist.pod.clone(),
            certificate_chain: vec![b64_encode(&specialist.leaf_der)],
            proof: None,
        }),
    );
    rogue_req.egress = Some(EgressBody {
        spiffe_id: envoy.id.clone(),
        pod_uid: envoy.pod.clone(),
        certificate_chain: vec![b64_encode(forged.certificate_der())],
    });
    let (status, _) = harness.post(&processor, EXCHANGE_PATH, &rogue_req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    // 3. Valid CA-signed cert of an unregistered workload (e.g. specialist) as `egress` MUST be refused.
    let mut unreg_req = exchange_body(
        root.access_token.clone(),
        Some(ActorBody {
            spiffe_id: specialist.id.clone(),
            pod_uid: specialist.pod.clone(),
            certificate_chain: vec![b64_encode(&specialist.leaf_der)],
            proof: None,
        }),
    );
    unreg_req.egress = Some(EgressBody {
        spiffe_id: specialist.id.clone(),
        pod_uid: specialist.pod.clone(),
        certificate_chain: vec![b64_encode(&specialist.leaf_der)],
    });
    let (status, _) = harness.post(&processor, EXCHANGE_PATH, &unreg_req).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // 4. Mismatched `pod_uid` in `egress` body vs certificate SAN MUST be refused.
    let mut bad_pod_req = exchange_body(
        root.access_token,
        Some(ActorBody {
            spiffe_id: specialist.id.clone(),
            pod_uid: specialist.pod.clone(),
            certificate_chain: vec![b64_encode(&specialist.leaf_der)],
            proof: None,
        }),
    );
    bad_pod_req.egress = Some(EgressBody {
        spiffe_id: envoy.id.clone(),
        pod_uid: pod(999),
        certificate_chain: vec![b64_encode(&envoy.leaf_der)],
    });
    let (status, _) = harness.post(&processor, EXCHANGE_PATH, &bad_pod_req).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
