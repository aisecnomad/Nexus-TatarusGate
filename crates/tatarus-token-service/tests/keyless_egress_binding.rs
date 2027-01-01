//! Positive and adversarial security tests for keyless cross-pod egress binding
//! (`ExchangeCaller::GatewayForEgress` and `ExchangeCaller::GatewayForEgressWithProof`).
//!
//! Verifies that a distinct forwarding processor can authenticate under its own SVID and ask
//! the Token Service to bind exchanged child tokens (`cnf.x5t#S256`) to Envoy's attested
//! **public** X.509-SVID without holding Envoy's private key — while failing closed if either
//! workload is unregistered, revoked, or expired.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::{
    Phase1World, T0, catalog_with_self_grant, forwarded_of, issue, mint_root, name, peer_of, pod,
    scopes, service_root, spiffe,
};
use tatarus_core::PodUid;
use tatarus_token_service::claims::verify_token_cryptography_and_profile;
use tatarus_token_service::{
    Confirmation, ExchangeCaller, ExchangeRequest, MintError, RevocationSelector, RevocationSet,
};

fn setup_two_gateways() -> (
    Phase1World,
    tatarus_token_service::TokenService,
    tatarus_devpki::IssuedIdentity,
    tatarus_devpki::IssuedIdentity,
    tatarus_devpki::IssuedIdentity,
    PodUid,
    PodUid,
    PodUid,
) {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut doc = catalog_with_self_grant(&world, "specialist-agent", &["a2a:invoke"]);
    // Enroll BOTH the processing server and Envoy's egress client as forwarding gateways.
    doc.forwarding_gateways
        .insert(spiffe("tatarus-system", "gateway-processor"));
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();

    let agent_pod = pod(10);
    let processor_pod = pod(20);
    let envoy_pod = pod(30);

    let agent = issue(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        Some(&agent_pod),
    );
    let processor = issue(
        &world.transport_ca,
        &spiffe("tatarus-system", "gateway-processor"),
        Some(&processor_pod),
    );
    let envoy = issue(
        &world.transport_ca,
        &spiffe("tatarus-system", "gateway-egress"),
        Some(&envoy_pod),
    );

    (
        world,
        svc,
        agent,
        processor,
        envoy,
        agent_pod,
        processor_pod,
        envoy_pod,
    )
}

#[test]
fn keyless_gateway_exchange_binds_child_cnf_to_envoy_not_processor() {
    let (world, mut svc, agent, processor, envoy, agent_pod, _proc_pod, envoy_pod) =
        setup_two_gateways();
    let revocations = RevocationSet::new();

    let agent_peer = peer_of(&world.transport_ca, &agent);
    let proc_peer = peer_of(&world.transport_ca, &processor);
    let envoy_forwarded = forwarded_of(
        &world.transport_ca,
        &envoy,
        &spiffe("tatarus-system", "gateway-egress"),
        &envoy_pod,
    );
    let agent_forwarded = forwarded_of(
        &world.transport_ca,
        &agent,
        &spiffe("finance", "specialist-agent"),
        &agent_pod,
    );

    let root = mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "specialist-agent",
            &agent_pod,
            Confirmation::SvidThumbprint(*agent_peer.certificate_thumbprint()),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &revocations,
        T0,
    )
    .unwrap();

    let child = svc
        .exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws,
                caller: ExchangeCaller::GatewayForEgress {
                    peer: proc_peer.clone(),
                    egress: envoy_forwarded.clone(),
                    actor: agent_forwarded,
                },
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &world.roots,
            &revocations,
            T0,
        )
        .unwrap();

    let verified = verify_token_cryptography_and_profile(
        Some(&child.compact_jws),
        &world.issuer_uri,
        &world.token_svc_spiffe,
        svc.published_working_certificates(),
        &world.roots,
        T0,
    )
    .unwrap();

    // Token MUST bind to Envoy's public cert thumbprint, NOT the processor's.
    assert_eq!(
        verified.claims().cnf,
        Confirmation::SvidThumbprint(*envoy_forwarded.certificate_thumbprint())
    );
    assert_ne!(
        verified.claims().cnf,
        Confirmation::SvidThumbprint(*proc_peer.certificate_thumbprint())
    );
}

#[test]
fn keyless_gateway_exchange_refuses_unregistered_processor_or_unregistered_egress() {
    let (world, mut svc, agent, processor, envoy, agent_pod, _proc_pod, envoy_pod) =
        setup_two_gateways();
    let revocations = RevocationSet::new();

    let agent_peer = peer_of(&world.transport_ca, &agent);
    let proc_peer = peer_of(&world.transport_ca, &processor);
    let envoy_forwarded = forwarded_of(
        &world.transport_ca,
        &envoy,
        &spiffe("tatarus-system", "gateway-egress"),
        &envoy_pod,
    );
    let agent_forwarded = forwarded_of(
        &world.transport_ca,
        &agent,
        &spiffe("finance", "specialist-agent"),
        &agent_pod,
    );

    let root = mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "specialist-agent",
            &agent_pod,
            Confirmation::SvidThumbprint(*agent_peer.certificate_thumbprint()),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &revocations,
        T0,
    )
    .unwrap();

    // 1. Rogue connecting peer (not in forwarding_gateways) cannot request binding to Envoy.
    let rogue_pod = pod(99);
    let rogue_id = spiffe("tatarus-system", "unregistered-proc");
    let rogue = issue(&world.transport_ca, &rogue_id, Some(&rogue_pod));
    let rogue_peer = peer_of(&world.transport_ca, &rogue);
    let err = svc
        .exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::GatewayForEgress {
                    peer: rogue_peer,
                    egress: envoy_forwarded.clone(),
                    actor: agent_forwarded.clone(),
                },
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &world.roots,
            &revocations,
            T0,
        )
        .unwrap_err();
    assert_eq!(
        err,
        MintError::UnregisteredEntry(rogue_id.as_str().to_owned())
    );

    // 2. Registered processor cannot request binding to an unregistered egress workload (e.g., an agent).
    let err = svc
        .exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws,
                caller: ExchangeCaller::GatewayForEgress {
                    peer: proc_peer,
                    egress: agent_forwarded.clone(),
                    actor: agent_forwarded,
                },
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &world.roots,
            &revocations,
            T0,
        )
        .unwrap_err();
    assert_eq!(
        err,
        MintError::UnregisteredEntry(spiffe("finance", "specialist-agent").as_str().to_owned())
    );
}

#[test]
fn keyless_gateway_exchange_refuses_revoked_processor_revoked_egress_or_expired_egress() {
    let (world, mut svc, agent, processor, envoy, agent_pod, proc_pod, envoy_pod) =
        setup_two_gateways();
    let revocations = RevocationSet::new();

    let agent_peer = peer_of(&world.transport_ca, &agent);
    let proc_peer = peer_of(&world.transport_ca, &processor);
    let envoy_forwarded = forwarded_of(
        &world.transport_ca,
        &envoy,
        &spiffe("tatarus-system", "gateway-egress"),
        &envoy_pod,
    );
    let agent_forwarded = forwarded_of(
        &world.transport_ca,
        &agent,
        &spiffe("finance", "specialist-agent"),
        &agent_pod,
    );

    let root = mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "specialist-agent",
            &agent_pod,
            Confirmation::SvidThumbprint(*agent_peer.certificate_thumbprint()),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &revocations,
        T0,
    )
    .unwrap();

    // 1. Revoking the processor pod refuses exchange even though Envoy is healthy.
    let mut proc_revoked = RevocationSet::new();
    proc_revoked.insert(RevocationSelector::PodInstance(proc_pod));
    let err = svc
        .exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::GatewayForEgress {
                    peer: proc_peer.clone(),
                    egress: envoy_forwarded.clone(),
                    actor: agent_forwarded.clone(),
                },
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &world.roots,
            &proc_revoked,
            T0,
        )
        .unwrap_err();
    assert!(
        matches!(err, MintError::Revoked { .. }),
        "expected MintError::Revoked for revoked processor pod"
    );

    // 2. Revoking Envoy's pod refuses exchange even though processor is healthy.
    let mut envoy_revoked = RevocationSet::new();
    envoy_revoked.insert(RevocationSelector::PodInstance(envoy_pod.clone()));
    let err = svc
        .exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws.clone(),
                caller: ExchangeCaller::GatewayForEgress {
                    peer: proc_peer.clone(),
                    egress: envoy_forwarded,
                    actor: agent_forwarded.clone(),
                },
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &world.roots,
            &envoy_revoked,
            T0,
        )
        .unwrap_err();
    assert!(
        matches!(err, MintError::Revoked { .. }),
        "expected MintError::Revoked for revoked envoy pod"
    );

    // 3. An expired Envoy public certificate is refused.
    let short_envoy = world
        .transport_ca
        .issue_workload(
            &spiffe("tatarus-system", "gateway-egress"),
            Some(&envoy_pod),
            Duration::from_secs(10),
            T0,
        )
        .unwrap();
    let short_envoy_forwarded = forwarded_of(
        &world.transport_ca,
        &short_envoy,
        &spiffe("tatarus-system", "gateway-egress"),
        &envoy_pod,
    );
    let err = svc
        .exchange(
            ExchangeRequest {
                approval: None,
                subject_token: root.compact_jws,
                caller: ExchangeCaller::GatewayForEgress {
                    peer: proc_peer,
                    egress: short_envoy_forwarded,
                    actor: agent_forwarded,
                },
                target_backend: name("payments-mcp"),
                target_tool: None,
                requested_scopes: scopes(&["payments:refund"]),
                operation_binding: None,
                canonical_request: None,
            },
            &world.roots,
            &RevocationSet::new(),
            T0.plus(Duration::from_secs(11)),
        )
        .unwrap_err();
    assert_eq!(
        err,
        MintError::InvalidParameter("peer certificate is outside its validity period")
    );
}
