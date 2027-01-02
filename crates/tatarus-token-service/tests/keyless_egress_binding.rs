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

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use http::Method;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use support::{
    Phase1World, T0, catalog_with_self_grant, forwarded_of, issue, mint_root, name, peer_of, pod,
    scopes, service_root, spiffe,
};
use tatarus_core::{Jti, ManualClock, PodUid, ResourceUri, SpiffeId, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, SigningKey};
use tatarus_exchange_proof::{
    ExchangeRequest as ProofExchangeRequest, ReplayError, ReplayStore, sign as sign_exchange_proof,
};
use tatarus_net::{IdentitySource, WorkloadIdentity};
use tatarus_token_service::claims::verify_token_cryptography_and_profile;
use tatarus_token_service::{
    ActorChain, Confirmation, ExchangeCaller, ExchangeRequest, ForwardedProof, MintError,
    RevocationSelector, RevocationSet,
};

#[derive(Default)]
struct InMemoryNonceStore(Mutex<BTreeSet<(SpiffeId, Jti)>>);

impl ReplayStore for InMemoryNonceStore {
    fn consume(
        &self,
        actor: &SpiffeId,
        nonce: &Jti,
        _expires_at: UnixMillis,
    ) -> Result<(), ReplayError> {
        if self
            .0
            .lock()
            .unwrap()
            .insert((actor.clone(), nonce.clone()))
        {
            Ok(())
        } else {
            Err(ReplayError::AlreadyUsed)
        }
    }
}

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

#[test]
fn keyless_gateway_proof_exchange_binds_child_cnf_to_envoy_and_refuses_replay_tamper_or_revocation()
{
    let (world, mut svc, agent, processor, envoy, agent_pod, proc_pod, envoy_pod) =
        setup_two_gateways();
    let revocations = RevocationSet::new();

    let agent_spiffe = spiffe("finance", "specialist-agent");
    let agent_leaf = CertificateDer::from(agent.certificate_der().to_vec());
    let agent_pkcs8 =
        PrivatePkcs8KeyDer::from_pem_slice(agent.private_key_pem().as_bytes()).unwrap();
    let agent_signer =
        SigningKey::from_pkcs8(SignatureAlgorithm::Es256, agent_pkcs8.secret_pkcs8_der()).unwrap();

    let agent_peer = peer_of(&world.transport_ca, &agent);
    let proc_peer = peer_of(&world.transport_ca, &processor);
    let envoy_forwarded = forwarded_of(
        &world.transport_ca,
        &envoy,
        &spiffe("tatarus-system", "gateway-egress"),
        &envoy_pod,
    );
    let agent_forwarded = forwarded_of(&world.transport_ca, &agent, &agent_spiffe, &agent_pod);

    let server_issued = issue(&world.transport_ca, &world.token_svc_spiffe, None);
    let server_workload = WorkloadIdentity::from_pem(
        server_issued.cert_chain_pem().as_bytes(),
        server_issued.private_key_pem().as_bytes(),
        world.transport_ca.bundle_pem().as_bytes(),
    )
    .unwrap();
    let identity_source = IdentitySource::fixed(server_workload, Arc::new(ManualClock::new(T0)));
    let replay_store = InMemoryNonceStore::default();

    let mut ha_root_req = service_root(
        &world,
        "specialist-agent",
        &agent_pod,
        Confirmation::SvidThumbprint(*agent_peer.certificate_thumbprint()),
        "specialist-agent",
        &["a2a:invoke"],
    );
    ha_root_req.high_assurance = true;
    let ha_root = mint_root(&mut svc, &world, ha_root_req, &revocations, T0).unwrap();

    let target_uri = ResourceUri::parse("https://payments.internal/mcp").unwrap();
    let body = br#"{"jsonrpc":"2.0","id":7,"method":"tools/call"}"#.to_vec();
    let proof_req =
        ProofExchangeRequest::new(&target_uri, &Method::POST, &body, &ha_root.compact_jws).unwrap();
    let compact_proof = sign_exchange_proof(&agent_signer, &agent_leaf, &proof_req, T0).unwrap();

    let make_req = |peer, egress, compact: String, payload: Vec<u8>| ExchangeRequest {
        approval: None,
        subject_token: ha_root.compact_jws.clone(),
        caller: ExchangeCaller::GatewayForEgressWithProof {
            peer,
            egress,
            actor: agent_forwarded.clone(),
            proof: ForwardedProof {
                chain: vec![agent_leaf.clone()],
                compact_proof: compact,
                method: Method::POST,
                body: payload,
            },
        },
        target_backend: name("payments-mcp"),
        target_tool: None,
        requested_scopes: scopes(&["payments:refund"]),
        operation_binding: None,
        canonical_request: None,
    };

    // 1. Calling `exchange()` without a proof/replay store fails closed.
    let valid_req = make_req(
        proc_peer.clone(),
        envoy_forwarded.clone(),
        compact_proof.clone(),
        body.clone(),
    );
    assert_eq!(
        svc.exchange(valid_req.clone(), &world.roots, &revocations, T0)
            .unwrap_err(),
        MintError::HighAssuranceRequiresFreshPop
    );

    // 2. Modified request body (tampered payload) fails proof verification.
    let tampered_body_req = make_req(
        proc_peer.clone(),
        envoy_forwarded.clone(),
        compact_proof.clone(),
        br#"{"jsonrpc":"2.0","id":7,"method":"tools/tampered"}"#.to_vec(),
    );
    assert!(matches!(
        svc.exchange_with_proof(
            tampered_body_req,
            &world.roots,
            &revocations,
            &identity_source,
            &replay_store,
            T0,
        ),
        Err(MintError::InvalidActorProof(_))
    ));

    // 3. Modified compact proof signature fails proof verification.
    let mut tampered_compact = compact_proof.clone();
    let replacement = if tampered_compact.ends_with('A') {
        'B'
    } else {
        'A'
    };
    tampered_compact.pop();
    tampered_compact.push(replacement);
    let tampered_sig_req = make_req(
        proc_peer.clone(),
        envoy_forwarded.clone(),
        tampered_compact,
        body.clone(),
    );
    assert!(matches!(
        svc.exchange_with_proof(
            tampered_sig_req,
            &world.roots,
            &revocations,
            &identity_source,
            &replay_store,
            T0,
        ),
        Err(MintError::InvalidActorProof(_))
    ));

    // 4. Revoked processor pod or revoked Envoy pod is refused before minting.
    let mut proc_revoked = RevocationSet::new();
    proc_revoked.insert(RevocationSelector::PodInstance(proc_pod));
    assert!(matches!(
        svc.exchange_with_proof(
            valid_req.clone(),
            &world.roots,
            &proc_revoked,
            &identity_source,
            &replay_store,
            T0,
        ),
        Err(MintError::Revoked { .. })
    ));

    let mut envoy_revoked = RevocationSet::new();
    envoy_revoked.insert(RevocationSelector::PodInstance(envoy_pod));
    assert!(matches!(
        svc.exchange_with_proof(
            valid_req.clone(),
            &world.roots,
            &envoy_revoked,
            &identity_source,
            &replay_store,
            T0,
        ),
        Err(MintError::Revoked { .. })
    ));

    // 5. Unregistered egress identity is refused on the proof-bearing path.
    let unregistered_egress_req = make_req(
        proc_peer.clone(),
        agent_forwarded.clone(),
        compact_proof.clone(),
        body.clone(),
    );
    assert_eq!(
        svc.exchange_with_proof(
            unregistered_egress_req,
            &world.roots,
            &revocations,
            &identity_source,
            &replay_store,
            T0,
        )
        .unwrap_err(),
        MintError::UnregisteredEntry(agent_spiffe.as_str().to_owned())
    );

    // 6. Valid proof-bearing keyless exchange succeeds and binds child `cnf` to
    // Envoy's thumbprint (NOT the processor's) and `act` to `specialist-agent`.
    let child = svc
        .exchange_with_proof(
            valid_req.clone(),
            &world.roots,
            &revocations,
            &identity_source,
            &replay_store,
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
    assert_eq!(
        verified.claims().act.as_ref().map(ActorChain::current),
        Some(&agent_spiffe)
    );
    assert_eq!(
        verified.claims().cnf,
        Confirmation::SvidThumbprint(*envoy_forwarded.certificate_thumbprint())
    );
    assert_ne!(
        verified.claims().cnf,
        Confirmation::SvidThumbprint(*proc_peer.certificate_thumbprint())
    );

    // 7. Replaying the exact same proof is refused.
    assert!(matches!(
        svc.exchange_with_proof(
            valid_req,
            &world.roots,
            &revocations,
            &identity_source,
            &replay_store,
            T0,
        ),
        Err(MintError::InvalidActorProof(_))
    ));
}
