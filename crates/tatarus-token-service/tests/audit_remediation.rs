//! Regression tests for the security audit findings recorded against the Token Service on the
//! coordination ledger. Each test names the finding it closes and fails on the code the finding
//! was raised against.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::{
    Phase1World, T0, catalog_with_self_grant, cnf_for, edge_peer, name, pod, scopes, service_root,
    spiffe, tls_peer,
};
use tatarus_core::{OperationId, Subject, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, sha256};
use tatarus_net::PeerIdentity;
use tatarus_registry::StateIsolation;
use tatarus_token::MAX_TARGETS;
use tatarus_token_service::{
    Confirmation, ExchangeCaller, ExchangeRequest, MinimalBackendEntry, MintError, RenewalRequest,
    ResourceVerifyError, RevocationSelector, RevocationSet, RootMintRequest, TokenService,
};

fn thumbprint(peer: &PeerIdentity) -> Confirmation {
    Confirmation::SvidThumbprint(*peer.certificate_thumbprint())
}

fn exchange_to(
    token: &str,
    caller: ExchangeCaller,
    target: &str,
    scope: &[&str],
) -> ExchangeRequest {
    ExchangeRequest {
        subject_token: token.to_owned(),
        caller,
        target_backend: name(target),
        target_tool: None,
        requested_scopes: scopes(scope),
        operation_binding: None,
    }
}

fn renewal(token: &str, target: &str, caller: &PeerIdentity) -> RenewalRequest {
    RenewalRequest {
        current_token: token.to_owned(),
        target_backend: name(target),
        caller: caller.clone(),
    }
}

/// A service whose catalog lets `specialist-agent` hold a root addressed to itself.
fn service_with_self_entry(world: &Phase1World) -> TokenService {
    let mut svc = world.new_service();
    let doc = catalog_with_self_grant(world, "specialist-agent", &["a2a:invoke"]);
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();
    svc
}

/// `AG-AUD-001`: a root addressed to the agent it is bound to is exchanged only by the pod and
/// certificate it names. A forwarding gateway's word for another replica does not lift that.
#[test]
fn a_gateway_cannot_exchange_a_self_held_token_for_another_replica() {
    let world = Phase1World::new();
    let mut svc = service_with_self_entry(&world);
    let rev = RevocationSet::new();
    let agent = spiffe("finance", "specialist-agent");
    let holder = tls_peer(&world.transport_ca, &agent, &pod(17));
    let other_replica = tls_peer(&world.transport_ca, &agent, &pod(19));
    let reissued = tls_peer(&world.transport_ca, &agent, &pod(17));
    let gateway = tls_peer(
        &world.transport_ca,
        &spiffe("tatarus-system", "gateway-egress"),
        &pod(18),
    );
    let root = support::mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "specialist-agent",
            &pod(17),
            thumbprint(&holder),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &rev,
        T0,
    )
    .unwrap();
    let forwarded = |actor: &PeerIdentity| {
        exchange_to(
            &root.compact_jws,
            ExchangeCaller::Gateway {
                peer: gateway.clone(),
                actor: actor.clone(),
            },
            "payments-mcp",
            &["payments:refund"],
        )
    };

    for stranger in [&other_replica, &reissued] {
        assert_eq!(
            svc.exchange(forwarded(stranger), &world.roots, &rev, T0)
                .unwrap_err(),
            MintError::InvalidSubjectToken(ResourceVerifyError::SenderConstraintMismatch),
        );
    }
    let child = svc
        .exchange(forwarded(&holder), &world.roots, &rev, T0)
        .unwrap();
    assert_eq!(child.claims.cnf, thumbprint(&gateway));
}

/// `AG-AUD-002`, `TG-AUD-018`: renewal replaces a token. A token that was renewed is not
/// renewed again, so one token never fans out into several live successors.
#[test]
fn a_token_is_renewed_at_most_once() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let edge = edge_peer(&world);
    let root = support::mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "planner-agent",
            &pod(31),
            cnf_for(b"pod-31"),
            "ledger-mcp",
            &["ledger:read"],
        ),
        &rev,
        T0,
    )
    .unwrap();
    let later = T0.plus(Duration::from_secs(5));

    let successor = svc
        .renew(
            renewal(&root.compact_jws, "ledger-mcp", &edge),
            &world.roots,
            &rev,
            later,
        )
        .unwrap();
    assert_eq!(
        svc.renew(
            renewal(&root.compact_jws, "ledger-mcp", &edge),
            &world.roots,
            &rev,
            later,
        )
        .unwrap_err(),
        MintError::TokenAlreadyRenewed,
    );
    // The chain goes on from the successor, and a refused renewal charged nothing.
    svc.renew(
        renewal(&successor.compact_jws, "ledger-mcp", &edge),
        &world.roots,
        &rev,
        later,
    )
    .unwrap();
    assert_eq!(svc.txn_record(&root.claims.txn).unwrap().calls_minted, 3);
}

/// `TG-AUD-018`: a token minted for one operation is not renewed, so one operation has one token.
#[test]
fn an_operation_bound_token_is_not_renewed() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let mut request = service_root(
        &world,
        "planner-agent",
        &pod(32),
        cnf_for(b"pod-32"),
        "ledger-mcp",
        &["ledger:read"],
    );
    request.operation_binding = Some((
        OperationId::from_random([7; 16]),
        sha256(b"one refund request"),
    ));
    let root = support::mint_root(&mut svc, &world, request, &rev, T0).unwrap();

    assert_eq!(
        svc.renew(
            renewal(&root.compact_jws, "ledger-mcp", &edge_peer(&world)),
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap_err(),
        MintError::OperationBoundTokenNotRenewable,
    );
    assert_eq!(svc.txn_record(&root.claims.txn).unwrap().calls_minted, 1);
}

/// `AG-AUD-003`: a tree is opened with the targets its entry agent can reach, so a catalog with
/// more entries than one tree may name does not stop every root mint.
#[test]
fn a_large_catalog_does_not_stop_root_mints() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    for i in 0..80 {
        doc.backends.push(MinimalBackendEntry {
            name: name(&format!("bulk-{i}")),
            namespace: tatarus_core::Namespace::parse("bulk").unwrap(),
            spiffe_id: spiffe("bulk", &format!("bulk-{i}")),
            resource_uri: tatarus_core::ResourceUri::parse(&format!(
                "https://bulk-{i}.internal/mcp"
            ))
            .unwrap(),
            agentic: Some(false),
            supported_scopes: scopes(&["bulk:read"]),
        });
    }
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();

    support::mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "planner-agent",
            &pod(33),
            cnf_for(b"pod-33"),
            "ledger-mcp",
            &["ledger:read"],
        ),
        &RevocationSet::new(),
        T0,
    )
    .unwrap();
}

/// `AG-AUD-025`: a root mint that is refused binds no pod. A pod declared one-tree-per-pod is
/// otherwise held by a tree that was never opened, and can start no other.
#[test]
fn a_refused_root_mint_binds_no_pod() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let planner = world
        .default_catalog_doc()
        .agents
        .into_iter()
        .find(|agent| agent.name == name("planner-agent"))
        .unwrap();
    assert_eq!(planner.state_isolation, Some(StateIsolation::PerTxnPod));
    let request = service_root(
        &world,
        "planner-agent",
        &pod(34),
        cnf_for(b"pod-34"),
        "ledger-mcp",
        &["ledger:read"],
    );

    // The working key's certificate has run out, so the service cannot sign.
    let after_key_expiry = T0.plus(Duration::from_secs(12 * 3600 + 10));
    assert!(matches!(
        support::mint_root(&mut svc, &world, request.clone(), &rev, after_key_expiry),
        Err(MintError::KeyManagement(_))
    ));

    svc.rotate_working_key(SignatureAlgorithm::Es256, &world.km, after_key_expiry)
        .unwrap();
    support::mint_root(&mut svc, &world, request, &rev, after_key_expiry).unwrap();
}

/// `NTG-SWARM-008`: revoking a workload, or its tenant, stops the delegations it made. Every
/// actor in the parent's chain is checked, not only the caller.
#[test]
fn revoking_an_upstream_actor_stops_the_chain() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let none = RevocationSet::new();
    let planner = spiffe("finance", "planner-agent");
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    // planner-agent delegates to specialist-agent: the root's actor chain is the planner.
    let root = support::mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "planner-agent",
            &pod(41),
            cnf_for(b"pod-41"),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &none,
        T0,
    )
    .unwrap();
    let downstream = || {
        exchange_to(
            &root.compact_jws,
            ExchangeCaller::Direct(specialist.clone()),
            "payments-mcp",
            &["payments:refund"],
        )
    };
    let child = svc.exchange(downstream(), &world.roots, &none, T0).unwrap();

    let mut planner_revoked = RevocationSet::new();
    planner_revoked.insert(RevocationSelector::Workload(planner));
    assert_eq!(
        svc.exchange(downstream(), &world.roots, &planner_revoked, T0)
            .unwrap_err(),
        MintError::Revoked {
            kind: "spiffe_id",
            advisory: false,
        },
    );
    // The child's chain is specialist-agent acting for planner-agent; it is not renewed either.
    assert_eq!(
        svc.renew(
            renewal(&child.compact_jws, "payments-mcp", &specialist),
            &world.roots,
            &planner_revoked,
            T0,
        )
        .unwrap_err(),
        MintError::Revoked {
            kind: "spiffe_id",
            advisory: false,
        },
    );
}

/// A revoked edge initiator starts no tree, and neither does one in a revoked tenant.
#[test]
fn a_revoked_edge_initiator_mints_no_root() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let request = || {
        service_root(
            &world,
            "planner-agent",
            &pod(51),
            cnf_for(b"pod-51"),
            "ledger-mcp",
            &["ledger:read"],
        )
    };
    for (selector, kind) in [
        (
            RevocationSelector::Workload(world.edge_spiffe.clone()),
            "spiffe_id",
        ),
        (
            RevocationSelector::TenantNamespace(world.edge_spiffe.namespace().unwrap()),
            "tenant_namespace",
        ),
    ] {
        let mut rev = RevocationSet::new();
        rev.insert(selector);
        assert_eq!(
            support::mint_root(&mut svc, &world, request(), &rev, T0).unwrap_err(),
            MintError::Revoked {
                kind,
                advisory: false,
            },
        );
    }
    support::mint_root(&mut svc, &world, request(), &RevocationSet::new(), T0).unwrap();
}

/// A user's root request: `service_root` for a signed-in user whose session ends at `ends_at`.
fn user_root(
    world: &Phase1World,
    svc: &TokenService,
    pod_number: u32,
    ends_at: Option<UnixMillis>,
) -> RootMintRequest {
    let finance = tatarus_core::Namespace::parse("finance").unwrap();
    let user = svc
        .derive_user_handle(&world.km, &finance, "https://idp.example.com", "carol")
        .unwrap();
    RootMintRequest {
        sub: Subject::User(user),
        session_started_at: Some(T0),
        session_ends_at: ends_at,
        ..service_root(
            world,
            "specialist-agent",
            &pod(pod_number),
            cnf_for(b"user-root"),
            "payments-mcp",
            &["payments:refund"],
        )
    }
}

/// `NTG-SWARM-005`: a user's tree ends with the session the edge verified, not eight hours after
/// the mint. The edge states the session's end; the service no longer assumes one.
#[test]
fn a_users_tree_ends_with_the_session() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let session_end = T0.plus(Duration::from_secs(30));
    let session_end_secs = session_end.0.div_euclid(1000);

    let unstated = user_root(&world, &svc, 40, None);
    assert!(matches!(
        support::mint_root(&mut svc, &world, unstated, &rev, T0),
        Err(MintError::InvalidParameter(_))
    ));
    let ended = user_root(&world, &svc, 40, Some(T0));
    assert_eq!(
        support::mint_root(&mut svc, &world, ended, &rev, T0).unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );

    let request = user_root(&world, &svc, 40, Some(session_end));
    let root = support::mint_root(&mut svc, &world, request, &rev, T0).unwrap();
    assert_eq!(root.claims.exp, session_end_secs);

    // Inside the token's lifetime the tree renews, and the successor still ends with the session.
    let renewed = svc
        .renew(
            renewal(&root.compact_jws, "payments-mcp", &edge_peer(&world)),
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(10)),
        )
        .unwrap();
    assert_eq!(renewed.claims.exp, session_end_secs);

    // At the session's end the last token has expired with it, and nothing renews it.
    assert!(matches!(
        svc.renew(
            renewal(&renewed.compact_jws, "payments-mcp", &edge_peer(&world)),
            &world.roots,
            &rev,
            session_end,
        ),
        Err(MintError::InvalidSubjectToken(_))
    ));
}

/// `AG-AUD-025`: a root is signed only with a working key the trust roots vouch for, as an
/// exchange and a renewal already are.
#[test]
fn a_root_is_not_signed_with_a_key_the_trust_roots_do_not_vouch_for() {
    let world = Phase1World::new();
    let stranger = Phase1World::new();
    let mut svc = world.new_service();
    let request = service_root(
        &world,
        "planner-agent",
        &pod(41),
        cnf_for(b"pod-41"),
        "ledger-mcp",
        &["ledger:read"],
    );

    assert!(matches!(
        svc.mint_root(request.clone(), &stranger.roots, &RevocationSet::new(), T0),
        Err(MintError::KeyManagement(_))
    ));
    // The refusal opened no tree and bound no pod: the same request succeeds under the real roots.
    support::mint_root(&mut svc, &world, request, &RevocationSet::new(), T0).unwrap();
}

/// `AG-AUD-003`: an entry agent whose grants reach more targets than a tree can record is
/// refused by name, and no other agent's root is affected.
#[test]
fn an_entry_agent_reaching_too_many_targets_is_refused_by_name() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    let planner = name("planner-agent");
    for i in 0..MAX_TARGETS {
        let backend = name(&format!("bulk-{i}"));
        doc.backends.push(MinimalBackendEntry {
            name: backend.clone(),
            namespace: tatarus_core::Namespace::parse("bulk").unwrap(),
            spiffe_id: spiffe("bulk", &format!("bulk-{i}")),
            resource_uri: tatarus_core::ResourceUri::parse(&format!(
                "https://bulk-{i}.internal/mcp"
            ))
            .unwrap(),
            agentic: Some(false),
            supported_scopes: scopes(&["bulk:read"]),
        });
        doc.agents
            .iter_mut()
            .find(|agent| agent.name == planner)
            .unwrap()
            .allowed_targets
            .insert(backend, scopes(&["bulk:read"]));
    }
    svc.update_catalog(world.sign_and_load_catalog(&doc).1)
        .unwrap();
    let rev = RevocationSet::new();

    let over = service_root(
        &world,
        "planner-agent",
        &pod(42),
        cnf_for(b"pod-42"),
        "ledger-mcp",
        &["ledger:read"],
    );
    assert_eq!(
        support::mint_root(&mut svc, &world, over, &rev, T0).unwrap_err(),
        MintError::TooManyReachableTargets(planner)
    );
    let within = service_root(
        &world,
        "sub-specialist",
        &pod(43),
        cnf_for(b"pod-43"),
        "ledger-mcp",
        &["ledger:read"],
    );
    support::mint_root(&mut svc, &world, within, &rev, T0).unwrap();
}
