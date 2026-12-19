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

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use support::wal::{attested_intent, engine, intent};
use support::{
    Phase1World, T0, catalog_with_self_grant, cnf_for, edge_peer, forwarded_actor, name, pod,
    scopes, service_root, spiffe, tls_peer,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{ResourceUri, Subject, ToolName, UnixMillis};
use tatarus_crypto::{SignatureAlgorithm, Signer, sha256};
use tatarus_net::{ForwardedActor, PeerIdentity};
use tatarus_registry::StateIsolation;
use tatarus_token::{MAX_PINNED_KEYS, MAX_TARGETS};
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    CatalogError, Confirmation, ExchangeCaller, ExchangeRequest, MinimalBackendEntry,
    MinimalEntryCatalogDoc, MintError, RenewalRequest, ResourceVerifyError, RevocationSelector,
    RevocationSet, RootMintRequest, SUPERSEDED_KEY_GRACE, SignedEntryCatalog, TokenService,
    sign_minimal_entry_catalog,
};
use tatarus_trust::{payload_type, sign_statement};
use tatarus_wal::statement::DispatchIntent;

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
        canonical_request: None,
        approval: None,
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
    // The agent as a gateway forwards it: three certificates for one identity, which differ in
    // the pod they are for or in the certificate itself.
    let holder = forwarded_actor(&world.transport_ca, &agent, &pod(17));
    let other_replica = forwarded_actor(&world.transport_ca, &agent, &pod(19));
    let reissued = forwarded_actor(&world.transport_ca, &agent, &pod(17));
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
            Confirmation::SvidThumbprint(*holder.certificate_thumbprint()),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &rev,
        T0,
    )
    .unwrap();
    let forwarded = |actor: &ForwardedActor| {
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
/// Such a token comes only from an exchange held to the call's dispatch intent.
#[test]
fn an_operation_bound_token_is_not_renewed() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(33),
    );
    let root = support::mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "planner-agent",
            &pod(32),
            cnf_for(b"pod-32"),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &rev,
        T0,
    )
    .unwrap();

    let refund = DispatchIntent {
        txn: root.claims.txn.clone(),
        sub: root.claims.sub.clone(),
        actor: specialist.spiffe_id().clone(),
        target: ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        request_digest: sha256(b"one refund request"),
        ..intent(&engine(), 7, T0)
    };
    let operation = (refund.operation_id.clone(), refund.request_digest);
    let tool = refund.tool.clone();
    svc.register_durable_intent(&attested_intent(&world, refund), T0)
        .unwrap();
    let bound = svc
        .exchange(
            ExchangeRequest {
                target_tool: Some(tool),
                operation_binding: Some(operation),
                approval: None,
                ..exchange_to(
                    &root.compact_jws,
                    ExchangeCaller::Direct(specialist.clone()),
                    "payments-mcp",
                    &["payments:refund"],
                )
            },
            &world.roots,
            &rev,
            T0,
        )
        .unwrap();

    assert_eq!(
        svc.renew(
            renewal(&bound.compact_jws, "payments-mcp", &specialist),
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap_err(),
        MintError::OperationBoundTokenNotRenewable,
    );
    assert_eq!(svc.txn_record(&root.claims.txn).unwrap().calls_minted, 2);
    // That it is the operation's one token is pinned where the intent is
    // (`one_token_is_minted_for_an_operation`).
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
            cumulative_limits: BTreeMap::new(),
            high_impact_tools: BTreeSet::new(),
            read_only_tools: BTreeMap::new(),
            destructive_scopes: std::collections::BTreeSet::new(),
            external_sink: false,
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
            cumulative_limits: BTreeMap::new(),
            high_impact_tools: BTreeSet::new(),
            read_only_tools: BTreeMap::new(),
            destructive_scopes: std::collections::BTreeSet::new(),
            external_sink: false,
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

/// `CC-SWARM-011`: a token names a backend, not a tool, so while one tool of a backend is
/// revoked a request that names no tool is refused. Naming another tool, or another backend,
/// still succeeds.
#[test]
fn a_revoked_tool_is_not_reached_by_naming_no_tool() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let tool = |text: &str| ToolName::parse(text).unwrap();
    let mut rev = RevocationSet::new();
    rev.insert(RevocationSelector::Tool {
        backend: name("ledger-mcp"),
        tool: tool("export_ledger"),
    });
    let ledger_root = |pod_number: u32, target_tool: Option<ToolName>| RootMintRequest {
        target_tool,
        ..service_root(
            &world,
            "sub-specialist",
            &pod(pod_number),
            cnf_for(b"tool-root"),
            "ledger-mcp",
            &["ledger:read"],
        )
    };
    let refused = MintError::Revoked {
        kind: "tool",
        advisory: false,
    };

    let named = ledger_root(60, Some(tool("export_ledger")));
    assert_eq!(
        support::mint_root(&mut svc, &world, named, &rev, T0).unwrap_err(),
        refused
    );
    let unnamed = ledger_root(60, None);
    assert_eq!(
        support::mint_root(&mut svc, &world, unnamed, &rev, T0).unwrap_err(),
        refused
    );

    let other_tool = ledger_root(60, Some(tool("read_balance")));
    support::mint_root(&mut svc, &world, other_tool, &rev, T0).unwrap();
    let other_backend = service_root(
        &world,
        "specialist-agent",
        &pod(61),
        cnf_for(b"pod-61"),
        "payments-mcp",
        &["payments:refund"],
    );
    support::mint_root(&mut svc, &world, other_backend, &rev, T0).unwrap();
}

/// `CC-SWARM-012`: a superseded working key verifies only until the tokens it signed have
/// expired, and can be retired at once when it is suspect.
#[test]
fn a_superseded_working_key_is_retired() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let root = |svc: &mut TokenService, pod_number: u32, now| {
        let request = service_root(
            &world,
            "sub-specialist",
            &pod(pod_number),
            cnf_for(b"key-root"),
            "ledger-mcp",
            &["ledger:read"],
        );
        support::mint_root(svc, &world, request, &rev, now).unwrap()
    };
    let renew_at = |svc: &mut TokenService, token: &str, now| {
        svc.renew(
            renewal(token, "ledger-mcp", &edge_peer(&world)),
            &world.roots,
            &rev,
            now,
        )
    };
    let rotated_at = T0.plus(Duration::from_secs(1));

    // In its grace, a superseded key still verifies the tokens it signed.
    let in_flight = root(&mut svc, 70, T0);
    svc.rotate_working_key(SignatureAlgorithm::Es256, &world.km, rotated_at)
        .unwrap();
    assert_eq!(svc.published_working_certificates().len(), 2);
    renew_at(&mut svc, &in_flight.compact_jws, rotated_at).unwrap();

    // Retired, it verifies nothing.
    let suspect = root(&mut svc, 71, rotated_at);
    svc.rotate_working_key(SignatureAlgorithm::Es256, &world.km, rotated_at)
        .unwrap();
    svc.retire_superseded_working_keys();
    assert_eq!(
        svc.published_working_certificates(),
        std::slice::from_ref(svc.active_working_certificate())
    );
    assert!(matches!(
        renew_at(&mut svc, &suspect.compact_jws, rotated_at),
        Err(MintError::InvalidSubjectToken(_))
    ));

    // Left alone, a superseded certificate stops being published when its grace ends.
    svc.rotate_working_key(SignatureAlgorithm::Es256, &world.km, rotated_at)
        .unwrap();
    assert_eq!(svc.published_working_certificates().len(), 2);
    svc.prune_working_certificates(rotated_at.plus(SUPERSEDED_KEY_GRACE));
    assert_eq!(svc.published_working_certificates().len(), 1);
}

/// `CC-SWARM-012`: rotating faster than superseded keys retire is refused at the rotation.
/// Verification is never handed more keys than it pins, so it keeps working.
#[test]
fn rapid_rotation_is_refused_before_it_stops_verification() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let mut rotations = 0_usize;
    while svc
        .rotate_working_key(SignatureAlgorithm::Es256, &world.km, T0)
        .is_ok()
    {
        rotations = rotations.checked_add(1).unwrap();
        assert!(rotations < 1_000, "rotation is never refused");
    }
    assert_eq!(svc.published_working_certificates().len(), MAX_PINNED_KEYS);

    let request = service_root(
        &world,
        "sub-specialist",
        &pod(72),
        cnf_for(b"pod-72"),
        "ledger-mcp",
        &["ledger:read"],
    );
    let root = support::mint_root(&mut svc, &world, request, &rev, T0).unwrap();
    svc.renew(
        renewal(&root.compact_jws, "ledger-mcp", &edge_peer(&world)),
        &world.roots,
        &rev,
        T0.plus(Duration::from_secs(1)),
    )
    .unwrap();

    // Once the grace has passed, rotation is possible again.
    svc.rotate_working_key(
        SignatureAlgorithm::Es256,
        &world.km,
        T0.plus(SUPERSEDED_KEY_GRACE),
    )
    .unwrap();
    assert_eq!(svc.published_working_certificates().len(), 2);
}

/// `CC-SWARM-029`: an entry that declares a namespace other than its workload identity's is not
/// admitted, so a tenant revocation cannot miss a workload through a mislabelled entry.
#[test]
fn an_entry_declaring_another_namespace_is_not_admitted() {
    let world = Phase1World::new();
    let billing = tatarus_core::Namespace::parse("billing").unwrap();

    let mut mislabelled_backend = world.default_catalog_doc();
    let backend = mislabelled_backend
        .backends
        .iter_mut()
        .find(|entry| entry.name == name("payments-mcp"))
        .unwrap();
    backend.namespace = billing.clone();
    assert!(matches!(
        world.try_load_catalog(&mislabelled_backend),
        Err(CatalogError::NamespaceMismatch(entry)) if entry == name("payments-mcp")
    ));

    let mut mislabelled_agent = world.default_catalog_doc();
    let agent = mislabelled_agent
        .agents
        .iter_mut()
        .find(|entry| entry.name == name("specialist-agent"))
        .unwrap();
    agent.namespace = billing;
    assert!(matches!(
        world.try_load_catalog(&mislabelled_agent),
        Err(CatalogError::NamespaceMismatch(entry)) if entry == name("specialist-agent")
    ));
}

/// `CCA-026`: one workload is not both an edge initiator and a forwarding gateway. The first
/// starts trees and the second vouches for the actor of an exchange; one identity with both
/// could open a tree and then speak for any agent in it.
#[test]
fn a_workload_is_not_both_an_edge_initiator_and_a_forwarding_gateway() {
    let world = Phase1World::new();
    let mut doc = world.default_catalog_doc();
    doc.forwarding_gateways.insert(world.edge_spiffe.clone());
    assert!(matches!(
        world.try_load_catalog(&doc),
        Err(CatalogError::DuplicateWorkloadIdentity(id)) if id == world.edge_spiffe
    ));
}

/// `CCA-026`: the entry file carries each agent's grants and its state isolation, which two
/// reviewers sign (Architecture specification, "Roots and state isolation"). A caller cannot ask
/// for fewer: one reviewer's signature does not load, whatever minimum is passed.
#[test]
fn an_entry_file_signed_by_one_reviewer_is_not_loaded() {
    let world = Phase1World::new();
    let doc = world.default_catalog_doc();
    let payload = tatarus_canon::canonical_bytes_of(&doc).unwrap();
    let one: [&dyn tatarus_crypto::Signer; 1] = [&world.reviewer_a_key];
    let envelope =
        tatarus_trust::sign_statement(tatarus_trust::payload_type::REGISTRY, &payload, &one)
            .unwrap();
    let bytes = tatarus_canon::canonical_bytes_of(&envelope).unwrap();

    for asked in [0, 1, 2] {
        assert!(
            matches!(
                SignedEntryCatalog::load_from_bytes(&bytes, &world.roots, asked, T0),
                Err(CatalogError::SignatureVerification(
                    tatarus_trust::StatementError::InsufficientSigners {
                        required: 2,
                        found: 1
                    }
                ))
            ),
            "a minimum of {asked} was asked for"
        );
    }
    // The signing helper verifies what it signs, so it does not emit such a file either.
    assert!(sign_minimal_entry_catalog(&doc, &world.roots, &one, 1, T0).is_err());

    // Two reviewers load, and the catalog says how many signed. A caller may ask for more.
    let (bytes, loaded) = world.sign_and_load_catalog(&doc);
    assert_eq!(loaded.reviewers(), 2);
    assert!(matches!(
        SignedEntryCatalog::load_from_bytes(&bytes, &world.roots, 3, T0),
        Err(CatalogError::SignatureVerification(
            tatarus_trust::StatementError::InsufficientSigners {
                required: 3,
                found: 2
            }
        ))
    ));
}

/// `F118-3`: a grant toward an agent names only scopes that agent accepts, as a grant toward a
/// backend names only scopes the backend supports. Before, any scope name could be granted
/// toward an agent, and it then set the ceiling of every tree that reached it.
#[test]
fn a_grant_toward_an_agent_names_only_scopes_the_agent_accepts() {
    let world = Phase1World::new();

    // The planner is granted a payment scope at the specialist, which accepts delegation only.
    let mut widened = world.default_catalog_doc();
    let planner = widened
        .agents
        .iter_mut()
        .find(|entry| entry.name == name("planner-agent"))
        .unwrap();
    planner
        .allowed_targets
        .get_mut(&name("specialist-agent"))
        .unwrap()
        .extend(scopes(&["payments:refund"]));
    assert!(matches!(
        world.try_load_catalog(&widened),
        Err(CatalogError::InvalidGrantTarget { agent, backend })
            if agent == name("planner-agent") && backend == name("specialist-agent")
    ));

    // An agent that declares no scope accepts none.
    let mut undeclared = world.default_catalog_doc();
    undeclared
        .agents
        .iter_mut()
        .find(|entry| entry.name == name("specialist-agent"))
        .unwrap()
        .supported_scopes
        .clear();
    assert!(matches!(
        world.try_load_catalog(&undeclared),
        Err(CatalogError::InvalidGrantTarget { agent, backend })
            if agent == name("planner-agent") && backend == name("specialist-agent")
    ));

    // The file as shipped declares what each called agent accepts, and loads.
    assert!(world.try_load_catalog(&world.default_catalog_doc()).is_ok());
}

/// `F118-3`: a candidate agent is held to the rules the file's own entries are: its namespace
/// is its identity's, and its grants name registered targets and scopes they accept.
#[test]
fn a_candidate_agent_is_held_to_the_rules_of_the_file() {
    let world = Phase1World::new();
    let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
    let candidate = || tatarus_token_service::MinimalAgentEntry {
        name: name("reporting-agent"),
        namespace: tatarus_core::Namespace::parse("finance").unwrap(),
        spiffe_id: spiffe("finance", "reporting-agent"),
        resource_uri: None,
        image_digest: sha256(b"reporting-image-v1"),
        state_isolation: Some(StateIsolation::PerTxnPod),
        max_hops: Some(1),
        supported_scopes: scopes(&[]),
        allowed_targets: [(name("ledger-mcp"), scopes(&["ledger:read"]))].into(),
    };
    assert_eq!(catalog.check_agent_admission(&candidate()), Ok(()));

    let mut mislabelled = candidate();
    mislabelled.namespace = tatarus_core::Namespace::parse("billing").unwrap();
    assert_eq!(
        catalog.check_agent_admission(&mislabelled),
        Err(CatalogError::NamespaceMismatch(name("reporting-agent")))
    );

    let grant_refused = |target: &str, scope: &str| {
        let mut entry = candidate();
        entry.allowed_targets = [(name(target), scopes(&[scope]))].into();
        assert_eq!(
            catalog.check_agent_admission(&entry),
            Err(CatalogError::InvalidGrantTarget {
                agent: name("reporting-agent"),
                backend: name(target),
            }),
            "{scope} at {target}"
        );
    };
    // A backend that is not registered, a scope a backend does not support, a scope an agent
    // does not accept, and the candidate itself, which has no audience and accepts no scope.
    grant_refused("unknown-mcp", "ledger:read");
    grant_refused("ledger-mcp", "payments:refund");
    grant_refused("specialist-agent", "payments:refund");
    grant_refused("reporting-agent", "a2a:invoke");

    // A candidate that can be called may grant toward itself the scopes it accepts, as the
    // same entry may in a signed file, and no others.
    let callable = |granted: &str| {
        let mut entry = candidate();
        entry.resource_uri = Some(ResourceUri::parse("https://reporting.internal/a2a").unwrap());
        entry.supported_scopes = scopes(&["a2a:invoke"]);
        entry.allowed_targets = [(name("reporting-agent"), scopes(&[granted]))].into();
        entry
    };
    assert_eq!(
        catalog.check_agent_admission(&callable("a2a:invoke")),
        Ok(())
    );
    let mut in_a_file = world.default_catalog_doc();
    in_a_file.agents.push(callable("a2a:invoke"));
    assert!(world.try_load_catalog(&in_a_file).is_ok());
    let refused_at_itself = Err(CatalogError::InvalidGrantTarget {
        agent: name("reporting-agent"),
        backend: name("reporting-agent"),
    });
    assert_eq!(
        catalog.check_agent_admission(&callable("ledger:read")),
        refused_at_itself
    );
    // Accepting the scope is not enough: with no audience the candidate cannot be called.
    let mut no_audience = callable("a2a:invoke");
    no_audience.resource_uri = None;
    assert_eq!(
        catalog.check_agent_admission(&no_audience),
        refused_at_itself
    );
}

/// `F118-3`: the file's schema changed when agents began to declare the scopes they accept. A
/// file of the schema before it is not loaded: its grants toward agents were never held to a
/// declared scope.
#[test]
fn an_entry_file_of_the_schema_before_declared_agent_scopes_is_not_loaded() {
    let world = Phase1World::new();
    let mut earlier = world.default_catalog_doc();
    earlier.schema = "tatarusgate/minimal-entry-catalog/v1".to_owned();
    // This crate does not sign one.
    assert_eq!(
        world.try_load_catalog(&earlier).err(),
        Some(CatalogError::InvalidHeader)
    );

    // One that two reviewers signed before the schema changed is not loaded either. The
    // envelope is made as theirs was, without this crate's check of what it signs. The same
    // file under today's schema is loaded, so the refusal is for the schema.
    let signed = |doc: &MinimalEntryCatalogDoc| {
        let signers: [&dyn Signer; 2] = [&world.reviewer_a_key, &world.reviewer_b_key];
        let payload = canonical_bytes_of(doc).unwrap();
        let envelope = sign_statement(payload_type::REGISTRY, &payload, &signers).unwrap();
        canonical_bytes_of(&envelope).unwrap()
    };
    let load = |bytes: &[u8]| SignedEntryCatalog::load_from_bytes(bytes, &world.roots, 2, T0);
    assert_eq!(
        load(&signed(&earlier)).err(),
        Some(CatalogError::InvalidHeader)
    );
    assert!(load(&signed(&world.default_catalog_doc())).is_ok());
    assert_eq!(MINIMAL_ENTRY_SCHEMA, "tatarusgate/minimal-entry-catalog/v2");
}

/// `F118-6`: the store holds the trees that are live, not every tree there has been. A tree that
/// has ended goes with the lineage records of its tokens when the next tree is opened, and a
/// token of a tree that was dropped mints nothing.
#[test]
fn an_ended_tree_is_dropped_with_the_lineage_records_of_its_tokens() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();
    let edge = edge_peer(&world);
    let open = |svc: &mut TokenService, n: u32, tag: &[u8], now: UnixMillis| {
        support::mint_root(
            svc,
            &world,
            service_root(
                &world,
                "planner-agent",
                &pod(n),
                cnf_for(tag),
                "ledger-mcp",
                &["ledger:read"],
            ),
            &rev,
            now,
        )
        .unwrap()
    };

    // One tree with a root and a renewal: two lineage records.
    let first = open(&mut svc, 61, b"pod-61", T0);
    let renewed = svc
        .renew(
            renewal(&first.compact_jws, "ledger-mcp", &edge),
            &world.roots,
            &rev,
            T0.plus(Duration::from_secs(5)),
        )
        .unwrap();
    let ends_at = svc.txn_record(&first.claims.txn).unwrap().expires_at;
    let held = svc.store_size();
    assert_eq!((held.trees, held.lineages), (1, 2));

    // A second tree, opened a millisecond before the first ends, drops nothing.
    let just_before = ends_at.minus(Duration::from_millis(1));
    let second = open(&mut svc, 62, b"pod-62", just_before);
    let held = svc.store_size();
    assert_eq!((held.trees, held.lineages), (2, 3));

    // The first tree has ended. Nothing is dropped behind a caller's back, and a scheduler may
    // ask; the tree that is live stays, with its record.
    assert_eq!(svc.drop_ended_trees(just_before), 0);
    assert_eq!(svc.drop_ended_trees(ends_at), 1);
    assert_eq!(svc.drop_ended_trees(ends_at), 0);
    let held = svc.store_size();
    assert_eq!((held.trees, held.lineages), (1, 1));
    assert!(svc.txn_record(&first.claims.txn).is_none());
    assert!(svc.txn_record(&second.claims.txn).is_some());

    // No token outlives its tree, so a token of a dropped tree is refused for its expiry
    // before the store is asked. Under a clock that ran back the token verifies again, and
    // then it is the store that refuses it: its tree is gone, and nothing is minted.
    let ran_back = T0.plus(Duration::from_secs(10));
    assert_eq!(
        svc.renew(
            renewal(&renewed.compact_jws, "ledger-mcp", &edge),
            &world.roots,
            &rev,
            ran_back,
        )
        .unwrap_err(),
        MintError::TreeExpiredOrExhausted
    );
    let held = svc.store_size();
    assert_eq!((held.trees, held.lineages), (1, 1));

    // Opening a tree makes the room itself.
    let after_second = svc
        .txn_record(&second.claims.txn)
        .unwrap()
        .expires_at
        .plus(Duration::from_secs(1));
    let third = open(&mut svc, 63, b"pod-63", after_second);
    let held = svc.store_size();
    assert_eq!((held.trees, held.lineages), (1, 1));
    assert!(svc.txn_record(&third.claims.txn).is_some());

    // A pod's binding is not dropped with its tree: a pod that held one tree's state does not
    // serve another.
    assert_eq!(held.pod_bindings, 3);
}

#[test]
fn refused_exchange_and_renewal_do_not_bind_pod() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let rev = RevocationSet::new();

    // Open a legitimate root on planner pod 70.
    let root = support::mint_root(
        &mut svc,
        &world,
        service_root(
            &world,
            "planner-agent",
            &pod(70),
            cnf_for(b"pod-70"),
            "ledger-mcp",
            &["ledger:read"],
        ),
        &rev,
        T0,
    )
    .unwrap();
    assert_eq!(svc.store_size().pod_bindings, 1);

    // 1. A refused exchange from an unbound PerTxnPod planner pod (pod 71) asking for an
    // unauthorized scope must NOT bind pod 71.
    let planner_71 = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "planner-agent"),
        &pod(71),
    );
    let bad_exchange = svc.exchange(
        exchange_to(
            &root.compact_jws,
            ExchangeCaller::Direct(planner_71.clone()),
            "ledger-mcp",
            &["ledger:write"],
        ),
        &world.roots,
        &rev,
        T0.plus(Duration::from_secs(1)),
    );
    assert!(bad_exchange.is_err());
    assert_eq!(
        svc.store_size().pod_bindings,
        1,
        "refused exchange must not bind an unbound PerTxnPod"
    );

    // 2. A refused renewal from an unbound PerTxnPod planner pod (pod 72) for the wrong target
    // must NOT bind pod 72.
    let planner_72 = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "planner-agent"),
        &pod(72),
    );
    let bad_renewal = svc.renew(
        renewal(&root.compact_jws, "payments-mcp", &planner_72),
        &world.roots,
        &rev,
        T0.plus(Duration::from_secs(2)),
    );
    assert!(bad_renewal.is_err());
    assert_eq!(
        svc.store_size().pod_bindings,
        1,
        "refused renewal must not bind an unbound PerTxnPod"
    );

    // Both pods remain free to serve legitimate trees.
    for (n, tag) in [(71, b"pod-71".as_slice()), (72, b"pod-72".as_slice())] {
        assert!(
            support::mint_root(
                &mut svc,
                &world,
                service_root(
                    &world,
                    "planner-agent",
                    &pod(n),
                    cnf_for(tag),
                    "ledger-mcp",
                    &["ledger:read"],
                ),
                &rev,
                T0.plus(Duration::from_secs(3)),
            )
            .is_ok(),
            "pod {n} should still be free after refused calls"
        );
    }
    assert_eq!(svc.store_size().pod_bindings, 3);
}

/// TS6: a root mint from an edge that names no pod is refused, so a
/// pod-instance kill can name the edge that would have opened the tree.
#[test]
fn a_root_mint_from_an_edge_that_names_no_pod_is_refused() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let mut request = service_root(
        &world,
        "planner-agent",
        &pod(1),
        cnf_for(b"planner"),
        "ledger-mcp",
        &["ledger:read"],
    );
    request.edge_pod = None;
    assert_eq!(
        support::mint_root(&mut svc, &world, request, &RevocationSet::new(), T0).unwrap_err(),
        MintError::InvalidParameter("edge certificate must identify its pod"),
    );
}
