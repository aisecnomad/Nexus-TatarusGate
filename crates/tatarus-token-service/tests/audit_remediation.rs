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

use std::sync::Arc;
use std::time::Duration;

use support::tree_state::{ManualMonotonic, ScriptedTreeState, clean_tree};
use support::wal::{attested_intent, engine, intent};
use support::{
    Phase1World, T0, catalog_with_self_grant, cnf_for, edge_peer, name, pod, scopes, service_root,
    spiffe, tls_peer,
};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::limits::delegation::TOKENS_PER_SECOND_PER_CALLER;
use tatarus_core::limits::keys::WORKING_KEY_TTL;
use tatarus_core::{KeyId, ResourceUri, Subject, TaintFlags, TaintView, ToolName, Txn, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{SignatureAlgorithm, Signer, sha256};
use tatarus_net::PeerIdentity;
use tatarus_registry::StateIsolation;
use tatarus_token::{
    ExchangeError, MAX_PINNED_KEYS, MAX_TARGETS, MintError as CoreMintError, Step,
};
use tatarus_token_service::entry_file::MINIMAL_ENTRY_SCHEMA;
use tatarus_token_service::{
    CatalogError, Confirmation, DEFAULT_SUPERSEDED_KEY_GRACE, ExchangeCaller, ExchangeRequest,
    MinimalBackendEntry, MinimalEntryCatalogDoc, MintError, MintedToken, RateLimits,
    RenewalRequest, ResourceVerifyError, RevocationSelector, RevocationSet, RootMintRequest,
    SUPERSEDED_KEY_GRACE, SignedEntryCatalog, TokenService, TreeState, TreeStateUnavailable,
    sign_minimal_entry_catalog, verify_token_cryptography_and_profile,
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

    svc.rotate_working_key(
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        after_key_expiry,
    )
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
        .derive_user_handle(&world.keys, &finance, "https://idp.example.com", "carol")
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
    svc.rotate_working_key(
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        rotated_at,
    )
    .unwrap();
    assert_eq!(svc.published_working_certificates().len(), 2);
    renew_at(&mut svc, &in_flight.compact_jws, rotated_at).unwrap();

    // Retired, it verifies nothing.
    let suspect = root(&mut svc, 71, rotated_at);
    svc.rotate_working_key(
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        rotated_at,
    )
    .unwrap();
    svc.retire_superseded_working_keys(rotated_at).unwrap();
    assert_eq!(
        svc.published_working_certificates(),
        std::slice::from_ref(svc.active_working_certificate())
    );
    assert!(matches!(
        renew_at(&mut svc, &suspect.compact_jws, rotated_at),
        Err(MintError::InvalidSubjectToken(_))
    ));

    // Left alone, a superseded certificate stops being published when its grace ends.
    svc.rotate_working_key(
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        rotated_at,
    )
    .unwrap();
    assert_eq!(svc.published_working_certificates().len(), 2);
    let grace = svc.superseded_key_grace();
    svc.prune_working_certificates(rotated_at.plus(grace));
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
        .rotate_working_key(SignatureAlgorithm::Es256, &world.keys, &world.roots, T0)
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
    let grace = svc.superseded_key_grace();
    svc.rotate_working_key(
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        T0.plus(grace),
    )
    .unwrap();
    assert_eq!(svc.published_working_certificates().len(), 2);
}

/// `CR-23`: the service certifies its working keys and derives user handles only through a key
/// handle bound to its own identity, and the certificate's custody is what the Key Manager's
/// attestation of the issuer root proves under the pinned roots: evaluation, for a software store,
/// with the attestation named in the certificate.
#[test]
fn the_service_uses_keys_only_through_its_own_handle_and_certifies_attested_custody() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let stranger =
        tatarus_crypto::KeyHandle::bind(world.km.clone(), spiffe("tatarus-system", "revocation"));
    let before = svc.published_working_certificates().to_vec();
    for result in [
        svc.prepare_next_working_key(SignatureAlgorithm::Es256, &stranger, &world.roots, T0),
        svc.rotate_working_key(SignatureAlgorithm::Es256, &stranger, &world.roots, T0),
    ] {
        assert!(matches!(result, Err(MintError::KeyManagement(_))));
    }
    assert_eq!(svc.published_working_certificates(), before.as_slice());
    assert!(matches!(
        svc.derive_user_handle(
            &stranger,
            &tatarus_core::Namespace::parse("finance").unwrap(),
            "https://idp.example.com",
            "carol",
        ),
        Err(MintError::KeyManagement(_))
    ));

    let cert = svc
        .prepare_next_working_key(SignatureAlgorithm::Es256, &world.keys, &world.roots, T0)
        .unwrap();
    let payload: tatarus_trust::KeyCertificate = serde_json::from_slice(&cert.payload).unwrap();
    assert_eq!(payload.custody, tatarus_core::KeyCustody::Evaluation);
    let reference = payload.custody_attestation.unwrap();
    assert_eq!(
        reference.attester,
        world
            .keys
            .root_public_key(tatarus_crypto::RootKeyClass::Issuer)
            .unwrap()
            .key_id()
    );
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

    // A pod's binding is released with the last held tree whose tokens used it (CR-15 (d)):
    // the two dropped trees' pods are free, the live tree's pod stays bound.
    assert_eq!(held.pod_bindings, 1);
}

// ============================================================================
// CR-02: the tree's state is read at every mint, and nothing is minted on a state unknown.
// ============================================================================

/// A tree in which `specialist-agent` holds a root token addressed to it, over a service that
/// reads the tree through a lookup the test scripts.
struct TreeUnderLookup {
    world: Phase1World,
    svc: TokenService,
    lookup: Arc<ScriptedTreeState>,
    root: MintedToken,
    specialist: PeerIdentity,
}

impl TreeUnderLookup {
    fn new() -> Self {
        let world = Phase1World::new();
        let mut svc = world.new_service();
        let lookup = ScriptedTreeState::clean();
        svc.set_tree_state_lookup(lookup.clone());
        let specialist = tls_peer(
            &world.transport_ca,
            &spiffe("finance", "specialist-agent"),
            &pod(42),
        );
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
            &RevocationSet::new(),
            T0,
        )
        .unwrap();
        Self {
            world,
            svc,
            lookup,
            root,
            specialist,
        }
    }

    /// The specialist exchanges the root for a token toward `payments-mcp`.
    fn exchange(&mut self) -> Result<MintedToken, MintError> {
        self.svc.exchange(
            exchange_to(
                &self.root.compact_jws,
                ExchangeCaller::Direct(self.specialist.clone()),
                "payments-mcp",
                &["payments:refund"],
            ),
            &self.world.roots,
            &RevocationSet::new(),
            T0,
        )
    }

    /// The specialist renews `token`, a child it was minted.
    fn renew(&mut self, token: &str) -> Result<MintedToken, MintError> {
        self.svc.renew(
            renewal(token, "payments-mcp", &self.specialist),
            &self.world.roots,
            &RevocationSet::new(),
            T0,
        )
    }
}

fn approval_required() -> MintError {
    MintError::CoreMint(CoreMintError::Refused(ExchangeError::ApprovalRequired))
}

fn lookup_outage() -> MintError {
    MintError::CoreMint(CoreMintError::Unavailable(Step::Read))
}

/// `CR-02`: the service reads the tree's state on every exchange and every renewal, naming the
/// tree and the callee, and a tree found clean mints as it did before the lookup existed. A root
/// mint reads none: the tree does not exist before it, and is opened clean.
#[test]
fn a_tree_the_lookup_finds_clean_mints_as_before() {
    let mut tree = TreeUnderLookup::new();
    assert!(
        tree.lookup.asked().is_empty(),
        "a root mint reads no tree state"
    );

    let child = tree.exchange().unwrap();
    assert_eq!(
        tree.lookup.asked(),
        vec![(tree.root.claims.txn.clone(), name("payments-mcp"))]
    );
    assert_eq!(
        child.claims.scope,
        tatarus_token::Scope::parse("payments:refund").unwrap()
    );

    let renewed = tree.renew(&child.compact_jws).unwrap();
    assert_eq!(tree.lookup.asked().len(), 2);
    assert_eq!(renewed.claims.scope, child.claims.scope);
    assert_eq!(renewed.claims.aud, child.claims.aud);
}

/// `CR-02`: a tree the lookup reports revoked mints nothing, at exchange, where the exchange
/// rules refuse it ([`ExchangeError::Revoked`]), and at renewal. The in-memory revocation set
/// is a second gate, not the only one.
#[test]
fn a_tree_the_lookup_reports_revoked_is_refused_at_exchange_and_renewal() {
    let mut tree = TreeUnderLookup::new();
    let child = tree.exchange().unwrap();
    tree.lookup.set(Ok(TreeState {
        revoked: true,
        ..clean_tree()
    }));
    let revoked = MintError::Revoked {
        kind: "tree_state",
        advisory: false,
    };
    assert_eq!(tree.exchange().unwrap_err(), revoked);
    assert_eq!(tree.renew(&child.compact_jws).unwrap_err(), revoked);
    // Neither refusal was charged to the tree.
    assert_eq!(
        tree.svc
            .txn_record(&tree.root.claims.txn)
            .unwrap()
            .calls_minted,
        2
    );
    // Found clean again, the tree mints again.
    tree.lookup.set(Ok(clean_tree()));
    tree.renew(&child.compact_jws).unwrap();
}

/// `CR-02`: exchange rule 11 as `tatarus_token::exchange` states it. A callee that is an external
/// sink mints nothing for a tree that holds both untrusted content and sensitive data, nor for
/// one whose record is unknown, which counts as fully tainted. Untrusted content alone is not
/// the exfiltration case the rule names, and the same taint toward a callee that is no sink
/// mints. A renewal is held to the rule as an exchange is.
#[test]
fn an_external_sink_is_refused_for_a_tree_with_exfiltration_risk_taint() {
    let mut tree = TreeUnderLookup::new();
    let sink = |taint: TaintView| TreeState {
        taint,
        external_sink: true,
        ..clean_tree()
    };
    let both = TaintFlags {
        untrusted_content: true,
        sensitive_data: true,
    };
    let untrusted_only = TaintFlags {
        untrusted_content: true,
        sensitive_data: false,
    };

    tree.lookup.set(Ok(sink(TaintView::Known(both))));
    assert_eq!(tree.exchange().unwrap_err(), approval_required());
    tree.lookup.set(Ok(sink(TaintView::Unknown)));
    assert_eq!(tree.exchange().unwrap_err(), approval_required());

    tree.lookup.set(Ok(sink(TaintView::Known(untrusted_only))));
    let child = tree.exchange().unwrap();
    tree.lookup.set(Ok(TreeState {
        taint: TaintView::Known(both),
        ..clean_tree()
    }));
    tree.exchange().unwrap();

    // The tree has since taken in sensitive data too: the child toward the sink is not renewed.
    tree.lookup.set(Ok(sink(TaintView::Known(both))));
    assert_eq!(
        tree.renew(&child.compact_jws).unwrap_err(),
        approval_required()
    );
    tree.lookup.set(Ok(sink(TaintView::Known(untrusted_only))));
    tree.renew(&child.compact_jws).unwrap();
}

/// `CR-02`: a scope the lookup reports destructive at the callee needs an approval, and none is
/// minted here, so the exchange and the renewal are refused; another scope marked destructive
/// leaves this mint alone.
#[test]
fn a_destructive_scope_is_refused_without_an_approval() {
    let mut tree = TreeUnderLookup::new();
    let child = tree.exchange().unwrap();
    tree.lookup.set(Ok(TreeState {
        destructive: scopes(&["payments:refund"]),
        ..clean_tree()
    }));
    assert_eq!(tree.exchange().unwrap_err(), approval_required());
    assert_eq!(
        tree.renew(&child.compact_jws).unwrap_err(),
        approval_required()
    );
    tree.lookup.set(Ok(TreeState {
        destructive: scopes(&["payments:void"]),
        ..clean_tree()
    }));
    tree.exchange().unwrap();
    tree.renew(&child.compact_jws).unwrap();
}

/// `CR-02`: a lookup that does not answer, or no lookup at all, mints nothing by exchange or
/// renewal: an outage at the read, never a tree taken as clean. Roots are still minted, since a
/// root opens its tree and reads no state, and a refused exchange binds no pod.
#[test]
fn a_lookup_that_does_not_answer_refuses_every_exchange_and_renewal() {
    let mut tree = TreeUnderLookup::new();
    let child = tree.exchange().unwrap();
    tree.lookup.set(Err(TreeStateUnavailable));
    assert_eq!(tree.exchange().unwrap_err(), lookup_outage());
    assert_eq!(tree.renew(&child.compact_jws).unwrap_err(), lookup_outage());
    assert_eq!(
        tree.svc
            .txn_record(&tree.root.claims.txn)
            .unwrap()
            .calls_minted,
        2
    );

    // A service that was given no lookup is in the same state.
    let world = Phase1World::new();
    let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
    let mut bare = TokenService::new(
        world.token_svc_spiffe.clone(),
        world.issuer_uri.clone(),
        SignatureAlgorithm::Es256,
        &world.keys,
        &world.roots,
        catalog,
        T0,
    )
    .unwrap();
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(43),
    );
    let none = RevocationSet::new();
    let root = support::mint_root(
        &mut bare,
        &world,
        service_root(
            &world,
            "planner-agent",
            &pod(44),
            cnf_for(b"pod-44"),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &none,
        T0,
    )
    .unwrap();
    assert_eq!(
        bare.exchange(
            exchange_to(
                &root.compact_jws,
                ExchangeCaller::Direct(specialist),
                "payments-mcp",
                &["payments:refund"],
            ),
            &world.roots,
            &none,
            T0,
        )
        .unwrap_err(),
        lookup_outage()
    );
    assert_eq!(
        bare.renew(
            renewal(&root.compact_jws, "specialist-agent", &edge_peer(&world)),
            &world.roots,
            &none,
            T0,
        )
        .unwrap_err(),
        lookup_outage()
    );
    assert_eq!(bare.txn_record(&root.claims.txn).unwrap().calls_minted, 1);
    // The planner's pod is bound by the root; the specialist's was not bound by the refusal.
    assert_eq!(bare.store_size().pod_bindings, 1);
}

// ============================================================================
// CR-03: the service protects itself, on its own monotonic clock.
// ============================================================================

/// `CR-03`: one caller asks for at most so many tokens a second: at the limit the request is
/// admitted, over it refused, and once the second has passed admitted again. The count runs on
/// the service's monotonic clock, not on the time the caller passes, so a caller cannot open a
/// new window by naming a later time.
#[test]
fn a_caller_at_its_rate_limit_is_admitted_and_over_it_refused_until_the_second_passes() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let clock = ManualMonotonic::drive(&mut svc);
    let rev = RevocationSet::new();
    let two_a_second = RateLimits {
        tokens_per_second_per_caller: 2,
        ..RateLimits::PLATFORM
    };
    assert_eq!(svc.set_rate_limits(two_a_second), two_a_second);
    let root = |n: u32| {
        service_root(
            &world,
            "planner-agent",
            &pod(n),
            cnf_for(&n.to_be_bytes()),
            "ledger-mcp",
            &["ledger:read"],
        )
    };

    support::mint_root(&mut svc, &world, root(80), &rev, T0).unwrap();
    support::mint_root(&mut svc, &world, root(81), &rev, T0).unwrap();
    // The third is refused however far ahead the caller's clock is.
    let far_ahead = T0.plus(Duration::from_secs(10));
    assert_eq!(
        support::mint_root(&mut svc, &world, root(82), &rev, far_ahead).unwrap_err(),
        MintError::RateLimited
    );
    // A root mint is counted against its user, not the edge that asked.
    assert_eq!(svc.store_size().rate_limit_entries, (0, 0));
    assert_eq!(svc.store_size().user_rate_limit_entries, 1);
    clock.advance(Duration::from_millis(999));
    assert_eq!(
        support::mint_root(&mut svc, &world, root(82), &rev, T0).unwrap_err(),
        MintError::RateLimited
    );
    clock.advance(Duration::from_millis(1));
    support::mint_root(&mut svc, &world, root(82), &rev, T0).unwrap();

    // The limits are held to the platform's: no deployment raises them.
    assert_eq!(
        svc.set_rate_limits(RateLimits {
            tokens_per_second_per_caller: u32::MAX,
            delegations_per_hour_per_root: u32::MAX,
            tracked_entries: usize::MAX,
        }),
        RateLimits::PLATFORM
    );
    assert_eq!(
        RateLimits::PLATFORM.tokens_per_second_per_caller,
        TOKENS_PER_SECOND_PER_CALLER
    );
}

/// The specialist exchanges `root` for a token toward `payments-mcp`.
fn downstream(
    svc: &mut TokenService,
    world: &Phase1World,
    root: &MintedToken,
    specialist: &PeerIdentity,
) -> Result<MintedToken, MintError> {
    svc.exchange(
        exchange_to(
            &root.compact_jws,
            ExchangeCaller::Direct(specialist.clone()),
            "payments-mcp",
            &["payments:refund"],
        ),
        &world.roots,
        &RevocationSet::new(),
        T0,
    )
}

/// A root addressed to `specialist-agent`, entered by the planner on pod `n`.
fn root_for_specialist(svc: &mut TokenService, world: &Phase1World, n: u32) -> MintedToken {
    support::mint_root(
        svc,
        world,
        service_root(
            world,
            "planner-agent",
            &pod(n),
            cnf_for(&n.to_be_bytes()),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &RevocationSet::new(),
        T0,
    )
    .unwrap()
}

/// `CR-03`: so many tokens an hour are minted under one root after the root itself, by exchange
/// or renewal. At the limit the mint is admitted, over it refused and not charged to the tree,
/// another root has its own count, and once the hour has passed the root is admitted again.
#[test]
fn a_root_at_its_hourly_limit_is_admitted_and_over_it_refused_until_the_hour_passes() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let clock = ManualMonotonic::drive(&mut svc);
    svc.set_rate_limits(RateLimits {
        delegations_per_hour_per_root: 2,
        ..RateLimits::PLATFORM
    });
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    let tree_a = root_for_specialist(&mut svc, &world, 90);
    let tree_b = root_for_specialist(&mut svc, &world, 91);

    let child = downstream(&mut svc, &world, &tree_a, &specialist).unwrap();
    svc.renew(
        renewal(&child.compact_jws, "payments-mcp", &specialist),
        &world.roots,
        &RevocationSet::new(),
        T0,
    )
    .unwrap();
    assert_eq!(
        downstream(&mut svc, &world, &tree_a, &specialist).unwrap_err(),
        MintError::RateLimited
    );
    assert_eq!(
        svc.txn_record(&tree_a.claims.txn).unwrap().calls_minted,
        3,
        "the refused mint was not charged"
    );
    downstream(&mut svc, &world, &tree_b, &specialist).unwrap();
    // Callers: the specialist. Roots: two trees.
    assert_eq!(svc.store_size().rate_limit_entries, (1, 2));

    clock.advance(Duration::from_secs(60 * 60));
    downstream(&mut svc, &world, &tree_a, &specialist).unwrap();
}

/// `CR-03`: the service keeps a count for so many callers and so many roots at once. One it
/// cannot count is refused with its own reason rather than minted for uncounted, the counted
/// ones are served meanwhile, and idle counts go with their windows: a second for callers, an
/// hour for roots.
#[test]
fn a_full_rate_limit_table_refuses_what_it_cannot_count() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let clock = ManualMonotonic::drive(&mut svc);
    let rev = RevocationSet::new();
    svc.set_rate_limits(RateLimits {
        tracked_entries: 2,
        ..RateLimits::PLATFORM
    });
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    let sub_specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "sub-specialist"),
        &pod(45),
    );
    let auditor = tls_peer(&world.transport_ca, &spiffe("finance", "auditor"), &pod(46));
    let tree_a = root_for_specialist(&mut svc, &world, 92);
    let tree_b = root_for_specialist(&mut svc, &world, 93);
    let tree_c = root_for_specialist(&mut svc, &world, 94);
    // The three roots are their user's: no caller and no root is counted yet.
    assert_eq!(svc.store_size().rate_limit_entries, (0, 0));
    assert_eq!(svc.store_size().user_rate_limit_entries, 1);

    downstream(&mut svc, &world, &tree_a, &specialist).unwrap();
    downstream(&mut svc, &world, &tree_b, &specialist).unwrap();
    // Roots: two trees. A third is refused.
    assert_eq!(
        downstream(&mut svc, &world, &tree_c, &specialist).unwrap_err(),
        MintError::RateLimiterFull
    );
    // Callers: the specialist and the sub-specialist, which is counted and refused for what it
    // asks. A third caller is refused.
    let renew_as = |svc: &mut TokenService, peer: &PeerIdentity| {
        svc.renew(
            renewal(&tree_a.compact_jws, "specialist-agent", peer),
            &world.roots,
            &rev,
            T0,
        )
    };
    assert!(matches!(
        renew_as(&mut svc, &sub_specialist),
        Err(MintError::ConfusedDeputy { .. })
    ));
    assert_eq!(svc.store_size().rate_limit_entries, (2, 2));
    assert_eq!(
        renew_as(&mut svc, &auditor).unwrap_err(),
        MintError::RateLimiterFull
    );
    assert_eq!(svc.store_size().rate_limit_entries, (2, 2));
    // Those counted are still served.
    downstream(&mut svc, &world, &tree_a, &specialist).unwrap();

    // A second on, the callers' windows have passed: the auditor is counted and gets the
    // answer its request earns, while the roots' hour has not passed.
    clock.advance(Duration::from_secs(1));
    assert!(matches!(
        renew_as(&mut svc, &auditor),
        Err(MintError::ConfusedDeputy { .. })
    ));
    assert_eq!(svc.store_size().rate_limit_entries, (1, 2));
    assert_eq!(
        downstream(&mut svc, &world, &tree_c, &specialist).unwrap_err(),
        MintError::RateLimiterFull
    );

    clock.advance(Duration::from_secs(60 * 60));
    downstream(&mut svc, &world, &tree_c, &specialist).unwrap();
    assert_eq!(svc.store_size().rate_limit_entries, (1, 1));
}

/// Review finding 1: a tree's hourly count is spent only by requests that show they are the
/// token's to use. A non-agentic tool and an agent that is not the token's audience, each
/// holding a copy of a root, are refused as often as they ask, and the root's holder is then
/// served as if they had not asked. On the code the finding was raised against the refusals
/// were charged to the tree, and its holder was refused for the hour.
#[test]
fn a_workload_that_may_not_use_a_token_does_not_spend_its_trees_hour() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    ManualMonotonic::drive(&mut svc);
    svc.set_rate_limits(RateLimits {
        delegations_per_hour_per_root: 2,
        ..RateLimits::PLATFORM
    });
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    let tool = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "ledger-mcp"),
        &pod(47),
    );
    let other_agent = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "sub-specialist"),
        &pod(48),
    );
    let tree = root_for_specialist(&mut svc, &world, 95);

    for _ in 0..5 {
        assert_eq!(
            downstream(&mut svc, &world, &tree, &tool).unwrap_err(),
            MintError::NonAgenticCaller(spiffe("finance", "ledger-mcp"))
        );
        assert!(matches!(
            downstream(&mut svc, &world, &tree, &other_agent),
            Err(MintError::ConfusedDeputy { .. })
        ));
        assert!(matches!(
            svc.renew(
                renewal(&tree.compact_jws, "specialist-agent", &other_agent),
                &world.roots,
                &RevocationSet::new(),
                T0,
            ),
            Err(MintError::ConfusedDeputy { .. })
        ));
    }
    assert_eq!(
        svc.store_size().rate_limit_entries.1,
        0,
        "no root was counted"
    );

    downstream(&mut svc, &world, &tree, &specialist).unwrap();
    downstream(&mut svc, &world, &tree, &specialist).unwrap();
    // The holder's own requests are what the hour bounds.
    assert_eq!(
        downstream(&mut svc, &world, &tree, &specialist).unwrap_err(),
        MintError::RateLimited
    );
}

/// Review finding 1: a mint refused because the tree-state lookup did not answer gives the
/// tree's hourly count back, so a holder retrying through an outage is served once the lookup
/// answers again. On the code the finding was raised against the retries used up the hour.
#[test]
fn a_tree_state_outage_does_not_spend_the_trees_hour() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    ManualMonotonic::drive(&mut svc);
    let lookup = ScriptedTreeState::clean();
    svc.set_tree_state_lookup(lookup.clone());
    svc.set_rate_limits(RateLimits {
        delegations_per_hour_per_root: 2,
        ..RateLimits::PLATFORM
    });
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    let tree = root_for_specialist(&mut svc, &world, 96);

    lookup.set(Err(TreeStateUnavailable));
    for _ in 0..5 {
        let refused = downstream(&mut svc, &world, &tree, &specialist).unwrap_err();
        assert_eq!(
            refused,
            MintError::CoreMint(CoreMintError::Unavailable(Step::Read))
        );
        assert!(refused.is_outage());
    }
    let child = {
        lookup.set(Ok(clean_tree()));
        downstream(&mut svc, &world, &tree, &specialist).unwrap()
    };
    // A renewal through the same outage is given its count back too.
    lookup.set(Err(TreeStateUnavailable));
    let renew = |svc: &mut TokenService| {
        svc.renew(
            renewal(&child.compact_jws, "payments-mcp", &specialist),
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
    };
    for _ in 0..5 {
        assert!(renew(&mut svc).unwrap_err().is_outage());
    }
    lookup.set(Ok(clean_tree()));
    renew(&mut svc).unwrap();
    assert_eq!(
        downstream(&mut svc, &world, &tree, &specialist).unwrap_err(),
        MintError::RateLimited
    );
}

/// Review finding 2: a request that names a workload as the actor a gateway speaks for spends
/// that workload's share only once the peer is shown to be a gateway. A peer that is not one is
/// counted itself, and refused; the workload it named is then served as if it had not been
/// named. On the code the finding was raised against the named workload was refused instead.
#[test]
fn a_request_that_names_another_workload_spends_none_of_its_share() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    ManualMonotonic::drive(&mut svc);
    svc.set_rate_limits(RateLimits {
        tokens_per_second_per_caller: 2,
        ..RateLimits::PLATFORM
    });
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    let attacker = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "attacker"),
        &pod(49),
    );
    let tree = root_for_specialist(&mut svc, &world, 97);

    let named = |svc: &mut TokenService| {
        svc.exchange(
            exchange_to(
                "not-a-token",
                ExchangeCaller::Gateway {
                    peer: attacker.clone(),
                    actor: specialist.clone(),
                },
                "payments-mcp",
                &["payments:refund"],
            ),
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
    };
    // The attacker's own share is spent, and then it is over its limit.
    for _ in 0..2 {
        assert_eq!(
            named(&mut svc).unwrap_err(),
            MintError::UnregisteredEntry(spiffe("finance", "attacker").as_str().to_owned())
        );
    }
    for _ in 0..3 {
        assert_eq!(named(&mut svc).unwrap_err(), MintError::RateLimited);
    }
    // The specialist's share is whole.
    downstream(&mut svc, &world, &tree, &specialist).unwrap();
    downstream(&mut svc, &world, &tree, &specialist).unwrap();
    assert_eq!(
        downstream(&mut svc, &world, &tree, &specialist).unwrap_err(),
        MintError::RateLimited
    );
}

/// Review finding 4: the Token Service signs the ceiling the tree was opened with into the
/// root, every token of the tree names it unchanged, and the service gives a verifier the
/// ceiling to bound an offline attenuation by. Without the claim a root cannot be attenuated
/// at all (`tatarus_token::verify_attenuated`).
#[test]
fn every_token_of_a_tree_names_the_ceiling_the_tree_was_opened_with() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let specialist = tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(42),
    );
    let tree = root_for_specialist(&mut svc, &world, 98);
    let ceiling = svc.tree_ceiling(&tree.claims.txn).unwrap();
    assert_eq!(tree.claims.ceiling, Some(ceiling.digest()));
    assert!(
        ceiling
            .at(&tree.claims.aud)
            .is_some_and(|most| tree.claims.scope.is_within(most))
    );

    let child = downstream(&mut svc, &world, &tree, &specialist).unwrap();
    assert_eq!(child.claims.ceiling, tree.claims.ceiling);
    assert!(
        ceiling
            .at(&child.claims.aud)
            .is_some_and(|most| child.claims.scope.is_within(most))
    );
    let renewed = svc
        .renew(
            renewal(&child.compact_jws, "payments-mcp", &specialist),
            &world.roots,
            &RevocationSet::new(),
            T0,
        )
        .unwrap();
    assert_eq!(renewed.claims.ceiling, tree.claims.ceiling);

    // Another tree has its own record; one the service does not hold has none.
    let other = root_for_specialist(&mut svc, &world, 99);
    assert_eq!(
        svc.tree_ceiling(&other.claims.txn).map(|c| c.digest()),
        other.claims.ceiling
    );
    assert_eq!(
        svc.tree_ceiling(&Txn::parse("del-00000000-0000-4000-8000-000000000000").unwrap()),
        None
    );
}

/// A root mint is counted against its user, not the edge that asks for it: one user at its
/// limit leaves the next user of the same edge served. On the code before, every user of an
/// edge shared the edge's one count, a cap for the platform.
#[test]
fn root_mints_are_counted_per_user_not_per_edge() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    ManualMonotonic::drive(&mut svc);
    let rev = RevocationSet::new();
    svc.set_rate_limits(RateLimits {
        tokens_per_second_per_caller: 2,
        ..RateLimits::PLATFORM
    });
    let root = |n: u32, user: &str| RootMintRequest {
        sub: Subject::Service(spiffe("finance", user)),
        ..service_root(
            &world,
            "planner-agent",
            &pod(n),
            cnf_for(&n.to_be_bytes()),
            "ledger-mcp",
            &["ledger:read"],
        )
    };
    support::mint_root(&mut svc, &world, root(100, "scheduler"), &rev, T0).unwrap();
    support::mint_root(&mut svc, &world, root(101, "scheduler"), &rev, T0).unwrap();
    assert_eq!(
        support::mint_root(&mut svc, &world, root(102, "scheduler"), &rev, T0).unwrap_err(),
        MintError::RateLimited
    );
    support::mint_root(&mut svc, &world, root(103, "payroll"), &rev, T0).unwrap();
    assert_eq!(svc.store_size().user_rate_limit_entries, 2);
    assert_eq!(svc.store_size().rate_limit_entries, (0, 0));
}

// ============================================================================
// CR-04: the next working key is published before it signs, and rotation is due in time.
// ============================================================================

/// The key that signed `token`, as a verifier holding `certs` names it.
fn signer_of(world: &Phase1World, token: &str, certs: &[Envelope], now: UnixMillis) -> KeyId {
    verify_token_cryptography_and_profile(
        Some(token),
        &world.issuer_uri,
        &world.token_svc_spiffe,
        certs,
        &world.roots,
        now,
    )
    .unwrap()
    .key_id()
    .clone()
}

/// A root entered by the sub-specialist on pod `n` toward the ledger, minted at `now`.
fn ledger_root(
    svc: &mut TokenService,
    world: &Phase1World,
    n: u32,
    now: UnixMillis,
) -> Result<MintedToken, MintError> {
    support::mint_root(
        svc,
        world,
        service_root(
            world,
            "sub-specialist",
            &pod(n),
            cnf_for(&n.to_be_bytes()),
            "ledger-mcp",
            &["ledger:read"],
        ),
        &RevocationSet::new(),
        now,
    )
}

/// `CR-04`: the next working key is certified and published before it signs anything. The active
/// key signs on meanwhile; a verifier that refreshed between the preparation and the activation
/// holds the new certificate already, so the first token under the new key verifies for it;
/// activation publishes nothing new; and the superseded key's tokens verify for the grace and
/// its certificate goes at the grace's end.
#[test]
fn a_prepared_working_key_is_published_before_it_signs() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let verify = |token: &str, certs: &[Envelope], now| {
        verify_token_cryptography_and_profile(
            Some(token),
            &world.issuer_uri,
            &world.token_svc_spiffe,
            certs,
            &world.roots,
            now,
        )
    };

    let before = ledger_root(&mut svc, &world, 100, T0).unwrap();
    let first_cert = svc.active_working_certificate().clone();
    let prepared_at = T0.plus(Duration::from_secs(1));
    let next_cert = svc
        .prepare_next_working_key(
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            prepared_at,
        )
        .unwrap();
    assert_ne!(next_cert, first_cert);
    assert_eq!(svc.prepared_working_certificate(), Some(&next_cert));
    assert_eq!(svc.active_working_certificate(), &first_cert);
    assert_eq!(
        svc.published_working_certificates(),
        [first_cert.clone(), next_cert.clone()]
    );

    // The active key signs on, and a verifier that refreshes now holds both certificates.
    let during = ledger_root(&mut svc, &world, 101, prepared_at).unwrap();
    let refreshed_before_activation = svc.published_working_certificates().to_vec();
    let first_kid = signer_of(
        &world,
        &before.compact_jws,
        &refreshed_before_activation,
        T0,
    );
    assert_eq!(
        signer_of(
            &world,
            &during.compact_jws,
            &refreshed_before_activation,
            prepared_at
        ),
        first_kid
    );

    let activated_at = prepared_at.plus(Duration::from_secs(1));
    assert_eq!(
        svc.activate_prepared_working_key(activated_at).unwrap(),
        next_cert
    );
    assert_eq!(svc.active_working_certificate(), &next_cert);
    assert!(svc.prepared_working_certificate().is_none());
    assert_eq!(
        svc.published_working_certificates(),
        refreshed_before_activation.as_slice()
    );
    let after = ledger_root(&mut svc, &world, 102, activated_at).unwrap();
    let next_kid = signer_of(
        &world,
        &after.compact_jws,
        &refreshed_before_activation,
        activated_at,
    );
    assert_ne!(next_kid, first_kid);

    // The superseded key's tokens verify through the grace, and its certificate goes at its end.
    let grace = svc.superseded_key_grace();
    assert_eq!(grace, DEFAULT_SUPERSEDED_KEY_GRACE);
    let mid_grace = activated_at.plus(Duration::from_secs(30));
    svc.prune_working_certificates(mid_grace);
    assert_eq!(svc.published_working_certificates().len(), 2);
    verify(
        &during.compact_jws,
        svc.published_working_certificates(),
        mid_grace,
    )
    .unwrap();
    svc.prune_working_certificates(activated_at.plus(grace).minus(Duration::from_millis(1)));
    assert_eq!(svc.published_working_certificates().len(), 2);
    svc.prune_working_certificates(activated_at.plus(grace));
    assert_eq!(
        svc.published_working_certificates(),
        std::slice::from_ref(&next_cert)
    );
    // A catalog without the superseded certificate verifies nothing it signed, at any time.
    assert!(matches!(
        verify(
            &during.compact_jws,
            svc.published_working_certificates(),
            mid_grace
        ),
        Err(ResourceVerifyError::InvalidToken(_))
    ));
    verify(
        &after.compact_jws,
        svc.published_working_certificates(),
        activated_at,
    )
    .unwrap();
}

/// `CR-04`: rotation is due at two thirds of the working key's certificate window, stays due
/// while a key is prepared and not activated, and is cleared by the activation, which opens a
/// new window. A service rotated when due mints through the hour in which the first key's
/// window ends, where one left on its first key could not.
#[test]
fn rotation_is_due_at_two_thirds_of_the_working_keys_window() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let two_thirds = WORKING_KEY_TTL.saturating_mul(2).checked_div(3).unwrap();
    assert_eq!(two_thirds, Duration::from_secs(8 * 60 * 60));
    let due_at = T0.plus(two_thirds);

    assert!(!svc.rotation_due(T0));
    assert!(!svc.rotation_due(due_at.minus(Duration::from_millis(1))));
    assert!(svc.rotation_due(due_at));
    assert!(svc.rotation_due(T0.plus(WORKING_KEY_TTL)));

    svc.prepare_next_working_key(SignatureAlgorithm::Es256, &world.keys, &world.roots, due_at)
        .unwrap();
    assert!(
        svc.rotation_due(due_at),
        "preparing alone does not clear it"
    );
    let activated_at = due_at.plus(Duration::from_secs(60));
    svc.activate_prepared_working_key(activated_at).unwrap();
    assert!(!svc.rotation_due(activated_at));
    // The new window opened when the key was certified, at the preparation.
    assert!(!svc.rotation_due(due_at.plus(two_thirds).minus(Duration::from_millis(1))));
    assert!(svc.rotation_due(due_at.plus(two_thirds)));

    // Thirty seconds before the first key's window ends, a token of sixty seconds would outlive
    // that key's certificate: a service left on it mints nothing, the rotated one mints.
    let last_half_minute = T0.plus(WORKING_KEY_TTL).minus(Duration::from_secs(30));
    let mut unrotated = world.new_service();
    assert!(matches!(
        ledger_root(&mut unrotated, &world, 103, last_half_minute),
        Err(MintError::KeyManagement(_))
    ));
    ledger_root(&mut svc, &world, 104, last_half_minute).unwrap();
}

/// `CR-04`: activating needs a prepared key whose certificate is in force, and changes nothing
/// otherwise; preparing again replaces a prepared key and withdraws its certificate; a one-step
/// rotation replaces a prepared key too; retiring the superseded keys leaves the active and the
/// prepared ones.
#[test]
fn activation_needs_a_prepared_key_whose_certificate_is_in_force() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let active = svc.active_working_certificate().clone();
    let second = |n: u64| T0.plus(Duration::from_secs(n));
    assert_eq!(
        svc.activate_prepared_working_key(T0).unwrap_err(),
        MintError::InvalidParameter("no working key is prepared")
    );

    let first = svc
        .prepare_next_working_key(
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            second(1),
        )
        .unwrap();
    // A clock that ran back since the preparation, or a key prepared a whole window ago.
    assert_eq!(
        svc.activate_prepared_working_key(T0).unwrap_err(),
        MintError::InvalidParameter("the prepared working key's certificate is not in force")
    );
    assert!(matches!(
        svc.activate_prepared_working_key(second(1).plus(WORKING_KEY_TTL)),
        Err(MintError::InvalidParameter(_))
    ));
    assert_eq!(svc.prepared_working_certificate(), Some(&first));
    assert_eq!(svc.active_working_certificate(), &active);

    let replacement = svc
        .prepare_next_working_key(
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            second(2),
        )
        .unwrap();
    assert_eq!(
        svc.published_working_certificates(),
        [active.clone(), replacement.clone()]
    );
    assert_eq!(svc.active_working_certificate(), &active);

    let rotated = svc
        .rotate_working_key(
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            second(3),
        )
        .unwrap();
    assert_eq!(
        svc.published_working_certificates(),
        [active.clone(), rotated.clone()]
    );
    assert_eq!(svc.active_working_certificate(), &rotated);
    assert!(svc.prepared_working_certificate().is_none());

    let prepared = svc
        .prepare_next_working_key(
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            second(4),
        )
        .unwrap();
    svc.retire_superseded_working_keys(second(4)).unwrap();
    assert_eq!(
        svc.published_working_certificates(),
        [rotated.clone(), prepared.clone()]
    );
    assert_eq!(svc.prepared_working_certificate(), Some(&prepared));
}

/// `CR-04`: a superseded key's certificate stays published for fifteen minutes unless the
/// service is built with another grace, which is at least sixty-one seconds, the longest a token
/// it signed can live plus the skew verifiers allow, and at most a certificate's lifetime. The
/// shortest grace is what it says: the certificate goes at sixty-one seconds.
#[test]
fn the_superseded_key_grace_is_fifteen_minutes_unless_built_otherwise() {
    let world = Phase1World::new();
    assert_eq!(
        world.new_service().superseded_key_grace(),
        DEFAULT_SUPERSEDED_KEY_GRACE
    );
    assert_eq!(DEFAULT_SUPERSEDED_KEY_GRACE, Duration::from_secs(15 * 60));
    assert_eq!(SUPERSEDED_KEY_GRACE, Duration::from_secs(61));

    let build = |grace: Duration| {
        let (_, catalog) = world.sign_and_load_catalog(&world.default_catalog_doc());
        TokenService::with_superseded_key_grace(
            world.token_svc_spiffe.clone(),
            world.issuer_uri.clone(),
            SignatureAlgorithm::Es256,
            &world.keys,
            &world.roots,
            catalog,
            grace,
            T0,
        )
    };
    let millisecond = Duration::from_millis(1);
    assert!(matches!(
        build(SUPERSEDED_KEY_GRACE.checked_sub(millisecond).unwrap()),
        Err(MintError::InvalidParameter(_))
    ));
    assert!(matches!(
        build(WORKING_KEY_TTL.checked_add(millisecond).unwrap()),
        Err(MintError::InvalidParameter(_))
    ));
    assert_eq!(
        build(WORKING_KEY_TTL).unwrap().superseded_key_grace(),
        WORKING_KEY_TTL
    );

    let mut short = build(SUPERSEDED_KEY_GRACE).unwrap();
    assert_eq!(short.superseded_key_grace(), SUPERSEDED_KEY_GRACE);
    short
        .rotate_working_key(SignatureAlgorithm::Es256, &world.keys, &world.roots, T0)
        .unwrap();
    short.prune_working_certificates(T0.plus(SUPERSEDED_KEY_GRACE).minus(millisecond));
    assert_eq!(short.published_working_certificates().len(), 2);
    short.prune_working_certificates(T0.plus(SUPERSEDED_KEY_GRACE));
    assert_eq!(short.published_working_certificates().len(), 1);
}
