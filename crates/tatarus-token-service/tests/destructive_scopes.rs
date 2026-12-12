//! Rule 11 at the Token Service (`DEL-069`, `THR-125`): a scope the entry file marks destructive
//! at a backend is held only by a token that carries an approval. No token minted through the
//! service carries one yet, so an exchange or a root mint that asks for such a scope is refused,
//! and the tree is not charged for it. Before this, the service gave the exchange an empty set,
//! and a destructive scope was minted with no approval.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::{
    Phase1World, T0, cnf_for, edge_peer, name, pod, scopes, service_root, spiffe, tls_peer,
};
use tatarus_net::PeerIdentity;
use tatarus_token::{ExchangeError, MintError as CoreMintError};
use tatarus_token_service::{
    CatalogError, ExchangeCaller, ExchangeRequest, MinimalBackendEntry, MinimalEntryCatalogDoc,
    MintError, MintedToken, RenewalRequest, RevocationSet, TokenService,
};

/// What the service answers for a scope that needs an approval it cannot carry.
fn approval_required() -> MintError {
    MintError::CoreMint(CoreMintError::Refused(ExchangeError::ApprovalRequired))
}

/// `world`'s catalog with `payments-mcp` accepting `payments:refund` and `payments:read` and
/// marking the refund destructive; the specialist and the planner are granted both.
fn catalog_with_a_destructive_refund(world: &Phase1World) -> MinimalEntryCatalogDoc {
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    let payments = doc
        .backends
        .iter_mut()
        .find(|backend| backend.name == name("payments-mcp"))
        .unwrap();
    payments.supported_scopes.extend(scopes(&["payments:read"]));
    payments.destructive_scopes = scopes(&["payments:refund"]);
    for agent in ["specialist-agent", "planner-agent"] {
        let entry = doc
            .agents
            .iter_mut()
            .find(|entry| entry.name == name(agent))
            .unwrap();
        entry.allowed_targets.insert(
            name("payments-mcp"),
            scopes(&["payments:refund", "payments:read"]),
        );
    }
    doc
}

/// A service on that catalog.
fn service_with_a_destructive_refund(world: &Phase1World) -> TokenService {
    let mut svc = world.new_service();
    let (_, catalog) = world.sign_and_load_catalog(&catalog_with_a_destructive_refund(world));
    svc.update_catalog(catalog).unwrap();
    svc
}

/// The planner's root toward the specialist, as every tree in these tests starts.
fn root_to_specialist(world: &Phase1World, svc: &mut TokenService) -> MintedToken {
    svc.mint_root(
        service_root(
            world,
            "planner-agent",
            &pod(1),
            cnf_for(b"planner"),
            "specialist-agent",
            &["a2a:invoke"],
        ),
        &world.roots,
        &RevocationSet::new(),
        T0,
    )
    .unwrap()
}

/// The specialist on its transport connection.
fn specialist(world: &Phase1World) -> PeerIdentity {
    tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(2),
    )
}

/// The specialist's exchange of `root` for `scope` at `payments-mcp`.
fn specialist_exchange(
    world: &Phase1World,
    svc: &mut TokenService,
    root: &MintedToken,
    scope: &[&str],
) -> Result<MintedToken, MintError> {
    exchange_by(world, &specialist(world), svc, root, scope)
}

/// `caller`'s exchange of `root` for `scope` at `payments-mcp`.
fn exchange_by(
    world: &Phase1World,
    caller: &PeerIdentity,
    svc: &mut TokenService,
    root: &MintedToken,
    scope: &[&str],
) -> Result<MintedToken, MintError> {
    svc.exchange(
        ExchangeRequest {
            subject_token: root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(caller.clone()),
            target_backend: name("payments-mcp"),
            target_tool: None,
            requested_scopes: scopes(scope),
            operation_binding: None,
            canonical_request: None,
            approval: None,
        },
        &world.roots,
        &RevocationSet::new(),
        T0,
    )
}

fn charged(svc: &TokenService, root: &MintedToken) -> u32 {
    svc.txn_record(&root.claims.txn).unwrap().calls_minted
}

#[test]
fn an_exchange_for_a_destructive_scope_is_refused_and_the_tree_is_not_charged() {
    let world = Phase1World::new();
    let mut svc = service_with_a_destructive_refund(&world);
    let root = root_to_specialist(&world, &mut svc);
    let before = (charged(&svc, &root), svc.store_size().lineages);

    // Alone, or among scopes the backend would otherwise mint.
    for scope in [
        &["payments:refund"][..],
        &["payments:read", "payments:refund"][..],
    ] {
        assert_eq!(
            specialist_exchange(&world, &mut svc, &root, scope).err(),
            Some(approval_required()),
            "{scope:?}"
        );
    }
    assert_eq!((charged(&svc, &root), svc.store_size().lineages), before);

    // The backend's other scopes are minted as before.
    let read = specialist_exchange(&world, &mut svc, &root, &["payments:read"]).unwrap();
    assert_eq!(read.claims.scope.to_claim(), "payments:read");
    assert_eq!(read.claims.approval, None);
    assert_eq!(charged(&svc, &root), before.0 + 1);
}

#[test]
fn a_root_for_a_destructive_scope_is_refused_and_opens_no_tree() {
    let world = Phase1World::new();
    let mut svc = service_with_a_destructive_refund(&world);
    let trees = svc.store_size().trees;
    let root = |scope: &[&str]| {
        service_root(
            &world,
            "planner-agent",
            &pod(1),
            cnf_for(b"planner"),
            "payments-mcp",
            scope,
        )
    };

    for scope in [
        &["payments:refund"][..],
        &["payments:read", "payments:refund"][..],
    ] {
        assert_eq!(
            svc.mint_root(root(scope), &world.roots, &RevocationSet::new(), T0)
                .err(),
            Some(approval_required()),
            "{scope:?}"
        );
    }
    assert_eq!(svc.store_size().trees, trees);

    svc.mint_root(
        root(&["payments:read"]),
        &world.roots,
        &RevocationSet::new(),
        T0,
    )
    .unwrap();
    assert_eq!(svc.store_size().trees, trees + 1);
}

#[test]
fn a_file_that_marks_nothing_destructive_refuses_nothing_and_its_bytes_do_not_change() {
    let world = Phase1World::new();
    let doc = world.default_catalog_doc();
    assert!(
        doc.backends
            .iter()
            .all(|backend| backend.destructive_scopes.is_empty())
    );
    // The member is absent from the signed payload when empty, so a file signed before the
    // member existed verifies unchanged, and one written without it reads as declaring none.
    let payments = serde_json::to_value(&doc.backends[0]).unwrap();
    assert!(payments.get("destructive_scopes").is_none());
    let read: MinimalBackendEntry = serde_json::from_value(payments).unwrap();
    assert!(read.destructive_scopes.is_empty());

    // And the refund the default catalog grants is minted as it always was.
    let mut svc = world.new_service();
    let root = root_to_specialist(&world, &mut svc);
    specialist_exchange(&world, &mut svc, &root, &["payments:refund"]).unwrap();
}

#[test]
fn a_destructive_scope_the_backend_does_not_accept_is_refused_at_load() {
    let world = Phase1World::new();
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    let ledger = doc
        .backends
        .iter_mut()
        .find(|backend| backend.name == name("ledger-mcp"))
        .unwrap();
    ledger.destructive_scopes = scopes(&["ledger:delete"]);
    assert_eq!(
        world.try_load_catalog(&doc).err(),
        Some(CatalogError::DestructiveScopeNotSupported {
            backend: name("ledger-mcp"),
            scope: scopes(&["ledger:delete"]).pop_first().unwrap(),
        })
    );

    // Marked and accepted, the file loads.
    let ledger = doc
        .backends
        .iter_mut()
        .find(|backend| backend.name == name("ledger-mcp"))
        .unwrap();
    ledger.supported_scopes.extend(scopes(&["ledger:delete"]));
    world.try_load_catalog(&doc).unwrap();
}

#[test]
fn a_live_token_whose_scope_the_file_now_marks_destructive_is_not_renewed() {
    let world = Phase1World::new();
    let mut svc = world.new_service();
    let root = root_to_specialist(&world, &mut svc);
    // Under the default file the refund is not destructive, so the specialist holds it.
    let specialist = specialist(&world);
    let refund = exchange_by(&world, &specialist, &mut svc, &root, &["payments:refund"]).unwrap();

    // The next file marks the refund destructive and withdraws no grant, so the tree's ceiling
    // still covers the scope. The live token is not renewed: a renewal would re-issue a
    // destructive scope to a token that carries no approval.
    let (_, next) = world.sign_and_load_catalog(&catalog_with_a_destructive_refund(&world));
    svc.update_catalog(next).unwrap();
    let before = (charged(&svc, &root), svc.store_size().lineages);
    let later = T0.plus(Duration::from_secs(5));
    let renew = |svc: &mut TokenService, token: &MintedToken| {
        svc.renew(
            RenewalRequest {
                current_token: token.compact_jws.clone(),
                target_backend: name("payments-mcp"),
                caller: specialist.clone(),
            },
            &world.roots,
            &RevocationSet::new(),
            later,
        )
    };
    assert_eq!(renew(&mut svc, &refund).err(), Some(approval_required()));
    assert_eq!((charged(&svc, &root), svc.store_size().lineages), before);

    // A token in the same tree whose scope the file marks nothing of is renewed as before: here
    // the planner's root, by the edge within the renewal window.
    let renewed = svc
        .renew(
            RenewalRequest {
                current_token: root.compact_jws.clone(),
                target_backend: name("specialist-agent"),
                caller: edge_peer(&world),
            },
            &world.roots,
            &RevocationSet::new(),
            later,
        )
        .unwrap();
    assert_eq!(renewed.claims.scope.to_claim(), "a2a:invoke");
    assert_eq!(charged(&svc, &root), before.0 + 1);
}
