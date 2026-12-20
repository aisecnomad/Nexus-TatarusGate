//! Rule 11's taint clause at the Token Service (`DEL-068`): a mint toward an external sink for a
//! tree that holds untrusted content and sensitive data needs an approval, and a taint record
//! the service cannot read counts as fully tainted. The service reads no taint record, so a
//! token toward a backend the entry file marks an external sink is minted or renewed only with
//! an approval. Before this, the service told the exchange that no backend was a sink and that
//! every tree was known clean, so the clause never fired through it.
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
    ExchangeCaller, ExchangeRequest, MinimalBackendEntry, MinimalEntryCatalogDoc, MintError,
    MintedToken, RenewalRequest, RevocationSet, TokenService,
};

fn approval_required() -> MintError {
    MintError::CoreMint(CoreMintError::Refused(ExchangeError::ApprovalRequired))
}

/// `world`'s catalog with the specialist granted the ledger's read scope, and nothing marked
/// a sink.
fn catalog_with_the_grant_alone(world: &Phase1World) -> MinimalEntryCatalogDoc {
    let mut doc = world.default_catalog_doc();
    doc.version = doc.version.checked_add(1).unwrap();
    let specialist = doc
        .agents
        .iter_mut()
        .find(|entry| entry.name == name("specialist-agent"))
        .unwrap();
    specialist
        .allowed_targets
        .insert(name("ledger-mcp"), scopes(&["ledger:read"]));
    doc
}

/// The next file: the same grant, with `ledger-mcp` marked an external sink and `payments-mcp`
/// left as it is.
fn catalog_with_a_sink(world: &Phase1World) -> MinimalEntryCatalogDoc {
    let mut doc = catalog_with_the_grant_alone(world);
    doc.version = doc.version.checked_add(1).unwrap();
    doc.backends
        .iter_mut()
        .find(|backend| backend.name == name("ledger-mcp"))
        .unwrap()
        .external_sink = true;
    doc
}

fn service_on(world: &Phase1World, doc: &MinimalEntryCatalogDoc) -> TokenService {
    let mut svc = world.new_service();
    svc.update_catalog(world.sign_and_load_catalog(doc).1)
        .unwrap();
    svc
}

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

fn specialist(world: &Phase1World) -> PeerIdentity {
    tls_peer(
        &world.transport_ca,
        &spiffe("finance", "specialist-agent"),
        &pod(2),
    )
}

/// `caller`'s exchange of `root` for `scope` at `backend`.
fn exchange(
    world: &Phase1World,
    caller: &PeerIdentity,
    svc: &mut TokenService,
    root: &MintedToken,
    backend: &str,
    scope: &[&str],
) -> Result<MintedToken, MintError> {
    svc.exchange(
        ExchangeRequest {
            canonical_request: None,
            subject_token: root.compact_jws.clone(),
            caller: ExchangeCaller::Direct(caller.clone()),
            target_backend: name(backend),
            target_tool: None,
            requested_scopes: scopes(scope),
            operation_binding: None,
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
fn a_root_toward_an_external_sink_is_refused_without_opening_a_tree() {
    let world = Phase1World::new();
    let mut catalog = catalog_with_a_sink(&world);
    catalog
        .agents
        .iter_mut()
        .find(|agent| agent.name == name("planner-agent"))
        .unwrap()
        .allowed_targets
        .insert(name("ledger-mcp"), scopes(&["ledger:read"]));
    let mut svc = service_on(&world, &catalog);
    let before = svc.store_size();

    let result = svc.mint_root(
        service_root(
            &world,
            "planner-agent",
            &pod(1),
            cnf_for(b"planner"),
            "ledger-mcp",
            &["ledger:read"],
        ),
        &world.roots,
        &RevocationSet::new(),
        T0,
    );

    assert_eq!(result.err(), Some(approval_required()));
    assert_eq!(svc.store_size(), before);

    // A root directed to an agent remains available in the same catalog.
    root_to_specialist(&world, &mut svc);
    assert_eq!(svc.store_size().trees, before.trees + 1);
}

#[test]
fn an_exchange_toward_an_external_sink_is_refused_without_an_approval_and_the_tree_is_not_charged()
{
    let world = Phase1World::new();
    let mut svc = service_on(&world, &catalog_with_a_sink(&world));
    let root = root_to_specialist(&world, &mut svc);
    let specialist = specialist(&world);
    let before = (charged(&svc, &root), svc.store_size().lineages);

    // The tree has read nothing, and the service cannot know that: with no taint record to
    // read, the tree is fully tainted toward a sink, and the read-only scope is refused.
    assert_eq!(
        exchange(
            &world,
            &specialist,
            &mut svc,
            &root,
            "ledger-mcp",
            &["ledger:read"]
        )
        .err(),
        Some(approval_required())
    );
    assert_eq!((charged(&svc, &root), svc.store_size().lineages), before);

    // A backend the file does not mark is minted toward as before, under the same unknown
    // taint: the clause is about sinks alone.
    let refund = exchange(
        &world,
        &specialist,
        &mut svc,
        &root,
        "payments-mcp",
        &["payments:refund"],
    )
    .unwrap();
    assert_eq!(refund.claims.scope.to_claim(), "payments:refund");
    assert_eq!(charged(&svc, &root), before.0 + 1);
}

#[test]
fn a_file_that_marks_no_sink_refuses_nothing_and_its_bytes_do_not_change() {
    let world = Phase1World::new();
    let doc = world.default_catalog_doc();
    assert!(doc.backends.iter().all(|backend| !backend.external_sink));
    // The member is absent from the signed payload when false, so a file signed before the
    // member existed verifies unchanged, and one written without it reads as marking none.
    let ledger = serde_json::to_value(&doc.backends[1]).unwrap();
    assert!(ledger.get("external_sink").is_none());
    let read: MinimalBackendEntry = serde_json::from_value(ledger).unwrap();
    assert!(!read.external_sink);

    // With the grant and no mark, the read toward the ledger is minted.
    let mut svc = service_on(&world, &catalog_with_the_grant_alone(&world));
    let root = root_to_specialist(&world, &mut svc);
    let specialist = specialist(&world);
    let read = exchange(
        &world,
        &specialist,
        &mut svc,
        &root,
        "ledger-mcp",
        &["ledger:read"],
    )
    .unwrap();
    assert_eq!(read.claims.scope.to_claim(), "ledger:read");
}

#[test]
fn a_live_token_toward_a_backend_the_file_now_marks_a_sink_is_not_renewed() {
    let world = Phase1World::new();
    let mut svc = service_on(&world, &catalog_with_the_grant_alone(&world));
    let root = root_to_specialist(&world, &mut svc);
    let specialist = specialist(&world);
    let read = exchange(
        &world,
        &specialist,
        &mut svc,
        &root,
        "ledger-mcp",
        &["ledger:read"],
    )
    .unwrap();

    // The next file marks the ledger a sink and withdraws no grant. The live token is not
    // renewed: the tree may have read anything since the mint, and the service cannot see it.
    svc.update_catalog(world.sign_and_load_catalog(&catalog_with_a_sink(&world)).1)
        .unwrap();
    let before = (charged(&svc, &root), svc.store_size().lineages);
    let later = T0.plus(Duration::from_secs(5));
    let renew = |svc: &mut TokenService, token: &MintedToken, backend: &str, caller| {
        svc.renew(
            RenewalRequest {
                current_token: token.compact_jws.clone(),
                target_backend: name(backend),
                caller,
            },
            &world.roots,
            &RevocationSet::new(),
            later,
        )
    };
    assert_eq!(
        renew(&mut svc, &read, "ledger-mcp", specialist.clone()).err(),
        Some(approval_required())
    );
    assert_eq!((charged(&svc, &root), svc.store_size().lineages), before);

    // A token in the same tree toward a backend the file marks nothing of is renewed as
    // before: the planner's root, by the edge within the renewal window.
    let renewed = renew(&mut svc, &root, "specialist-agent", edge_peer(&world)).unwrap();
    assert_eq!(renewed.claims.scope.to_claim(), "a2a:invoke");
    assert_eq!(charged(&svc, &root), before.0 + 1);
}

struct ScopedTaintSource {
    expected_tenant: tatarus_core::Namespace,
    expected_tree: tatarus_core::Txn,
    view: tatarus_core::TaintView,
}

impl tatarus_token_service::TaintSource for ScopedTaintSource {
    fn taint_view(
        &self,
        tenant: &tatarus_core::Namespace,
        tree: &tatarus_core::Txn,
        _now: tatarus_core::UnixMillis,
    ) -> tatarus_core::TaintView {
        if tenant == &self.expected_tenant && tree == &self.expected_tree {
            self.view
        } else {
            tatarus_core::TaintView::Unknown
        }
    }
}

#[test]
fn a_live_taint_source_permits_a_verified_clean_tree_and_blocks_tainted_or_cross_tenant_trees() {
    use std::sync::Arc;
    use tatarus_core::{Namespace, TaintFlags, TaintView};

    let world = Phase1World::new();
    let mut svc = service_on(&world, &catalog_with_a_sink(&world));
    let root = root_to_specialist(&world, &mut svc);
    let specialist = specialist(&world);

    // 1. Cross-tenant clean record (`other` instead of `finance`) fails closed.
    svc.set_taint_source(Arc::new(ScopedTaintSource {
        expected_tenant: Namespace::parse("other").unwrap(),
        expected_tree: root.claims.txn.clone(),
        view: TaintView::Known(TaintFlags::CLEAN),
    }));
    assert_eq!(
        exchange(
            &world,
            &specialist,
            &mut svc,
            &root,
            "ledger-mcp",
            &["ledger:read"]
        )
        .err(),
        Some(approval_required())
    );

    // 2. Tainted record (`untrusted_content` + `sensitive_data`) blocks sink.
    svc.set_taint_source(Arc::new(ScopedTaintSource {
        expected_tenant: Namespace::parse("finance").unwrap(),
        expected_tree: root.claims.txn.clone(),
        view: TaintView::Known(TaintFlags::ALL),
    }));
    assert_eq!(
        exchange(
            &world,
            &specialist,
            &mut svc,
            &root,
            "ledger-mcp",
            &["ledger:read"]
        )
        .err(),
        Some(approval_required())
    );

    // 3. Verified clean record for the exact `(finance, txn)` permits exchange.
    svc.set_taint_source(Arc::new(ScopedTaintSource {
        expected_tenant: Namespace::parse("finance").unwrap(),
        expected_tree: root.claims.txn.clone(),
        view: TaintView::Known(TaintFlags::CLEAN),
    }));
    let read = exchange(
        &world,
        &specialist,
        &mut svc,
        &root,
        "ledger-mcp",
        &["ledger:read"],
    )
    .unwrap();
    assert_eq!(read.claims.scope.to_claim(), "ledger:read");

    // 4. Reverting to `UnknownTaintSource` immediately restores fail-closed refusal.
    svc.set_taint_source(Arc::new(tatarus_token_service::UnknownTaintSource));
    assert_eq!(
        exchange(
            &world,
            &specialist,
            &mut svc,
            &root,
            "ledger-mcp",
            &["ledger:read"]
        )
        .err(),
        Some(approval_required())
    );
}

struct MultiTenantTaintSource {
    views: std::collections::BTreeMap<
        (tatarus_core::Namespace, tatarus_core::Txn),
        tatarus_core::TaintView,
    >,
}

impl tatarus_token_service::TaintSource for MultiTenantTaintSource {
    fn taint_view(
        &self,
        tenant: &tatarus_core::Namespace,
        tree: &tatarus_core::Txn,
        _now: tatarus_core::UnixMillis,
    ) -> tatarus_core::TaintView {
        self.views
            .get(&(tenant.clone(), tree.clone()))
            .copied()
            .unwrap_or(tatarus_core::TaintView::Unknown)
    }
}

#[test]
fn cross_namespace_delegation_cannot_launder_upstream_taint_toward_external_sink() {
    use std::collections::BTreeMap;
    use std::sync::Arc;
    use tatarus_core::{Namespace, TaintFlags, TaintView};

    let world = Phase1World::new();
    let mut doc = catalog_with_a_sink(&world);
    doc.version = doc.version.checked_add(1).unwrap();
    let shared_ns = Namespace::parse("shared").unwrap();
    let finance_ns = Namespace::parse("finance").unwrap();
    let sub_agent = doc
        .agents
        .iter_mut()
        .find(|entry| entry.name == name("sub-specialist"))
        .unwrap();
    sub_agent.namespace = shared_ns.clone();
    sub_agent.spiffe_id = spiffe("shared", "sub-specialist");

    let mut svc = service_on(&world, &doc);
    let root = root_to_specialist(&world, &mut svc);
    let specialist_peer = specialist(&world);
    let delegated = exchange(
        &world,
        &specialist_peer,
        &mut svc,
        &root,
        "sub-specialist",
        &["a2a:invoke"],
    )
    .unwrap();
    let sub_peer = tls_peer(
        &world.transport_ca,
        &spiffe("shared", "sub-specialist"),
        &pod(3),
    );

    // Leaf actor's namespace (`shared`) is clean, but upstream actor's
    // namespace (`finance`) is tainted. Exchange toward an external sink must
    // refuse rather than laundering the upstream taint.
    svc.set_taint_source(Arc::new(MultiTenantTaintSource {
        views: BTreeMap::from([
            (
                (shared_ns.clone(), delegated.claims.txn.clone()),
                TaintView::Known(TaintFlags::CLEAN),
            ),
            (
                (finance_ns.clone(), delegated.claims.txn.clone()),
                TaintView::Known(TaintFlags::ALL),
            ),
        ]),
    }));
    assert_eq!(
        exchange(
            &world,
            &sub_peer,
            &mut svc,
            &delegated,
            "ledger-mcp",
            &["ledger:read"]
        )
        .err(),
        Some(approval_required())
    );

    // If upstream namespace has no observation (`Unknown`), still fail closed.
    svc.set_taint_source(Arc::new(MultiTenantTaintSource {
        views: BTreeMap::from([(
            (shared_ns.clone(), delegated.claims.txn.clone()),
            TaintView::Known(TaintFlags::CLEAN),
        )]),
    }));
    assert_eq!(
        exchange(
            &world,
            &sub_peer,
            &mut svc,
            &delegated,
            "ledger-mcp",
            &["ledger:read"]
        )
        .err(),
        Some(approval_required())
    );

    // Only when every namespace in the delegation chain reports CLEAN may the
    // external-sink exchange proceed without an approval.
    svc.set_taint_source(Arc::new(MultiTenantTaintSource {
        views: BTreeMap::from([
            (
                (shared_ns, delegated.claims.txn.clone()),
                TaintView::Known(TaintFlags::CLEAN),
            ),
            (
                (finance_ns, delegated.claims.txn.clone()),
                TaintView::Known(TaintFlags::CLEAN),
            ),
        ]),
    }));
    let minted = exchange(
        &world,
        &sub_peer,
        &mut svc,
        &delegated,
        "ledger-mcp",
        &["ledger:read"],
    )
    .unwrap();
    assert_eq!(minted.claims.scope.to_claim(), "ledger:read");
}
