//! The engine port as the binary builds it: a `tatarus-engine`
//! `DecisionEngine` over the store of a signed platform bundle and the
//! tools of a signed Registry, deciding `tools/call`s as gates 4 to 7 do.
//!
//! The adapter has no taint source yet and passes `TaintView::Unknown`
//! (known-limits `GW-9`). Since the Engine's `INV-11` changes, a hold whose
//! approver is the user in `sub` is then a `policy_error` refusal rather
//! than a pause; the tests pin that, that an in-policy call is allowed, and
//! that the floor refuses an amount over its threshold on its own rule.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod support;

use std::collections::BTreeSet;
use std::sync::Arc;

use support::world::{Keys, bundle, keys, registry_with};
use support::{TOOL, TXN, now, route_facts, spiffe};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    AutonomyLevel, BackendName, KeyCustody, PersonId, Reason, ResourceUri, ScopeName, Stage,
    Subject, SystemClock, ToolName, TraceId, TrustTier, Txn,
};
use tatarus_crypto::sha256;
use tatarus_gateway::adapters::engine::{EnginePolicy, PrincipalDefaults, load_bundle};
use tatarus_gateway::adapters::registry::RegistryCatalog;
use tatarus_gateway::{Catalog, Decision, DecisionRequest, PolicyEngine, VerifiedToken};
use tatarus_pep::{Caller, TargetKind, TokenFacts};
use tatarus_registry::{AgentEntry, Grant, Registry};
use tatarus_trust::VersionGuard;

const SCOPE: &str = "payments:refund";

fn agent_id() -> tatarus_core::SpiffeId {
    spiffe("ns/finance/sa/refund-agent")
}

/// The engine port over the signed bundle and a Registry that lists the
/// calling agent with a grant of the refund scope.
fn engine(keys: &Keys, dir: &std::path::Path) -> (EnginePolicy, Arc<RegistryCatalog>) {
    let roots = &keys.pki.roots;
    let envelope = bundle(keys, &[&keys.alice, &keys.bob]);
    let loaded = load_bundle(
        &canonical_bytes_of(&envelope).unwrap(),
        roots.trust_domain(),
        roots,
        &dir.join("policy-version.json"),
        now(),
    )
    .unwrap();
    let mut agent = AgentEntry::new(
        BackendName::parse("refund-agent").unwrap(),
        agent_id(),
        ResourceUri::parse("https://agents.internal/refund").unwrap(),
        PersonId::parse("person:alice01").unwrap(),
    );
    agent.grants = vec![Grant {
        backend: BackendName::parse("payments-mcp").unwrap(),
        scopes: vec![
            ScopeName::parse(SCOPE).unwrap(),
            ScopeName::parse("payments:notify").unwrap(),
        ],
    }];
    let registry = Registry::load(
        &canonical_bytes_of(&registry_with(keys, vec![agent])).unwrap(),
        roots,
        &VersionGuard::open(&dir.join("registry-version.json")).unwrap(),
        now(),
    )
    .unwrap();
    let catalog = Arc::new(RegistryCatalog::new(registry));
    let engine = EnginePolicy::new(
        loaded.store,
        Arc::clone(&catalog),
        "corp".to_owned(),
        PrincipalDefaults {
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
            key_custody: KeyCustody::Hardware,
        },
        Arc::new(SystemClock),
    )
    .unwrap();
    (engine, catalog)
}

fn decide(
    engine: &EnginePolicy,
    catalog: &RegistryCatalog,
    tool: &str,
    arguments: &str,
) -> Decision {
    let arguments =
        tatarus_canon::parse(arguments.as_bytes(), &tatarus_canon::Limits::DEFAULT).unwrap();
    let arguments_json = canonical_bytes_of(&arguments).unwrap();
    let facts = TokenFacts::new(
        Txn::parse(TXN).unwrap(),
        Subject::parse("usr_7f3a9c01b2d4e6f8").unwrap(),
    );
    let verified = VerifiedToken {
        facts: facts.clone(),
        hops_left: 2,
        scope: BTreeSet::from([
            ScopeName::parse(SCOPE).unwrap(),
            ScopeName::parse("payments:notify").unwrap(),
        ]),
    };
    let caller = Caller::Workload {
        id: agent_id(),
        instance: None,
    };
    // The tool's facts as gate 1 reads them from the Registry: the backend
    // records no `agentic`, so calling it reads as calling an agent.
    let route = route_facts();
    let tool = catalog
        .tool(&route, &ToolName::parse(tool).unwrap())
        .unwrap();
    assert_eq!(tool.target.kind, TargetKind::Agent);
    engine
        .decide(&DecisionRequest {
            trace_id: &TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap(),
            caller: Some(&caller),
            token: Some(&facts),
            verified: Some(&verified),
            route: &route,
            tool: &tool,
            arguments_json: &arguments_json,
            body_digest: &sha256(&arguments_json),
        })
        .unwrap()
}

#[test]
fn the_engine_port_allows_in_policy_calls_and_the_floor_refuses_over_its_threshold() {
    let keys = keys();
    let dir = tempfile::tempdir().unwrap();
    let (engine, catalog) = engine(&keys, dir.path());

    let refund = decide(
        &engine,
        &catalog,
        TOOL,
        r#"{"invoice_id":"inv-1","amount_usd":25}"#,
    );
    assert!(matches!(refund, Decision::Allow { .. }), "{refund:?}");
    // An external sink is allowed too: the bundle declares no sink labels,
    // so there is no label an approval would have to release.
    let receipt = decide(
        &engine,
        &catalog,
        "send_receipt",
        r#"{"invoice_id":"inv-1","note":"Refunded 25 USD","amount_usd":25}"#,
    );
    assert!(matches!(receipt, Decision::Allow { .. }), "{receipt:?}");

    let Decision::Refuse(refusal) = decide(
        &engine,
        &catalog,
        TOOL,
        r#"{"invoice_id":"inv-1","amount_usd":5000}"#,
    ) else {
        panic!("over the floor's threshold");
    };
    assert_eq!(refusal.reason, Reason::PolicyDenied);
    assert_eq!(refusal.stage, Stage::Authorize);
}

#[test]
fn a_self_approval_hold_on_a_tree_of_unknown_taint_is_a_policy_error_not_a_pause() {
    let keys = keys();
    let dir = tempfile::tempdir().unwrap();
    let (engine, catalog) = engine(&keys, dir.path());
    // 600 USD meets the floor's `@approvers("self")` rule. The adapter
    // cannot show the tree's taint (`TaintView::Unknown`), and the user in
    // `sub` never approves on a tree that may have read untrusted content
    // (`INV-11`): the call is refused, not held.
    let Decision::Refuse(refusal) = decide(
        &engine,
        &catalog,
        TOOL,
        r#"{"invoice_id":"inv-1","amount_usd":600}"#,
    ) else {
        panic!("a self-approval hold on unknown taint is refused");
    };
    assert_eq!(refusal.reason, Reason::PolicyError);
    assert_eq!(refusal.stage, Stage::Authorize);
}
