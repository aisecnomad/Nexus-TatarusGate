//! [`RegistryRoutes`] over a loaded, two-reviewer-signed Registry.
//!
//! The token exchange is asked for a backend's name and a tool's scope, and the Registry knows
//! them by resource URI and by tool. What matters is what the lookup refuses: an audience that is
//! not a backend the Token Service exchanges for, and a tool whose backend is quarantined.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use tatarus_canon::{Limits, Value, canonical_bytes_of, parse_as};
use tatarus_core::{
    ActionClass, ActionClasses, BackendName, Clock, Effect, KeyCustody, ManualClock, Namespace,
    OperationId, PersonId, PodUid, ResourceUri, ScopeName, Sha256Digest, SpiffeId, Subject,
    ToolName, TraceId, TrustDomain, TrustTier, Txn, UnixMillis,
};
use tatarus_crypto::{RootKeyClass, SignatureAlgorithm, Signer, SigningKey, sha256};
use tatarus_envoy::TokenExchangeRequest;
use tatarus_extproc::{ExchangeRoutes, RegistryRoutes};
use tatarus_pep::{Caller, PresentedToken, Target, TargetKind, TokenFacts};
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    AgentEntry, BackendEntry, ImageRepository, Registry, RegistryFile, RemoteSaasMcpEntry,
    ReviewPolicy, ToolEntry, UndoEvidence, sign_registry,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoot, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard,
};
use tempfile::TempDir;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const DOMAIN: &str = "prod.tatarus.internal";
const REVIEW_AFTER: Duration = Duration::from_secs(30 * 24 * 60 * 60);
const VALID_FOR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

fn name(text: &str) -> BackendName {
    BackendName::parse(text).unwrap()
}

fn uri(text: &str) -> ResourceUri {
    ResourceUri::parse(text).unwrap()
}

fn tool(text: &str) -> ToolName {
    ToolName::parse(text).unwrap()
}

fn definition(tool_name: &str) -> Value {
    parse_as(
        format!(
            r#"{{"name":"{tool_name}","description":"Read a record.","inputSchema":{{"type":"object"}}}}"#
        )
        .as_bytes(),
        &Limits::DEFAULT,
    )
    .unwrap()
}

fn approved(tool_name: &str, scope: &str) -> ToolEntry {
    let approved = definition(tool_name);
    ToolEntry::new(
        tool(tool_name),
        approved.clone(),
        pin_tool_definition(&approved).unwrap(),
        ScopeName::parse(scope).unwrap(),
    )
    .with_action_classes(vec![ActionClass::InternalRecord])
    .with_effect(Effect::ReadOnly)
}

fn backend(backend_name: &str, resource: &str, tier: u8, agentic: bool) -> BackendEntry {
    let mut entry = BackendEntry::new(
        name(backend_name),
        Namespace::parse("finance").unwrap(),
        SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/finance/sa/{backend_name}")).unwrap(),
        format!("{backend_name}.finance.svc.cluster.local:8443"),
        uri(resource),
    )
    .with_agentic(agentic)
    .with_trust_tier(TrustTier::new(tier).unwrap());
    entry.tools = vec![approved("get_invoice", "payments:read")];
    entry
}

/// A Registry with: `erp`, an internal backend that serves `get_invoice`; `legacy`, an untrusted
/// one whose review falls due at `T0 + REVIEW_AFTER`, after which it is quarantined; `planner`,
/// a backend registered as agentic; and `saas`, a third-party server on the `remote_saas_mcp`
/// track.
fn registry() -> (TempDir, Registry) {
    let owner = PersonId::parse("person:7f3a9c01").unwrap();
    let mut legacy = backend("legacy", "https://legacy.internal/mcp", 3, false);
    legacy = legacy.with_review(ReviewPolicy::new(owner, T0.plus(REVIEW_AFTER)));
    let mut saas = RemoteSaasMcpEntry::new(
        name("saas"),
        Namespace::parse("finance").unwrap(),
        "https://mcp.saas.example",
        uri("https://mcp.saas.example/v1"),
    )
    .with_pinned_tls_spki_sha256(Sha256Digest::from_bytes([0xAA; 32]))
    .with_trust_tier(TrustTier::new(3).unwrap())
    .with_review(ReviewPolicy::new(
        PersonId::parse("person:7f3a9c01").unwrap(),
        T0.plus(REVIEW_AFTER),
    ));
    saas.tools = vec![approved("get_invoice", "payments:read")];
    let file = RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0)
        .with_backend(backend("erp", "https://erp.internal/mcp", 1, false))
        .with_backend(legacy)
        .with_backend(backend("planner", "https://planner.internal/mcp", 1, true))
        .with_remote_saas_mcp(saas);

    let dir = TempDir::new().unwrap();
    let root_issuer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let not_after = T0.plus(VALID_FOR);
    let roots_doc = TrustRootsDocument {
        schema: TRUST_ROOTS_SCHEMA.to_owned(),
        version: 1,
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        custody: KeyCustody::Hardware,
        roots: vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: root_issuer.public_key(),
            not_before: T0,
            not_after,
        }],
        signers: vec![
            TrustSigner {
                subject: PersonId::parse("person:7f3a9c01").unwrap(),
                key: reviewer_a.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:7f3a9c02").unwrap(),
                key: reviewer_b.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after,
            },
        ],
    };
    let roots_bytes = canonical_bytes_of(&roots_doc).unwrap();
    let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();
    let signers: [&dyn Signer; 2] = [&reviewer_a, &reviewer_b];
    let signed = sign_registry(&file, &signers).unwrap();
    let signed_bytes = canonical_bytes_of(&signed).unwrap();
    let guard = VersionGuard::open(&dir.path().join("versions")).unwrap();
    let registry = Registry::load(&signed_bytes, &roots, &guard, T0).unwrap();
    (dir, registry)
}

fn routes() -> (TempDir, Arc<ManualClock>, RegistryRoutes) {
    let (dir, registry) = registry();
    let clock = Arc::new(ManualClock::new(T0));
    let routes = RegistryRoutes::new(Arc::new(registry), clock.clone());
    (dir, clock, routes)
}

#[test]
fn a_backend_resolves_to_its_name_and_its_tool_to_the_one_scope_that_covers_it() {
    let (_dir, _clock, routes) = routes();
    assert_eq!(
        routes.backend_of(&uri("https://erp.internal/mcp")),
        Some(name("erp"))
    );
    assert_eq!(
        routes.scope_of(&name("erp"), &tool("get_invoice")),
        Some(ScopeName::parse("payments:read").unwrap())
    );
}

#[test]
fn what_the_registry_does_not_know_resolves_to_nothing() {
    let (_dir, _clock, routes) = routes();
    // A spelling of a registered URI that is not the registered one is another resource.
    assert_eq!(routes.backend_of(&uri("https://erp.internal/mcp/v2")), None);
    assert_eq!(
        routes.backend_of(&uri("https://elsewhere.internal/mcp")),
        None
    );
    assert_eq!(
        routes.scope_of(&name("erp"), &tool("delete_everything")),
        None
    );
    assert_eq!(routes.scope_of(&name("nobody"), &tool("get_invoice")), None);
}

#[test]
fn an_agentic_backend_and_a_third_party_server_are_not_exchanged_for() {
    let (_dir, _clock, routes) = routes();
    // Calling an agentic backend is a delegation, which needs the agent's own proof and is not
    // this path.
    assert_eq!(
        routes.backend_of(&uri("https://planner.internal/mcp")),
        None
    );
    // A `remote_saas_mcp` server holds no Token Service audience: it is called with the
    // credential its own route's broker injects.
    assert_eq!(routes.backend_of(&uri("https://mcp.saas.example/v1")), None);
}

#[test]
fn a_tool_of_a_quarantined_backend_has_no_scope_from_the_day_its_review_is_due() {
    let (_dir, clock, routes) = routes();
    assert!(
        routes
            .scope_of(&name("legacy"), &tool("get_invoice"))
            .is_some(),
        "before the review is due the tool is in force"
    );
    clock.set(T0.plus(REVIEW_AFTER));
    assert_eq!(clock.now(), T0.plus(REVIEW_AFTER));
    assert_eq!(
        routes.scope_of(&name("legacy"), &tool("get_invoice")),
        None,
        "an untrusted backend whose review lapsed is quarantined, and so is its scope"
    );
    // The backend still resolves by URI; it is the tool's scope that is withheld, so the
    // exchange is refused at the scope and not at the audience.
    assert_eq!(
        routes.backend_of(&uri("https://legacy.internal/mcp")),
        Some(name("legacy"))
    );
    // A backend with no review lapse is unaffected.
    assert!(
        routes
            .scope_of(&name("erp"), &tool("get_invoice"))
            .is_some()
    );
}

fn reversible_tool(tool_name: &str, scope: &str) -> ToolEntry {
    let approved = definition(tool_name);
    ToolEntry::new(
        tool(tool_name),
        approved.clone(),
        pin_tool_definition(&approved).unwrap(),
        ScopeName::parse(scope).unwrap(),
    )
    .with_action_classes(vec![ActionClass::InternalRecord])
    .with_effect(Effect::Additive)
    .with_idempotent(true)
}

#[test]
fn reversible_write_scope_is_opt_in_and_refuses_unsafe_tools() {
    let owner = PersonId::parse("person:7f3a9c01").unwrap();
    let image = sha256(b"records-image");
    let review_due = T0.plus(REVIEW_AFTER);
    let undo = reversible_tool("retract_note", "records:retract")
        .with_effect(Effect::Destructive)
        .with_idempotent(false);
    let mut write = reversible_tool("append_note", "records:append");
    write.preview_supported = Some(true);
    write.backend_enforces_preview_digest = true;
    write.idempotency_key_argument = Some("idempotency_key".to_owned());
    write.undo_tool = Some(undo.name.clone());
    write.undo_evidence = Some(UndoEvidence {
        conformance_report: sha256(b"append and retract"),
        forward_pin: write.pin.clone(),
        undo_pin: undo.pin.clone(),
        image_digest: image,
        review_due_at: review_due,
    });
    let mut unsafe_write = reversible_tool("wipe_note", "records:append");
    unsafe_write.preview_supported = Some(true);
    unsafe_write.backend_enforces_preview_digest = true;
    unsafe_write.idempotency_key_argument = Some("idempotency_key".to_owned());

    let mut backend = backend("records", "https://records.internal/mcp", 1, false)
        .with_image(
            ImageRepository::parse("registry.example/records").unwrap(),
            image,
        )
        .with_review(ReviewPolicy::new(owner.clone(), review_due));
    backend.tools = vec![write, undo, unsafe_write];
    let agent = AgentEntry::new(
        name("agent"),
        SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/finance/sa/agent")).unwrap(),
        uri("https://agent.internal/mcp"),
        owner,
    )
    .with_trust_tier(TrustTier::new(1).unwrap());
    let file = RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0)
        .with_backend(backend)
        .with_agent(agent);

    let dir = TempDir::new().unwrap();
    let root_issuer = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let reviewer_a = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let reviewer_b = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
    let not_after = T0.plus(VALID_FOR);
    let roots_doc = TrustRootsDocument {
        schema: TRUST_ROOTS_SCHEMA.to_owned(),
        version: 1,
        trust_domain: TrustDomain::parse(DOMAIN).unwrap(),
        custody: KeyCustody::Hardware,
        roots: vec![TrustRoot {
            class: RootKeyClass::Issuer,
            key: root_issuer.public_key(),
            not_before: T0,
            not_after,
        }],
        signers: vec![
            TrustSigner {
                subject: PersonId::parse("person:7f3a9c01").unwrap(),
                key: reviewer_a.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after,
            },
            TrustSigner {
                subject: PersonId::parse("person:7f3a9c02").unwrap(),
                key: reviewer_b.public_key(),
                roles: BTreeSet::from([Role::RegistryReviewer]),
                not_after,
            },
        ],
    };
    let roots_bytes = canonical_bytes_of(&roots_doc).unwrap();
    let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();
    let signers: [&dyn Signer; 2] = [&reviewer_a, &reviewer_b];
    let signed = sign_registry(&file, &signers).unwrap();
    let signed_bytes = canonical_bytes_of(&signed).unwrap();
    let guard = VersionGuard::open(&dir.path().join("versions")).unwrap();
    let registry = Arc::new(Registry::load(&signed_bytes, &roots, &guard, T0).unwrap());
    let clock = Arc::new(ManualClock::new(T0));
    let closed = RegistryRoutes::new(Arc::clone(&registry), clock.clone());
    let open = closed.clone().with_reversible_writes(true);

    let caller = Caller::Workload {
        id: SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/finance/sa/agent")).unwrap(),
        instance: Some(PodUid::parse("pod-00000000-0000-4000-8000-0000000000a1").unwrap()),
    };
    let facts = TokenFacts::new(
        Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
        Subject::parse("usr_0123456789abcdef").unwrap(),
    );
    let audience = uri("https://records.internal/mcp");
    let digest = sha256(b"request");
    let target = Target {
        audience: Some(audience.clone()),
        kind: TargetKind::Tool,
        classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
        effect: Effect::Additive,
    };
    let operation = OperationId::from_random([7; 16]);
    let trace = TraceId::parse("00112233445566778899aabbccddeeff").unwrap();
    let request = TokenExchangeRequest {
        operation: &operation,
        request_digest: &digest,
        policy_version: digest,
        registry_version: 1,
        target: &target,
        audience: &audience,
        caller: Some(&caller),
        subject_token: Some(PresentedToken::new("token")),
        token: Some(&facts),
        sender_cnf_thumbprint: &digest,
        hops_left: 1,
        trace_id: &trace,
    };

    assert_eq!(
        closed.reversible_write_scope(&name("records"), &tool("append_note"), &request),
        None,
        "the default read path must not admit a reversible write"
    );
    assert_eq!(
        open.reversible_write_scope(&name("records"), &tool("append_note"), &request),
        Some(ScopeName::parse("records:append").unwrap())
    );
    assert_eq!(
        open.scope_of(&name("records"), &tool("append_note")),
        None,
        "scope_of stays read-only even when reversible writes are enabled"
    );
    assert_eq!(
        open.reversible_write_scope(&name("records"), &tool("wipe_note"), &request),
        None,
        "an additive tool without undo evidence stays irreversible"
    );
    assert_eq!(
        open.reversible_write_scope(&name("records"), &tool("retract_note"), &request),
        None
    );
    let no_pod = Caller::Workload {
        id: caller_id(),
        instance: None,
    };
    let unbound = TokenExchangeRequest {
        caller: Some(&no_pod),
        ..request.clone()
    };
    assert_eq!(
        open.reversible_write_scope(&name("records"), &tool("append_note"), &unbound),
        None
    );
}

fn caller_id() -> SpiffeId {
    SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/finance/sa/agent")).unwrap()
}
