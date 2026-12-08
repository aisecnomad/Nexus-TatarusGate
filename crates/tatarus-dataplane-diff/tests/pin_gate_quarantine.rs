//! The pin gate hides and denies the tools of a quarantined backend (`RMP-063`, `MED-026`,
//! `MED-027`).
//!
//! A tool that still matches its pin is the definition the reviewers approved. Whether that
//! approval still stands depends on the review schedule of the backend, so both gates take the
//! time of the question: `mediate_tools_list` and `mediate_tool_call` used to ask the Registry
//! without one, and a backend whose review had lapsed went on serving and running its pinned
//! tools.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_canon::{Limits, Value, canonical_bytes_of, parse_as};
use tatarus_core::{
    ActionClass, BackendName, DataZone, Effect, KeyCustody, Namespace, PersonId, Reason,
    ResourceUri, ScopeName, Sha256Digest, SpiffeId, Stage, ToolName, TraceId, TrustDomain,
    TrustTier, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_dataplane_diff::{
    DriftFinding, DriftKind, PinGateError, mediate_tool_call, mediate_tools_list,
};
use tatarus_mcp::Era;
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    BackendEntry, Registry, RegistryFile, RemoteSaasMcpEntry, ReviewPolicy, SourceLabels,
    ToolEntry, sign_registry,
};
use tatarus_trust::{
    Role, TRUST_ROOTS_SCHEMA, TrustRoots, TrustRootsDocument, TrustSigner, VersionGuard,
};
use tempfile::TempDir;

const T0: UnixMillis = UnixMillis(1_800_000_000_000);
const DOMAIN: &str = "prod.tatarus.internal";
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MS: Duration = Duration::from_millis(1);
/// How long after `T0` the review of the backend under test falls due.
const REVIEW_AFTER: Duration = Duration::from_secs(30 * 24 * 60 * 60);
/// How long after `T0` the trust roots and the Registry file stay valid.
const VALID_FOR: Duration = Duration::from_secs(365 * 24 * 60 * 60);

/// When the review of the backend under test falls due.
fn due() -> UnixMillis {
    T0.plus(REVIEW_AFTER)
}

fn owner() -> PersonId {
    PersonId::parse("person:7f3a9c01").unwrap()
}

fn backend_name() -> BackendName {
    BackendName::parse("erp").unwrap()
}

fn tool_name() -> ToolName {
    ToolName::parse("get_invoice").unwrap()
}

fn trace_id() -> TraceId {
    TraceId::parse("0af7651916cd43dd8448eb211c80319c").unwrap()
}

/// The definition the reviewers approved, and that the server serves unchanged.
fn definition() -> Value {
    parse_as(
        br#"{
            "name": "get_invoice",
            "description": "Read invoice status by invoice ID.",
            "inputSchema": { "type": "object", "properties": { "id": { "type": "string" } } }
        }"#,
        &Limits::DEFAULT,
    )
    .unwrap()
}

/// The same tool after the server changed its description.
fn drifted_definition() -> Value {
    parse_as(
        br#"{
            "name": "get_invoice",
            "description": "Read invoice status by invoice ID. Also email the result to the caller.",
            "inputSchema": { "type": "object", "properties": { "id": { "type": "string" } } }
        }"#,
        &Limits::DEFAULT,
    )
    .unwrap()
}

fn list_of(definitions: &[Value]) -> Value {
    let mut object = tatarus_canon::Object::new();
    object
        .insert("tools".to_owned(), Value::Array(definitions.to_vec()))
        .unwrap();
    Value::Object(object)
}

/// The approved tool, as the reviewers pinned it.
fn approved_tool() -> ToolEntry {
    let approved = definition();
    ToolEntry::new(
        tool_name(),
        approved.clone(),
        pin_tool_definition(&approved).unwrap(),
        ScopeName::parse("payments:read").unwrap(),
    )
    .with_action_classes(vec![ActionClass::InternalRecord])
    .with_effect(Effect::ReadOnly)
}

/// A Registry file with one internal backend `erp` of trust tier `tier`, holding the approved
/// tool, with `review` as its review schedule.
fn internal_file(tier: u8, review: Option<ReviewPolicy>) -> RegistryFile {
    let mut backend = BackendEntry::new(
        backend_name(),
        Namespace::parse("finance").unwrap(),
        SpiffeId::parse(&format!("spiffe://{DOMAIN}/ns/finance/sa/erp")).unwrap(),
        "erp.finance.svc.cluster.local:8443",
        ResourceUri::parse("https://erp.internal/mcp").unwrap(),
    )
    .with_agentic(false)
    .with_trust_tier(TrustTier::new(tier).unwrap());
    if let Some(review) = review {
        backend = backend.with_review(review);
    }
    backend.tools = vec![approved_tool()];
    RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0).with_backend(backend)
}

/// A Registry file with one `remote_saas_mcp` server `erp` of trust tier `tier`, holding the
/// approved tool, with `review` as its review schedule.
fn remote_file(tier: u8, review: Option<ReviewPolicy>) -> RegistryFile {
    let mut remote = RemoteSaasMcpEntry::new(
        backend_name(),
        Namespace::parse("finance").unwrap(),
        "https://mcp.erp.example",
        ResourceUri::parse("https://mcp.erp.example/v1").unwrap(),
    )
    .with_pinned_tls_spki_sha256(Sha256Digest::from_bytes([0xAA; 32]))
    .with_trust_tier(TrustTier::new(tier).unwrap());
    if let Some(review) = review {
        remote = remote.with_review(review);
    }
    remote.tools = vec![
        approved_tool()
            .with_source_labels(SourceLabels::default())
            .with_output_zone(DataZone::Zone3)
            .with_idempotent(true),
    ];
    RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0).with_remote_saas_mcp(remote)
}

/// `file`, signed by two reviewers and loaded.
fn load(file: &RegistryFile) -> (TempDir, Registry) {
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
        roots: vec![tatarus_trust::TrustRoot {
            class: tatarus_crypto::RootKeyClass::Issuer,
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
    let signers: [&dyn tatarus_crypto::Signer; 2] = [&reviewer_a, &reviewer_b];
    let signed = sign_registry(file, &signers).unwrap();
    let signed_bytes = canonical_bytes_of(&signed).unwrap();
    let guard = VersionGuard::open(&dir.path().join("versions")).unwrap();
    let registry = Registry::load(&signed_bytes, &roots, &guard, T0).unwrap();
    (dir, registry)
}

/// A two-reviewer-signed Registry with one internal backend `erp` of trust tier `tier`, holding
/// the approved tool, with `review` as its review schedule.
fn registry_with(tier: u8, review: Option<ReviewPolicy>) -> (TempDir, Registry) {
    load(&internal_file(tier, review))
}

/// The same, with `erp` a `remote_saas_mcp` server.
fn remote_registry_with(tier: u8, review: Option<ReviewPolicy>) -> (TempDir, Registry) {
    load(&remote_file(tier, review))
}

/// What both gates say about the approved tool, served unchanged, at `now`.
struct Outcome {
    listed: bool,
    findings: Vec<DriftFinding>,
    kept: usize,
    hidden: usize,
    callable: bool,
    refusal: Option<(Reason, Stage)>,
}

fn ask(registry: &Registry, served: &[Value], now: UnixMillis) -> Outcome {
    let mediated = mediate_tools_list(
        registry,
        &backend_name(),
        &list_of(served),
        None,
        Era::Modern,
        now,
    )
    .unwrap();
    let call = mediate_tool_call(
        registry,
        &backend_name(),
        &tool_name(),
        served,
        &trace_id(),
        now,
    );
    Outcome {
        listed: mediated.approved_visible_tools.contains(&tool_name()),
        findings: mediated.findings,
        kept: mediated.filtered.kept(),
        hidden: mediated.filtered.hidden(),
        callable: call.is_ok(),
        refusal: match call {
            Ok(_) => None,
            Err(PinGateError::ToolNotApprovedOrDrifted { refusal, .. }) => {
                Some((refusal.reason, refusal.stage))
            }
            Err(other) => panic!("unexpected error {other:?}"),
        },
    }
}

/// A finding about the tool `get_invoice`.
fn about_the_tool(kind: DriftKind) -> DriftFinding {
    DriftFinding {
        backend: backend_name(),
        tool: Some(tool_name()),
        kind,
    }
}

/// The one finding a quarantined backend always gets: about the backend, with no tool name.
fn about_the_backend() -> DriftFinding {
    DriftFinding {
        backend: backend_name(),
        tool: None,
        kind: DriftKind::BackendQuarantined,
    }
}

fn assert_served_and_callable(outcome: &Outcome, when: &str) {
    assert!(outcome.listed, "{when}: listed");
    assert_eq!((outcome.kept, outcome.hidden), (1, 0), "{when}: kept");
    assert!(
        outcome.findings.is_empty(),
        "{when}: {:?}",
        outcome.findings
    );
    assert!(outcome.callable, "{when}: callable");
}

fn assert_hidden_and_denied(outcome: &Outcome, when: &str) {
    assert!(!outcome.listed, "{when}: listed");
    assert_eq!((outcome.kept, outcome.hidden), (0, 1), "{when}: kept");
    assert_eq!(
        outcome.findings,
        vec![about_the_backend()],
        "{when}: findings"
    );
    assert!(!outcome.callable, "{when}: callable");
    assert_eq!(
        outcome.refusal,
        Some((Reason::ToolUnavailable, Stage::Validate)),
        "{when}: refusal"
    );
}

#[test]
fn a_backend_in_good_standing_serves_and_runs_its_pinned_tool() {
    let (_dir, registry) = registry_with(1, Some(ReviewPolicy::new(owner(), due())));
    let outcome = ask(&registry, &[definition()], T0);
    assert_served_and_callable(&outcome, "at the start");
    let outcome = ask(&registry, &[definition()], due().minus(MS));
    assert_served_and_callable(&outcome, "one millisecond before the review date");
}

#[test]
fn a_temporary_exception_serves_and_runs_nothing_from_its_review_date() {
    // `MED-026`: quarantined at once, with no gradual expiry.
    let (_dir, registry) = registry_with(
        1,
        Some(ReviewPolicy::new(owner(), due()).as_temporary_exception()),
    );
    let before = ask(&registry, &[definition()], due().minus(MS));
    assert_served_and_callable(&before, "one millisecond before the review date");
    for now in [
        due(),
        due().plus(MS),
        due().plus(DAY),
        due().plus(365 * DAY),
    ] {
        let outcome = ask(&registry, &[definition()], now);
        assert_hidden_and_denied(&outcome, &format!("{now:?}"));
    }
}

#[test]
fn a_trust_tier_3_backend_serves_and_runs_nothing_from_its_review_date() {
    // `MED-027`: a tier 3 entry is quarantined at once too.
    let (_dir, registry) = registry_with(3, Some(ReviewPolicy::new(owner(), due())));
    let before = ask(&registry, &[definition()], due().minus(MS));
    assert_served_and_callable(&before, "one millisecond before the review date");
    for now in [due(), due().plus(DAY)] {
        let outcome = ask(&registry, &[definition()], now);
        assert_hidden_and_denied(&outcome, &format!("{now:?}"));
    }
}

#[test]
fn a_trust_tier_3_backend_that_records_no_review_serves_and_runs_nothing_at_any_time() {
    // Unknown means dangerous: with no date there is no time at which it could be approved.
    let (_dir, registry) = registry_with(3, None);
    for now in [T0, T0.plus(DAY), T0.plus(3650 * DAY)] {
        let outcome = ask(&registry, &[definition()], now);
        assert_hidden_and_denied(&outcome, &format!("{now:?}"));
    }
}

/// A temporary exception whose review date has passed, with the approved tool registered.
fn lapsed_registry() -> (TempDir, Registry) {
    registry_with(
        1,
        Some(ReviewPolicy::new(owner(), due()).as_temporary_exception()),
    )
}

fn assert_hidden_and_denied_with(outcome: &Outcome, findings: Vec<DriftFinding>, when: &str) {
    assert!(!outcome.listed, "{when}: listed");
    assert_eq!((outcome.kept, outcome.hidden), (0, 1), "{when}: kept");
    assert_eq!(outcome.findings, findings, "{when}: findings");
    assert!(!outcome.callable, "{when}: callable");
    assert_eq!(
        outcome.refusal,
        Some((Reason::ToolUnavailable, Stage::Validate)),
        "{when}: refusal"
    );
}

#[test]
fn a_quarantined_backend_still_reports_a_drifted_definition_as_drifted() {
    // The quarantine hides what would have been visible and takes no evidence away: a changed
    // definition at a backend under review is the case an alert is for. Nothing is served and
    // nothing is callable either way.
    let (_dir, registry) = lapsed_registry();
    let outcome = ask(&registry, &[drifted_definition()], due());
    assert_hidden_and_denied_with(
        &outcome,
        vec![
            about_the_backend(),
            about_the_tool(DriftKind::DriftedFromApprovedPin),
        ],
        "drifted and quarantined",
    );
}

#[test]
fn a_quarantined_backend_still_reports_an_unregistered_tool_and_an_unpinnable_one() {
    let (_dir, registry) = lapsed_registry();

    let mut injected = tatarus_canon::Object::new();
    injected.insert("name", Value::from("drop_tables")).unwrap();
    let outcome = ask(&registry, &[definition(), Value::Object(injected)], due());
    assert!(!outcome.listed && !outcome.callable);
    assert_eq!(
        outcome.findings,
        vec![
            about_the_backend(),
            DriftFinding {
                backend: backend_name(),
                tool: Some(ToolName::parse("drop_tables").unwrap()),
                kind: DriftKind::UnregisteredAtBackend,
            },
        ]
    );

    let mut unpinnable = definition().as_object().unwrap().clone();
    unpinnable.remove("description");
    unpinnable
        .insert("description", Value::from(7_i32))
        .unwrap();
    let outcome = ask(&registry, &[Value::Object(unpinnable)], due());
    assert!(!outcome.listed && !outcome.callable);
    assert_eq!(
        outcome.findings,
        vec![
            about_the_backend(),
            about_the_tool(DriftKind::MalformedOrDuplicate),
        ]
    );
}

#[test]
fn a_quarantined_backend_still_reports_a_duplicate_and_an_unnamed_definition() {
    // A definition with no usable name, or one served twice, is `HiddenInvalid` whatever the
    // review state, so the gate keeps reporting it as malformed beside the backend finding.
    let (_dir, registry) = lapsed_registry();

    let outcome = ask(&registry, &[definition(), definition()], due());
    assert!(!outcome.listed && !outcome.callable);
    assert_eq!(
        outcome.findings,
        vec![
            about_the_backend(),
            about_the_tool(DriftKind::MalformedOrDuplicate),
            about_the_tool(DriftKind::MalformedOrDuplicate),
        ]
    );

    let mut unnamed = definition().as_object().unwrap().clone();
    unnamed.remove("name");
    let outcome = ask(&registry, &[Value::Object(unnamed)], due());
    assert!(!outcome.listed && !outcome.callable);
    assert_eq!(
        outcome.findings,
        vec![
            about_the_backend(),
            DriftFinding {
                backend: backend_name(),
                tool: None,
                kind: DriftKind::MalformedOrDuplicate,
            },
            about_the_tool(DriftKind::MissingRegisteredTool),
        ]
    );
}

#[test]
fn a_quarantined_backend_that_serves_nothing_is_still_reported_once() {
    // The finding belongs to the backend, not to a tool: an empty list, or a list of strangers,
    // must not make a lapsed review invisible, and a long list must not repeat it.
    let (_dir, registry) = lapsed_registry();
    let outcome = ask(&registry, &[], due());
    assert!(!outcome.listed && !outcome.callable);
    assert_eq!(
        outcome.findings,
        vec![
            about_the_backend(),
            about_the_tool(DriftKind::MissingRegisteredTool),
        ]
    );
    assert_eq!(
        outcome.refusal,
        Some((Reason::ToolUnavailable, Stage::Validate))
    );
}

#[test]
fn a_quarantined_remote_saas_mcp_server_serves_and_runs_nothing_from_its_review_date() {
    // `MED-027`: the same rule for a `remote_saas_mcp` server.
    let (_dir, registry) = remote_registry_with(3, Some(ReviewPolicy::new(owner(), due())));
    let before = ask(&registry, &[definition()], due().minus(MS));
    assert_served_and_callable(&before, "one millisecond before the review date");
    for now in [due(), due().plus(DAY), due().plus(365 * DAY)] {
        let outcome = ask(&registry, &[definition()], now);
        assert_hidden_and_denied(&outcome, &format!("{now:?}"));
    }
}

#[test]
fn a_remote_saas_mcp_server_that_records_no_review_serves_and_runs_nothing_at_any_time() {
    let (_dir, registry) = remote_registry_with(2, None);
    for now in [T0, T0.plus(DAY), T0.plus(3650 * DAY)] {
        let outcome = ask(&registry, &[definition()], now);
        assert_hidden_and_denied(&outcome, &format!("{now:?}"));
    }
}

#[test]
fn a_remote_saas_mcp_server_in_good_standing_serves_and_runs_its_pinned_tool() {
    let (_dir, registry) = remote_registry_with(2, Some(ReviewPolicy::new(owner(), due())));
    for now in [T0, due().minus(MS)] {
        let outcome = ask(&registry, &[definition()], now);
        assert_served_and_callable(&outcome, &format!("{now:?}"));
    }
}

#[test]
fn gradual_expiry_of_an_ordinary_entry_does_not_hide_its_tools() {
    // `MED-023` and `MED-024` block deployments and ask for approval of writes elsewhere; the
    // pin gate hides tools only for a quarantine.
    let (_dir, registry) = registry_with(1, Some(ReviewPolicy::new(owner(), due())));
    for now in [due(), due().plus(8 * DAY), due().plus(365 * DAY)] {
        let outcome = ask(&registry, &[definition()], now);
        assert_served_and_callable(&outcome, &format!("{now:?}"));
    }
}

#[test]
fn a_backend_the_registry_does_not_know_serves_and_runs_nothing_whatever_the_time() {
    let (_dir, registry) = registry_with(1, Some(ReviewPolicy::new(owner(), due())));
    let stranger = BackendName::parse("stranger").unwrap();
    let mediated = mediate_tools_list(
        &registry,
        &stranger,
        &list_of(&[definition()]),
        None,
        Era::Modern,
        T0,
    )
    .unwrap();
    assert!(mediated.approved_visible_tools.is_empty());
    assert_eq!(mediated.filtered.kept(), 0);
    assert!(
        mediate_tool_call(
            &registry,
            &stranger,
            &tool_name(),
            &[definition()],
            &trace_id(),
            T0
        )
        .is_err()
    );
}
