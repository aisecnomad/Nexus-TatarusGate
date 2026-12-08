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
    ActionClass, BackendName, Effect, KeyCustody, Namespace, PersonId, Reason, ResourceUri,
    ScopeName, SpiffeId, Stage, ToolName, TraceId, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::{SignatureAlgorithm, SigningKey, sha256};
use tatarus_dataplane_diff::{DriftKind, PinGateError, mediate_tool_call, mediate_tools_list};
use tatarus_mcp::Era;
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{
    BackendEntry, Registry, RegistryFile, ReviewPolicy, ToolEntry, sign_registry,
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

/// A two-reviewer-signed Registry with one backend `erp` of trust tier `tier`, holding the
/// approved tool, with `review` as its review schedule.
fn registry_with(tier: u8, review: Option<ReviewPolicy>) -> (TempDir, Registry) {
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

    let approved = definition();
    let entry = ToolEntry::new(
        tool_name(),
        approved.clone(),
        pin_tool_definition(&approved).unwrap(),
        ScopeName::parse("payments:read").unwrap(),
    )
    .with_action_classes(vec![ActionClass::InternalRecord])
    .with_effect(Effect::ReadOnly);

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
    backend.tools = vec![entry];

    let file = RegistryFile::new(1, TrustDomain::parse(DOMAIN).unwrap(), T0).with_backend(backend);
    let signers: [&dyn tatarus_crypto::Signer; 2] = [&reviewer_a, &reviewer_b];
    let signed = sign_registry(&file, &signers).unwrap();
    let signed_bytes = canonical_bytes_of(&signed).unwrap();
    let guard = VersionGuard::open(&dir.path().join("versions")).unwrap();
    let registry = Registry::load(&signed_bytes, &roots, &guard, T0).unwrap();
    (dir, registry)
}

/// What both gates say about the approved tool, served unchanged, at `now`.
struct Outcome {
    listed: bool,
    findings: Vec<DriftKind>,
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
        findings: mediated.findings.iter().map(|f| f.kind.clone()).collect(),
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
        vec![DriftKind::BackendQuarantined],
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

#[test]
fn a_quarantined_backend_hides_a_drifted_definition_as_quarantined_not_as_drifted() {
    // The quarantine is checked before the pin, so a drifted definition is hidden either way and
    // the finding says which reason applies first. Nothing is served and nothing is callable.
    let (_dir, registry) = registry_with(
        1,
        Some(ReviewPolicy::new(owner(), due()).as_temporary_exception()),
    );
    let outcome = ask(&registry, &[drifted_definition()], due());
    assert_hidden_and_denied(&outcome, "drifted and quarantined");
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
