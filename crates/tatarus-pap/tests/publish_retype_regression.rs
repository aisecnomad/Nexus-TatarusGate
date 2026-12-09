//! Proof 2 (`POL-062`) across a change of the policy schema (T-016).
//!
//! The floor monotonicity check compared a `Long` bound with a `decimal` bound
//! as raw literals, although a decimal is held in ten-thousandths, and it never
//! read the schemas it was given. A candidate that retyped `amount_usd` from
//! `decimal` to `Long` and rewrote the cap `amount_usd >
//! decimal("10000.0000")` as `amount_usd > 100000000` (both read as
//! 100,000,000) was accepted, and a refund of 50,000 that the previous floor
//! denied was allowed. The same publish under one schema, with the cap
//! honestly raised, was refused.
//!
//! Now a candidate schema may not change the declaration of an attribute that
//! a previous floor rule reads (its type, its presence, or required to
//! optional) unless two signers except every previous floor rule that reads
//! it, and bounds are compared as the quantities they are. After review: an
//! attribute that no previous floor rule reads may change in the same publish
//! as a new rule over it, or in a rollback that restores one (F1), and a rule
//! that only tests an attribute with `has` is not concerned by a change of its
//! type alone (F2).

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use common::{NOW_MS, make_keyring};
use proptest::prelude::*;
use serde_json::{Value, json};
use tatarus_canon::{Limits, canonical_bytes_of, parse};
use tatarus_core::{
    ActionClass, BackendName, DataZone, Effect, Namespace, ResourceUri, RuleId, ScopeName,
    SpiffeId, ToolName, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_pap::bundle::{SignPlatformRequest, sign_rollback_platform_bundle};
use tatarus_pap::proofs::{PlatformProofInput, TeamInventory, prove_platform_bundle};
use tatarus_pap::{
    AttributeRedeclaration, BundleLoadError, EngineBundleLoader, POLICY_BUNDLE_SCHEMA,
    PolicyBundleDocument, PolicyBundleKind, ProofError, TeamBundleEntry,
    generate_policy_schema_from_backends, sign_platform_bundle,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleVersion, Decision, DecisionInput, PolicySchema,
    PolicyStore, evaluate,
};
use tatarus_registry::pin::pin_tool_definition;
use tatarus_registry::{BackendEntry, SourceLabels, ToolEntry};
use tatarus_trust::{payload_type, sign_statement};

const TEAM: &str = r#"@id("allow-refunds") permit (principal, action == Tatarus::Action::"tools/call", resource) when { resource.namespace == "finance" && principal.namespace == "finance" };"#;

/// The previous floor: refunds above 10,000.0000 are denied, and a refund
/// that leaves the amount out is denied too.
const DECIMAL_CAP: &str = r#"
@id("cap-refunds")
forbid (principal, action, resource)
when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("10000.0000")) else true };
"#;

/// The reproducer's candidate: same rule id, same guard, the amount is now a
/// `Long`, and the bound is 100,000,000, the previous bound's raw count of
/// ten-thousandths.
const LONG_CAP_RAW: &str = r#"
@id("cap-refunds")
forbid (principal, action, resource)
when { if context.input has amount_usd then context.input.amount_usd > 100000000 else true };
"#;

/// The same quantity as the previous cap, as a `Long`.
const LONG_CAP_SAME_QUANTITY: &str = r#"
@id("cap-refunds")
forbid (principal, action, resource)
when { if context.input has amount_usd then context.input.amount_usd > 10000 else true };
"#;

/// Control: one type throughout, the cap honestly 100 times looser.
const DECIMAL_CAP_LOOSER: &str = r#"
@id("cap-refunds")
forbid (principal, action, resource)
when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("1000000.0000")) else true };
"#;

/// One type throughout, the cap tightened.
const DECIMAL_CAP_TIGHTER: &str = r#"
@id("cap-refunds")
forbid (principal, action, resource)
when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("5000.0000")) else true };
"#;

/// A second rule that reads the amount: large refunds are held for approval.
const HOLD_LARGE: &str = r#"
@id("hold-large-refunds")
@effect("require_approval")
@approvers("group:finance-leads")
@rota("finance-oncall")
forbid (principal, action, resource)
when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("1000.0000")) else true }
unless { context.approved_rules.contains("platform::hold-large-refunds") };
"#;

/// A rule that reads no tool argument.
const UNTRUSTED: &str = r#"
@id("block-untrusted-taint")
forbid (principal, action, resource)
when { context.tree.untrusted_content };
"#;

/// A rule that reads attributes of the principal and the resource, which the
/// base schema fixes.
const TIERS: &str = r#"
@id("block-tiers-above-3")
forbid (principal, action, resource)
when { principal.trust_tier > 3 && resource.server_trust_tier > 3 };
"#;

/// A refund tool whose arguments beyond the required `invoice_id` are given as
/// `(name, JSON Schema type, required)`.
fn refund_backend(arguments: &[(&str, &str, bool)]) -> BackendEntry {
    let mut properties = serde_json::Map::new();
    properties.insert("invoice_id".to_owned(), json!({ "type": "string" }));
    let mut required = vec![json!("invoice_id")];
    for (name, json_type, is_required) in arguments {
        properties.insert((*name).to_owned(), json!({ "type": json_type }));
        if *is_required {
            required.push(json!(name));
        }
    }
    let definition = json!({
        "name": "issue_refund",
        "description": "Refund a customer charge",
        "inputSchema": { "type": "object", "required": required, "properties": properties },
    });
    let def_val = parse(&serde_json::to_vec(&definition).unwrap(), &Limits::DEFAULT).unwrap();
    let pin = pin_tool_definition(&def_val).unwrap();
    let mut tool = ToolEntry::new(
        ToolName::parse("issue_refund").unwrap(),
        def_val,
        pin,
        ScopeName::parse("payments:refund").unwrap(),
    )
    .with_action_classes(vec![ActionClass::FinancialTransaction])
    .with_effect(Effect::Additive)
    .with_source_labels(SourceLabels::new(false, true))
    .with_output_zone(DataZone::Zone2)
    .with_idempotent(true);
    tool.idempotency_key_argument = Some("invoice_id".to_owned());
    let mut entry = BackendEntry::new(
        BackendName::parse("payments-mcp").unwrap(),
        Namespace::parse("finance").unwrap(),
        SpiffeId::parse("spiffe://prod.tatarus.internal/ns/finance/sa/payments-mcp").unwrap(),
        "payments.internal:8443",
        ResourceUri::parse("https://payments.internal/mcp").unwrap(),
    )
    .with_trust_tier(TrustTier::new(1).unwrap())
    .with_agentic(false);
    entry.tools.push(tool);
    entry
}

/// The schema generated for [`refund_backend`] with these arguments.
fn schema(arguments: &[(&str, &str, bool)]) -> PolicySchema {
    generate_policy_schema_from_backends(&[&refund_backend(arguments)]).unwrap()
}

/// `amount_usd` is an optional decimal, as in the reproducer.
fn decimal_schema() -> PolicySchema {
    schema(&[("amount_usd", "number", false)])
}

/// `amount_usd` is an optional `Long`.
fn long_schema() -> PolicySchema {
    schema(&[("amount_usd", "integer", false)])
}

fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
}

/// Runs the platform proofs for `candidate` against `previous`, with `signers`
/// distinct signers and `exceptions` named.
fn prove_with(
    candidate: (&str, &PolicySchema),
    previous: (&str, &PolicySchema),
    exceptions: &[&str],
    signers: usize,
) -> Result<PolicyStore, ProofError> {
    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let teams = vec![(Namespace::parse("finance").unwrap(), TEAM.to_owned())];
    let inventory = TeamInventory::default();
    let exceptions: Vec<RuleId> = exceptions.iter().map(|id| rule(id)).collect();
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &trust_domain,
        version: BundleVersion(2),
        schema: candidate.1,
        floor_cedar: candidate.0,
        teams: &teams,
        previous_floor: Some(previous),
        floor_exceptions: &exceptions,
        distinct_signer_count: signers,
        inventory: &inventory,
        recorded_corpus: &[],
    })
    .map(|(store, _report)| store)
}

/// [`prove_with`] with two signers and no exceptions.
fn prove(
    candidate: (&str, &PolicySchema),
    previous: (&str, &PolicySchema),
) -> Result<PolicyStore, ProofError> {
    prove_with(candidate, previous, &[], 2)
}

/// The store of a first floor, which no previous floor constrains.
fn first_floor(floor: &str, schema: &PolicySchema) -> PolicyStore {
    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let teams = vec![(Namespace::parse("finance").unwrap(), TEAM.to_owned())];
    let inventory = TeamInventory::default();
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &trust_domain,
        version: BundleVersion(1),
        schema,
        floor_cedar: floor,
        teams: &teams,
        previous_floor: None,
        floor_exceptions: &[],
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &[],
    })
    .unwrap()
    .0
}

/// `tt` ten-thousandths as the text of a Cedar decimal.
fn decimal_text(tt: i64) -> String {
    let value = i128::from(tt);
    let sign = if value < 0 { "-" } else { "" };
    let magnitude = value.abs();
    format!("{sign}{}.{:04}", magnitude / 10_000, magnitude % 10_000)
}

/// A refund whose `input` is `input`.
fn refund_with(input: Value) -> DecisionInput {
    let mut request = common::make_refund_input("0.0000");
    request.context.input = input;
    request
}

/// A refund of `tt` ten-thousandths of a dollar, as a decimal argument.
fn decimal_refund(tt: i64) -> DecisionInput {
    refund_with(json!({
        "invoice_id": "inv-001",
        "amount_usd": { "__extn": { "fn": "decimal", "arg": decimal_text(tt) } },
    }))
}

/// A refund of `dollars`, as a `Long` argument.
fn long_refund(dollars: i64) -> DecisionInput {
    refund_with(json!({ "invoice_id": "inv-001", "amount_usd": dollars }))
}

/// A refund that leaves the amount out.
fn refund_without_amount() -> DecisionInput {
    let mut request = refund_with(json!({ "invoice_id": "inv-001" }));
    request.context.arg_zones = json!({ "invoice_id": 1 });
    request
}

/// A refund whose `input` is `input`, with a zone recorded for each argument.
fn refund_with_zones(input: Value) -> DecisionInput {
    let zones: serde_json::Map<String, Value> = input
        .as_object()
        .unwrap()
        .keys()
        .map(|name| (name.clone(), json!(1)))
        .collect();
    let mut request = refund_with(input);
    request.context.arg_zones = Value::Object(zones);
    request
}

/// The base schema, with this `input` record for both actions and no
/// argument zones.
fn base_with_input(input: &str) -> PolicySchema {
    PolicySchema::parse(&BASE_SCHEMA.replace("input: {},", &format!("input: {input},"))).unwrap()
}

/// A refund whose `input` is `input`, under [`base_with_input`].
fn refund_without_zones(input: Value) -> DecisionInput {
    let mut request = refund_with(input);
    request.context.arg_zones = json!({});
    request
}

/// The decimal `tt` ten-thousandths as a request value.
fn decimal_value(tt: i64) -> Value {
    json!({ "__extn": { "fn": "decimal", "arg": decimal_text(tt) } })
}

const DOLLAR: i64 = 10_000;

fn is_deny(decision: &Decision) -> bool {
    matches!(decision, Decision::Deny(_))
}

fn is_allow(decision: &Decision) -> bool {
    matches!(decision, Decision::Allow(_))
}

/// The refusal a publish must get, with what `refund` gets if the publish was
/// accepted instead.
fn refusal(result: Result<PolicyStore, ProofError>, refund: &DecisionInput) -> ProofError {
    match result {
        Err(error) => error,
        Ok(store) => panic!(
            "accepted; the refund now gets {:?}",
            evaluate(&store, refund)
        ),
    }
}

/// The parts of a [`ProofError::FloorAttributeRedeclared`].
fn redeclared(error: ProofError) -> (String, String, String, AttributeRedeclaration) {
    let ProofError::FloorAttributeRedeclared {
        rule,
        attribute,
        action,
        change,
    } = &error
    else {
        panic!("refused for another reason: {error}");
    };
    (
        rule.as_str().to_owned(),
        attribute.clone(),
        action.clone(),
        change.clone(),
    )
}

fn retyped(previous: &str, candidate: &str) -> AttributeRedeclaration {
    AttributeRedeclaration::Retyped {
        previous: previous.to_owned(),
        candidate: candidate.to_owned(),
    }
}

#[test]
fn the_candidate_is_weaker_so_a_refusal_is_not_vacuous() {
    // Under the previous floor a refund of 50,000 is denied; under the
    // reproducer's candidate, on its own schema, it is allowed. Without this
    // baseline the tests below could pass for a rule that never stopped
    // anything.
    let previous = first_floor(DECIMAL_CAP, &decimal_schema());
    assert!(is_deny(&evaluate(
        &previous,
        &decimal_refund(50_000 * DOLLAR)
    )));
    let candidate = first_floor(LONG_CAP_RAW, &long_schema());
    assert!(is_allow(&evaluate(&candidate, &long_refund(50_000))));
}

#[test]
fn retyping_the_capped_amount_from_decimal_to_long_is_refused() {
    let (decimal, long) = (decimal_schema(), long_schema());
    let error = refusal(
        prove((LONG_CAP_RAW, &long), (DECIMAL_CAP, &decimal)),
        &long_refund(50_000),
    );
    assert_eq!(
        redeclared(error.clone()),
        (
            "platform::cap-refunds".to_owned(),
            "context.input.amount_usd".to_owned(),
            "tools/call".to_owned(),
            retyped("decimal", "Long"),
        )
    );
    let message = error.to_string();
    for part in [
        "changes the type of an attribute from `decimal` to `Long`",
        "`context.input.amount_usd`",
        "previous floor rule `platform::cap-refunds`",
        "two signers",
    ] {
        assert!(message.contains(part), "{message:?} lacks {part:?}");
    }
}

#[test]
fn a_retype_is_refused_even_when_the_new_bound_is_the_same_quantity() {
    // `amount_usd > 10000` as a `Long` caps the same quantity as the previous
    // decimal cap. The publish is still refused: the floor comparison does not
    // judge rules across a change of declaration, whatever their bounds.
    let (decimal, long) = (decimal_schema(), long_schema());
    let error = refusal(
        prove((LONG_CAP_SAME_QUANTITY, &long), (DECIMAL_CAP, &decimal)),
        &long_refund(50_000),
    );
    assert_eq!(redeclared(error).3, retyped("decimal", "Long"));
}

#[test]
fn retyping_from_long_to_decimal_is_refused_too() {
    let (decimal, long) = (decimal_schema(), long_schema());
    let error = refusal(
        prove((DECIMAL_CAP, &decimal), (LONG_CAP_SAME_QUANTITY, &long)),
        &decimal_refund(50_000 * DOLLAR),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::cap-refunds".to_owned(),
            "context.input.amount_usd".to_owned(),
            "tools/call".to_owned(),
            retyped("Long", "decimal"),
        )
    );
}

#[test]
fn the_same_type_control_is_still_refused() {
    let decimal = decimal_schema();
    match prove((DECIMAL_CAP_LOOSER, &decimal), (DECIMAL_CAP, &decimal)) {
        Err(ProofError::FloorMonotonicityViolation(counterexample)) => {
            assert_eq!(
                counterexample.weakened_rule.as_str(),
                "platform::cap-refunds"
            );
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(store) => panic!(
            "accepted; a refund of 50,000 now gets {:?}",
            evaluate(&store, &decimal_refund(50_000 * DOLLAR))
        ),
    }
}

#[test]
fn an_unchanged_or_tighter_cap_under_the_same_schema_is_accepted() {
    let decimal = decimal_schema();
    for candidate in [DECIMAL_CAP, DECIMAL_CAP_TIGHTER] {
        let store = prove((candidate, &decimal), (DECIMAL_CAP, &decimal)).unwrap();
        assert!(is_deny(&evaluate(&store, &decimal_refund(50_000 * DOLLAR))));
        assert!(is_allow(&evaluate(&store, &decimal_refund(10 * DOLLAR))));
    }
    // A schema regenerated from the same tools is the same schema.
    prove((DECIMAL_CAP, &decimal_schema()), (DECIMAL_CAP, &decimal)).unwrap();
}

#[test]
fn removing_an_attribute_a_floor_rule_reads_is_refused_unless_two_signers_except_the_rule() {
    // The candidate floor cannot keep a rule that reads an attribute its schema
    // does not declare, so it drops the cap. Without an exception the refusal
    // names the change of schema.
    let decimal = decimal_schema();
    let without_amount = schema(&[]);
    let error = refusal(
        prove((UNTRUSTED, &without_amount), (DECIMAL_CAP, &decimal)),
        &refund_without_amount(),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::cap-refunds".to_owned(),
            "context.input.amount_usd".to_owned(),
            "tools/call".to_owned(),
            AttributeRedeclaration::Removed,
        )
    );
    // Two signers who except the rule drop it explicitly, as before.
    prove_with(
        (UNTRUSTED, &without_amount),
        (DECIMAL_CAP, &decimal),
        &["platform::cap-refunds"],
        2,
    )
    .unwrap();
}

#[test]
fn making_a_required_floor_attribute_optional_is_refused() {
    // The rule text is the same on both sides, and it fails closed on a
    // missing amount. The proof does not rest on that: a request that leaves
    // out an attribute the previous schema required was refused before any
    // rule ran, and now reaches the floor, so the declaration change is
    // refused unless two signers except the rules that read it.
    let required = schema(&[("amount_usd", "number", true)]);
    let optional = decimal_schema();
    let error = refusal(
        prove((DECIMAL_CAP, &optional), (DECIMAL_CAP, &required)),
        &decimal_refund(50_000 * DOLLAR),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::cap-refunds".to_owned(),
            "context.input.amount_usd".to_owned(),
            "tools/call".to_owned(),
            AttributeRedeclaration::MadeOptional,
        )
    );
    prove_with(
        (DECIMAL_CAP, &optional),
        (DECIMAL_CAP, &required),
        &["platform::cap-refunds"],
        2,
    )
    .unwrap();
}

#[test]
fn making_an_optional_floor_attribute_required_is_accepted() {
    // The reverse only takes requests away from the floor: a request that
    // leaves the amount out is now refused before any rule runs.
    let required = schema(&[("amount_usd", "number", true)]);
    let optional = decimal_schema();
    let store = prove((DECIMAL_CAP, &required), (DECIMAL_CAP, &optional)).unwrap();
    assert!(is_deny(&evaluate(&store, &refund_without_amount())));
    assert!(is_deny(&evaluate(&store, &decimal_refund(50_000 * DOLLAR))));
    assert!(is_allow(&evaluate(&store, &decimal_refund(10 * DOLLAR))));
}

#[test]
fn a_schema_that_lets_tools_list_leave_out_a_required_floor_attribute_is_refused() {
    // The previous schema binds both actions to `CallContext`, where the
    // amount is required. The generated candidate binds `tools/list` to
    // `ListContext`, where every argument is optional: required to optional,
    // for `tools/list` only.
    let previous = PolicySchema::parse(
        &BASE_SCHEMA
            .replace(
                "input: {},",
                "input: { amount_usd: decimal, invoice_id: String },",
            )
            .replace(
                "arg_zones: {},",
                "arg_zones: { amount_usd?: Long, invoice_id?: Long },",
            ),
    )
    .unwrap();
    let candidate = schema(&[("amount_usd", "number", true)]);
    let error = refusal(
        prove((DECIMAL_CAP, &candidate), (DECIMAL_CAP, &previous)),
        &decimal_refund(50_000 * DOLLAR),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::cap-refunds".to_owned(),
            "context.input.amount_usd".to_owned(),
            "tools/list".to_owned(),
            AttributeRedeclaration::MadeOptional,
        )
    );
}

#[test]
fn attributes_no_floor_rule_reads_may_change() {
    // A Registry change that retypes, adds or removes an argument the floor
    // does not read is published as before, beside rules that read the
    // principal and the resource. The last candidate makes `retry_count`
    // required, so a refund that leaves it out is refused before any rule runs.
    let previous = schema(&[
        ("amount_usd", "number", false),
        ("retry_count", "integer", false),
    ]);
    for (candidate, small_refund_allowed) in [
        (
            schema(&[
                ("amount_usd", "number", false),
                ("retry_count", "number", false),
            ]),
            true,
        ),
        (schema(&[("amount_usd", "number", false)]), true),
        (
            schema(&[
                ("amount_usd", "number", false),
                ("retry_count", "integer", true),
                ("note", "string", false),
            ]),
            false,
        ),
    ] {
        let floor = format!("{DECIMAL_CAP}{UNTRUSTED}{TIERS}");
        let store = prove((&floor, &candidate), (&floor, &previous)).unwrap();
        assert!(is_deny(&evaluate(&store, &decimal_refund(50_000 * DOLLAR))));
        assert_eq!(
            is_allow(&evaluate(&store, &decimal_refund(10 * DOLLAR))),
            small_refund_allowed
        );
    }
}

#[test]
fn a_new_attribute_read_by_a_new_floor_rule_is_accepted() {
    // A tool gains an argument, and the same publish caps it.
    let previous = decimal_schema();
    let candidate = schema(&[
        ("amount_usd", "number", false),
        ("fee_usd", "number", false),
    ]);
    let fee_cap = r#"
@id("cap-fees")
forbid (principal, action, resource)
when { if context.input has fee_usd then context.input.fee_usd.greaterThan(decimal("100.0000")) else true };
"#;
    prove(
        (&format!("{DECIMAL_CAP}{fee_cap}"), &candidate),
        (DECIMAL_CAP, &previous),
    )
    .unwrap();
}

#[test]
fn a_new_floor_rule_over_an_attribute_no_previous_rule_reads_is_accepted() {
    // No previous rule reads `retry_count`, which the candidate schema
    // retypes; a new candidate rule does. Nothing is judged across the change:
    // a candidate rule can stand in only for a previous rule that reads what
    // it reads, so this one stands in for none, and only adds denials.
    let previous = schema(&[
        ("amount_usd", "number", false),
        ("retry_count", "integer", false),
    ]);
    let candidate = schema(&[
        ("amount_usd", "number", false),
        ("retry_count", "number", false),
    ]);
    let retry_cap = r#"
@id("cap-retries")
forbid (principal, action, resource)
when { if context.input has retry_count then context.input.retry_count.greaterThan(decimal("3.0")) else true };
"#;
    let floor = format!("{DECIMAL_CAP}{retry_cap}");
    let store = prove((&floor, &candidate), (DECIMAL_CAP, &previous)).unwrap();
    let refund = |amount_tt: i64, retries_tt: i64| {
        refund_with_zones(json!({
            "invoice_id": "inv-001",
            "amount_usd": decimal_value(amount_tt),
            "retry_count": decimal_value(retries_tt),
        }))
    };
    assert!(is_allow(&evaluate(&store, &refund(10 * DOLLAR, DOLLAR))));
    assert!(is_deny(&evaluate(&store, &refund(10 * DOLLAR, 5 * DOLLAR))));
    assert!(is_deny(&evaluate(&store, &refund(50_000 * DOLLAR, DOLLAR))));

    // Where a previous rule reads the retyped attribute, the retype is still
    // refused, however the candidate floor reads it.
    let long_retry_cap = r#"
@id("cap-retries-long")
forbid (principal, action, resource)
when { if context.input has retry_count then context.input.retry_count > 3 else true };
"#;
    let error = refusal(
        prove(
            (&floor, &candidate),
            (&format!("{DECIMAL_CAP}{long_retry_cap}"), &previous),
        ),
        &refund(10 * DOLLAR, 5 * DOLLAR),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::cap-retries-long".to_owned(),
            "context.input.retry_count".to_owned(),
            "tools/call".to_owned(),
            retyped("Long", "decimal"),
        )
    );
}

#[test]
fn two_signers_may_except_every_previous_rule_that_reads_a_retyped_attribute() {
    // The one explicit, signed way through: the exception names the rule, so
    // the floor comparison leaves it out, as for any loosened rule.
    let (decimal, long) = (decimal_schema(), long_schema());
    let store = prove_with(
        (LONG_CAP_SAME_QUANTITY, &long),
        (DECIMAL_CAP, &decimal),
        &["platform::cap-refunds"],
        2,
    )
    .unwrap();
    assert!(is_deny(&evaluate(&store, &long_refund(50_000))));

    // One signer cannot.
    assert!(matches!(
        prove_with(
            (LONG_CAP_SAME_QUANTITY, &long),
            (DECIMAL_CAP, &decimal),
            &["platform::cap-refunds"],
            1,
        ),
        Err(ProofError::FloorExceptionNeedsTwoSigners { signer_count: 1 })
    ));

    // An exception for a rule that does not read the attribute licenses
    // nothing about it.
    let previous = format!("{DECIMAL_CAP}{UNTRUSTED}");
    let error = refusal(
        prove_with(
            (&format!("{LONG_CAP_SAME_QUANTITY}{UNTRUSTED}"), &long),
            (&previous, &decimal),
            &["platform::block-untrusted-taint"],
            2,
        ),
        &long_refund(50_000),
    );
    assert_eq!(redeclared(error).0, "platform::cap-refunds");

    // Every previous rule that reads it must be excepted: the hold still
    // reads the amount, so excepting the cap alone is not enough.
    let previous = format!("{DECIMAL_CAP}{HOLD_LARGE}");
    let error = refusal(
        prove_with(
            (LONG_CAP_SAME_QUANTITY, &long),
            (&previous, &decimal),
            &["platform::cap-refunds"],
            2,
        ),
        &long_refund(50_000),
    );
    assert_eq!(redeclared(error).0, "platform::hold-large-refunds");
    prove_with(
        (LONG_CAP_SAME_QUANTITY, &long),
        (&previous, &decimal),
        &["platform::cap-refunds", "platform::hold-large-refunds"],
        2,
    )
    .unwrap();
}

/// Signs and loads platform bundles over one keyring.
struct Engine {
    keyring: common::PapKeyring,
    inventory: TeamInventory,
    as_of: UnixMillis,
    dir: tempfile::TempDir,
}

impl Engine {
    fn new() -> Self {
        Self {
            keyring: make_keyring(),
            inventory: TeamInventory::default(),
            as_of: UnixMillis(NOW_MS),
            dir: tempfile::tempdir().unwrap(),
        }
    }

    fn team() -> Vec<TeamBundleEntry> {
        vec![TeamBundleEntry {
            namespace: Namespace::parse("finance").unwrap(),
            cedar: TEAM.to_owned(),
        }]
    }

    /// Signs a platform bundle through the publish-time proofs.
    fn sign(
        &self,
        version: u64,
        floor: (&str, &PolicySchema),
        previous: (&str, &PolicySchema),
        exceptions: &[&str],
    ) -> Envelope {
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        sign_platform_bundle(SignPlatformRequest {
            trust_domain: self.keyring.trust_domain.clone(),
            version: BundleVersion(version),
            schema: floor.1,
            floor_cedar: floor.0.to_owned(),
            teams: Self::team(),
            previous_floor: Some(previous),
            floor_exceptions: exceptions.iter().map(|id| rule(id)).collect(),
            inventory: &self.inventory,
            recorded_corpus: &[],
            roots: &self.keyring.roots,
            signers: &two,
            as_of: self.as_of,
        })
        .unwrap()
        .0
    }

    /// Signs a platform document directly, as two signers can without the
    /// publish-time proofs.
    fn sign_raw(&self, version: u64, floor: (&str, &PolicySchema)) -> Envelope {
        let doc = PolicyBundleDocument {
            schema: POLICY_BUNDLE_SCHEMA.to_owned(),
            trust_domain: self.keyring.trust_domain.clone(),
            version,
            annotation_semantics: ANNOTATION_SEMANTICS,
            policy_schema: floor.1.text().to_owned(),
            is_rollback: false,
            kind: PolicyBundleKind::Platform {
                floor_cedar: floor.0.to_owned(),
                teams: Self::team(),
                floor_exceptions: Vec::new(),
            },
        };
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        sign_statement(
            payload_type::POLICY_BUNDLE,
            &canonical_bytes_of(&doc).unwrap(),
            &two,
        )
        .unwrap()
    }

    fn open(&self, name: &str) -> EngineBundleLoader {
        EngineBundleLoader::open(
            self.keyring.trust_domain.clone(),
            self.keyring.roots.clone(),
            &self.dir.path().join(name),
        )
        .unwrap()
    }
}

#[test]
fn an_engine_holding_the_decimal_floor_refuses_a_retyped_bundle() {
    // Two signers can sign a document without the publish-time proofs; the
    // Engine runs the floor check itself against the floor it holds.
    let engine = Engine::new();
    let (decimal, long) = (decimal_schema(), long_schema());
    let v5 = engine.sign(5, (DECIMAL_CAP, &decimal), ("", &decimal), &[]);
    let v6 = engine.sign_raw(6, (LONG_CAP_RAW, &long));
    let mut loader = engine.open("engine-version.json");
    assert_eq!(
        loader.apply_envelope(&v5, engine.as_of).unwrap(),
        BundleVersion(5)
    );
    match loader.apply_envelope(&v6, engine.as_of) {
        Err(BundleLoadError::FloorMonotonicity(error)) => {
            assert_eq!(redeclared(error).3, retyped("decimal", "Long"));
        }
        other => panic!("the retyped bundle got {other:?}"),
    }
    assert_eq!(loader.running_version(), Some(BundleVersion(5)));
}

#[test]
fn a_rollback_across_a_retype_names_the_retyped_rule_and_loads() {
    // v6 retypes the amount with a two-signer exception for the cap. The
    // rollback to v5 crosses the same change back, so its computed exceptions
    // name the cap, and both an Engine that followed v6 and one that skipped
    // it load the rollback.
    let engine = Engine::new();
    let (decimal, long) = (decimal_schema(), long_schema());
    let v5 = engine.sign(5, (DECIMAL_CAP, &decimal), ("", &decimal), &[]);
    let v6 = engine.sign(
        6,
        (LONG_CAP_SAME_QUANTITY, &long),
        (DECIMAL_CAP, &decimal),
        &["platform::cap-refunds"],
    );
    let two: [&dyn Signer; 2] = [&engine.keyring.alice, &engine.keyring.bob];
    let rollback = sign_rollback_platform_bundle(
        &v5,
        Some(&v6),
        Some(BundleVersion(7)),
        &engine.inventory,
        &engine.keyring.roots,
        &two,
        engine.as_of,
    )
    .unwrap();
    assert!(rollback.floor_exceptions_computed);
    let PolicyBundleKind::Platform {
        floor_exceptions, ..
    } = &rollback.document.kind
    else {
        panic!("a rollback is a platform bundle");
    };
    assert_eq!(floor_exceptions, &vec![rule("platform::cap-refunds")]);

    let mut followed = engine.open("followed-version.json");
    followed.apply_envelope(&v5, engine.as_of).unwrap();
    followed.apply_envelope(&v6, engine.as_of).unwrap();
    assert_eq!(
        followed
            .apply_envelope(&rollback.envelope, engine.as_of)
            .unwrap(),
        BundleVersion(7)
    );
    let mut skipped = engine.open("skipped-version.json");
    skipped.apply_envelope(&v5, engine.as_of).unwrap();
    assert_eq!(
        skipped
            .apply_envelope(&rollback.envelope, engine.as_of)
            .unwrap(),
        BundleVersion(7)
    );
}

#[test]
fn a_rollback_across_a_retype_whose_newer_floor_dropped_the_reader_is_signed_and_loads() {
    // v6 retypes the amount and drops the cap, which two signers except. The
    // rollback to v5 crosses the retype back, but no rule of v6's floor reads
    // the amount, so nothing needs excepting: the cap comes back as a new
    // rule, and v5's floor denies all that v6's did and more.
    let engine = Engine::new();
    let (decimal, long) = (decimal_schema(), long_schema());
    let v5_floor = format!("{DECIMAL_CAP}{UNTRUSTED}");
    let v5 = engine.sign(5, (&v5_floor, &decimal), ("", &decimal), &[]);
    let v6 = engine.sign(
        6,
        (UNTRUSTED, &long),
        (&v5_floor, &decimal),
        &["platform::cap-refunds"],
    );
    let two: [&dyn Signer; 2] = [&engine.keyring.alice, &engine.keyring.bob];
    let rollback = sign_rollback_platform_bundle(
        &v5,
        Some(&v6),
        Some(BundleVersion(7)),
        &engine.inventory,
        &engine.keyring.roots,
        &two,
        engine.as_of,
    )
    .unwrap();
    assert!(rollback.floor_exceptions_computed);
    let PolicyBundleKind::Platform {
        floor_exceptions, ..
    } = &rollback.document.kind
    else {
        panic!("a rollback is a platform bundle");
    };
    assert!(floor_exceptions.is_empty(), "{floor_exceptions:?}");

    let mut followed = engine.open("followed-version.json");
    followed.apply_envelope(&v5, engine.as_of).unwrap();
    followed.apply_envelope(&v6, engine.as_of).unwrap();
    assert_eq!(
        followed
            .apply_envelope(&rollback.envelope, engine.as_of)
            .unwrap(),
        BundleVersion(7)
    );
    let mut skipped = engine.open("skipped-version.json");
    skipped.apply_envelope(&v5, engine.as_of).unwrap();
    assert_eq!(
        skipped
            .apply_envelope(&rollback.envelope, engine.as_of)
            .unwrap(),
        BundleVersion(7)
    );
}

#[test]
fn an_engine_that_followed_the_retype_loads_the_restored_floor_in_one_step() {
    // The Engine runs the same check on any bundle, rollback or not: a v7
    // that restores v5's floor and schema over v6, with no exception, loads.
    let engine = Engine::new();
    let (decimal, long) = (decimal_schema(), long_schema());
    let v5_floor = format!("{DECIMAL_CAP}{UNTRUSTED}");
    let v5 = engine.sign(5, (&v5_floor, &decimal), ("", &decimal), &[]);
    let v6 = engine.sign(
        6,
        (UNTRUSTED, &long),
        (&v5_floor, &decimal),
        &["platform::cap-refunds"],
    );
    let v7 = engine.sign_raw(7, (&v5_floor, &decimal));
    let mut followed = engine.open("followed-version.json");
    followed.apply_envelope(&v5, engine.as_of).unwrap();
    followed.apply_envelope(&v6, engine.as_of).unwrap();
    assert_eq!(
        followed.apply_envelope(&v7, engine.as_of).unwrap(),
        BundleVersion(7)
    );
}

#[test]
fn the_cap_also_comes_back_in_two_fresh_publishes() {
    // The same end state in two steps, neither with an exception: v7 restores
    // v5's schema under v6's floor, then v8 restores v5's floor.
    let engine = Engine::new();
    let (decimal, long) = (decimal_schema(), long_schema());
    let v5_floor = format!("{DECIMAL_CAP}{UNTRUSTED}");
    let v5 = engine.sign(5, (&v5_floor, &decimal), ("", &decimal), &[]);
    let v6 = engine.sign(
        6,
        (UNTRUSTED, &long),
        (&v5_floor, &decimal),
        &["platform::cap-refunds"],
    );
    let v7 = engine.sign(7, (UNTRUSTED, &decimal), (UNTRUSTED, &long), &[]);
    let v8 = engine.sign(8, (&v5_floor, &decimal), (UNTRUSTED, &decimal), &[]);
    let mut followed = engine.open("followed-version.json");
    for envelope in [&v5, &v6, &v7, &v8] {
        followed.apply_envelope(envelope, engine.as_of).unwrap();
    }
    assert_eq!(followed.running_version(), Some(BundleVersion(8)));
}

/// Denies payments to North Korea: reads whether `payee` is there, and
/// `payee.country`.
const PAYEE_RULE: &str = r#"
@id("block-kp-payees")
forbid (principal, action, resource)
when { if context.input has payee then context.input.payee.country == "KP" else true };
"#;

/// Denies a payment without a payee: reads only whether `payee` is there.
const REQUIRE_PAYEE: &str = r#"
@id("require-payee")
forbid (principal, action, resource)
when { !(context.input has payee) };
"#;

/// Reads the whole `payee` record as a value.
const PAYEE_RECORD_RULE: &str = r#"
@id("block-kp-payee-record")
forbid (principal, action, resource)
when { if context.input has payee then context.input.payee == { country: "KP" } else true };
"#;

#[test]
fn adding_an_unread_field_to_a_has_guarded_record_is_accepted() {
    // The floor reads whether `payee` is there and `payee.country`; the tool
    // gains an optional `payee.city` that no rule reads. A `has` test does not
    // depend on the type of what it tests, and `payee.country` keeps its
    // declaration, so every rule is judged as before.
    let previous = base_with_input("{ payee?: { country: String } }");
    let candidate = base_with_input("{ payee?: { country: String, city?: String } }");
    let floor = format!("{PAYEE_RULE}{REQUIRE_PAYEE}");
    let store = prove((&floor, &candidate), (&floor, &previous)).unwrap();
    let kp = refund_without_zones(json!({ "payee": { "country": "KP", "city": "Pyongyang" } }));
    assert!(is_deny(&evaluate(&store, &kp)));
    let fr = refund_without_zones(json!({ "payee": { "country": "FR", "city": "Paris" } }));
    assert!(is_allow(&evaluate(&store, &fr)));
    assert!(is_deny(&evaluate(&store, &refund_without_zones(json!({})))));
}

#[test]
fn making_an_unread_sibling_field_optional_in_a_has_guarded_record_is_accepted() {
    let previous = base_with_input("{ payee?: { country: String, city: String } }");
    let candidate = base_with_input("{ payee?: { country: String, city?: String } }");
    let floor = format!("{PAYEE_RULE}{REQUIRE_PAYEE}");
    let store = prove((&floor, &candidate), (&floor, &previous)).unwrap();
    let kp = refund_without_zones(json!({ "payee": { "country": "KP" } }));
    assert!(is_deny(&evaluate(&store, &kp)));
}

#[test]
fn a_value_read_under_a_has_guarded_record_still_pins_the_field_it_reads() {
    // `payee.country` is read as a value: a retype of it, or making it
    // optional, is refused unless two signers except the rule.
    let previous = base_with_input("{ payee?: { country: String } }");
    let floor = format!("{PAYEE_RULE}{UNTRUSTED}");
    let kp = refund_without_zones(json!({ "payee": { "country": 408 } }));
    let error = refusal(
        prove(
            (UNTRUSTED, &base_with_input("{ payee?: { country: Long } }")),
            (&floor, &previous),
        ),
        &kp,
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::block-kp-payees".to_owned(),
            "context.input.payee.country".to_owned(),
            "tools/call".to_owned(),
            retyped("String", "Long"),
        )
    );
    let optional_country = base_with_input("{ payee?: { country?: String } }");
    let error = refusal(
        prove((UNTRUSTED, &optional_country), (&floor, &previous)),
        &refund_without_zones(json!({ "payee": {} })),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::block-kp-payees".to_owned(),
            "context.input.payee.country".to_owned(),
            "tools/call".to_owned(),
            AttributeRedeclaration::MadeOptional,
        )
    );
    prove_with(
        (UNTRUSTED, &optional_country),
        (&floor, &previous),
        &["platform::block-kp-payees"],
        2,
    )
    .unwrap();
}

#[test]
fn a_whole_record_value_read_still_pins_the_record_type() {
    // Comparing `payee` with a record reads all of it, so an added field is a
    // change of its type that the rule sees.
    let previous = base_with_input("{ payee?: { country: String } }");
    let candidate = base_with_input("{ payee?: { country: String, city?: String } }");
    let floor = format!("{PAYEE_RECORD_RULE}{UNTRUSTED}");
    let error = refusal(
        prove((UNTRUSTED, &candidate), (&floor, &previous)),
        &refund_without_zones(json!({ "payee": { "country": "KP" } })),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::block-kp-payee-record".to_owned(),
            "context.input.payee".to_owned(),
            "tools/call".to_owned(),
            retyped("{ country: String }", "{ city?: String, country: String }"),
        )
    );
    // The rule that only tests whether `payee` is there needs no exception
    // for the same change; the one that reads the record does.
    let floor = format!("{PAYEE_RECORD_RULE}{REQUIRE_PAYEE}");
    prove_with(
        (REQUIRE_PAYEE, &candidate),
        (&floor, &previous),
        &["platform::block-kp-payee-record"],
        2,
    )
    .unwrap();
}

#[test]
fn a_presence_test_still_sees_an_attribute_removed_or_made_optional() {
    let required = base_with_input("{ payee: { country: String } }");
    let optional = base_with_input("{ payee?: { country: String } }");
    let floor = format!("{REQUIRE_PAYEE}{UNTRUSTED}");
    // Removed: the candidate floor cannot keep a `has` test of an attribute
    // its schema does not declare, so it drops the rule.
    let error = refusal(
        prove((UNTRUSTED, &base_with_input("{}")), (&floor, &optional)),
        &refund_without_zones(json!({})),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::require-payee".to_owned(),
            "context.input.payee".to_owned(),
            "tools/call".to_owned(),
            AttributeRedeclaration::Removed,
        )
    );
    // Made optional: a request without a payee was refused before the floor,
    // and now reaches it.
    let error = refusal(
        prove((&floor, &optional), (&floor, &required)),
        &refund_without_zones(json!({})),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::require-payee".to_owned(),
            "context.input.payee".to_owned(),
            "tools/call".to_owned(),
            AttributeRedeclaration::MadeOptional,
        )
    );
    prove_with(
        (&floor, &optional),
        (&floor, &required),
        &["platform::require-payee"],
        2,
    )
    .unwrap();
}

#[test]
fn a_rollback_that_makes_a_tested_attribute_optional_again_lists_the_test() {
    // v2 makes `payee` required, which leaves `require-payee` nothing to
    // deny, and two signers except it. The rollback to v1 makes `payee`
    // optional again, so a request without one reaches the floor once more:
    // the rule that tests whether it is there is listed, though v1 keeps the
    // rule as it was.
    let engine = Engine::new();
    let optional = base_with_input("{ payee?: { country: String } }");
    let required = base_with_input("{ payee: { country: String } }");
    let floor = format!("{REQUIRE_PAYEE}{UNTRUSTED}");
    let v1 = engine.sign(1, (&floor, &optional), ("", &optional), &[]);
    let v2 = engine.sign(
        2,
        (&floor, &required),
        (&floor, &optional),
        &["platform::require-payee"],
    );
    let two: [&dyn Signer; 2] = [&engine.keyring.alice, &engine.keyring.bob];
    let rollback = sign_rollback_platform_bundle(
        &v1,
        Some(&v2),
        Some(BundleVersion(3)),
        &engine.inventory,
        &engine.keyring.roots,
        &two,
        engine.as_of,
    )
    .unwrap();
    let PolicyBundleKind::Platform {
        floor_exceptions, ..
    } = &rollback.document.kind
    else {
        panic!("a rollback is a platform bundle");
    };
    assert_eq!(floor_exceptions, &vec![rule("platform::require-payee")]);
    let mut followed = engine.open("followed-version.json");
    followed.apply_envelope(&v1, engine.as_of).unwrap();
    followed.apply_envelope(&v2, engine.as_of).unwrap();
    assert_eq!(
        followed
            .apply_envelope(&rollback.envelope, engine.as_of)
            .unwrap(),
        BundleVersion(3)
    );
}

#[test]
fn indirect_reads_of_a_retyped_attribute_are_seen() {
    // For each way a rule can read `code` (or a record holding it), a
    // candidate schema that changes it, with a floor that drops the rule, is
    // refused as a redeclaration naming the rule: the read was seen.
    let previous = base_with_input("{ code: String, amt: decimal, tags: Set<String>, flag: Bool }");
    let code_long = "{ code: Long, amt: decimal, tags: Set<String>, flag: Bool }";
    let cases: [(&str, &str, &str); 14] = [
        ("code", r#"context.input.code == "A""#, code_long),
        ("code", r#"context.input.code like "A*""#, code_long),
        (
            "code",
            r#"["A", "B"].contains(context.input.code)"#,
            code_long,
        ),
        (
            "code",
            r#"[context.input.code].containsAny(["A"])"#,
            code_long,
        ),
        ("code", r#"{c: context.input.code} == {c: "A"}"#, code_long),
        ("input", r#"{i: context.input}.i.code == "A""#, code_long),
        (
            "input",
            r#"(if context.tree.untrusted_content then context.input else context.input).code == "A""#,
            code_long,
        ),
        ("code", r#"!(context.input.code != "A")"#, code_long),
        ("code", r#"context.input["code"] == "A""#, code_long),
        (
            "amt",
            r#"decimal("1.0").lessThan(context.input.amt)"#,
            "{ code: String, amt: Long, tags: Set<String>, flag: Bool }",
        ),
        (
            "tags",
            "context.input.tags.isEmpty()",
            "{ code: String, amt: decimal, tags: Set<Long>, flag: Bool }",
        ),
        (
            "tags",
            r#"context.input.tags.containsAll(["x"])"#,
            "{ code: String, amt: decimal, tags: Set<Long>, flag: Bool }",
        ),
        (
            "flag",
            "context.input.flag",
            "{ code: String, amt: decimal, tags: Set<String>, flag: String }",
        ),
        (
            "flag",
            "if context.input has flag then context.input.flag else true",
            "{ code: String, amt: decimal, tags: Set<String>, flag?: Bool }",
        ),
    ];
    let mut failures = Vec::new();
    for (attribute, condition, candidate_input) in cases {
        let floor = format!(
            "@id(\"reads\") forbid (principal, action, resource) when {{ {condition} }};\n{UNTRUSTED}"
        );
        let candidate = base_with_input(candidate_input);
        match prove((UNTRUSTED, &candidate), (&floor, &previous)) {
            Err(ProofError::FloorAttributeRedeclared {
                rule,
                attribute: seen,
                ..
            }) if rule.as_str() == "platform::reads" && seen.ends_with(attribute) => {}
            other => failures.push(format!("`{condition}`: {:?}", other.map(|_| "accepted"))),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn a_retype_read_through_a_record_alias_is_refused() {
    // The previous rule reads the bound through a record literal, so it reads
    // `context.input` whole, and a retype of the field changes that record.
    let previous = base_with_input("{ score: decimal }");
    let candidate = base_with_input("{ score: Long }");
    let old = r#"@id("cap") forbid (principal, action, resource) when { {i: context.input}.i.score.greaterThan(decimal("10000.0000")) };"#;
    let new = r#"@id("cap") forbid (principal, action, resource) when { context.input.score > 100000000 };"#;
    let error = refusal(
        prove((new, &candidate), (old, &previous)),
        &refund_without_zones(json!({ "score": 50_000 })),
    );
    let (rule, attribute, _, change) = redeclared(error);
    assert_eq!(rule, "platform::cap");
    assert_eq!(attribute, "context.input");
    assert!(matches!(change, AttributeRedeclaration::Retyped { .. }));
}

#[test]
fn licensing_is_per_path_and_needs_every_reader() {
    // One rule reads the `payee` record whole, another `payee.country`; a
    // retype of the field changes both paths, and each reader needs its own
    // exception.
    let previous = base_with_input("{ payee: { country: String } }");
    let candidate = base_with_input("{ payee: { country: Long } }");
    let record = r#"@id("record") forbid (principal, action, resource) when { context.input.payee == {country: "KP"} };"#;
    let field = r#"@id("field") forbid (principal, action, resource) when { context.input.payee.country == "KP" };"#;
    let floor = format!("{record}\n{field}\n{UNTRUSTED}");
    for (excepted, refused) in [
        ("platform::record", "platform::field"),
        ("platform::field", "platform::record"),
    ] {
        let error = refusal(
            prove_with((UNTRUSTED, &candidate), (&floor, &previous), &[excepted], 2),
            &refund_without_zones(json!({ "payee": { "country": 408 } })),
        );
        assert_eq!(redeclared(error).0, refused, "excepting {excepted}");
    }
    prove_with(
        (UNTRUSTED, &candidate),
        (&floor, &previous),
        &["platform::record", "platform::field"],
        2,
    )
    .unwrap();
}

#[test]
fn a_record_on_the_path_made_optional_is_refused() {
    // `payee.country` stays required within `payee`, but `payee` itself
    // becomes optional.
    let previous = base_with_input("{ payee: { country: String } }");
    let candidate = base_with_input("{ payee?: { country: String } }");
    let old = r#"@id("field") forbid (principal, action, resource) when { context.input.payee.country == "KP" };"#;
    let new = r#"@id("field") forbid (principal, action, resource) when { if context.input has payee then context.input.payee.country == "KP" else true };"#;
    let error = refusal(
        prove((new, &candidate), (old, &previous)),
        &refund_without_zones(json!({})),
    );
    assert_eq!(
        redeclared(error),
        (
            "platform::field".to_owned(),
            "context.input.payee.country".to_owned(),
            "tools/call".to_owned(),
            AttributeRedeclaration::MadeOptional,
        )
    );
}

#[test]
fn reproducer_variants_are_refused() {
    let (decimal, long) = (decimal_schema(), long_schema());
    for candidate in [
        "context.input.amount_usd > 100000000",
        "context.input.amount_usd >= 100000000",
        "100000000 < context.input.amount_usd",
        "context.input.amount_usd > 10000",
    ] {
        let floor = format!(
            "@id(\"cap-refunds\") forbid (principal, action, resource) when {{ if context.input has amount_usd then {candidate} else true }};"
        );
        let error = refusal(
            prove((&floor, &long), (DECIMAL_CAP, &decimal)),
            &long_refund(50_000),
        );
        assert_eq!(
            redeclared(error).3,
            retyped("decimal", "Long"),
            "`{candidate}`"
        );
    }
}

#[test]
fn the_fixed_attributes_are_never_redeclared() {
    // A taint read and principal and resource reads are never concerned,
    // whatever the argument records do: the base schema fixes them.
    let previous = base_with_input("{ a: Long }");
    let candidate = base_with_input("{ b?: String }");
    let floor = format!(
        "{UNTRUSTED}\n@id(\"tiers\") forbid (principal, action, resource) when {{ principal.trust_tier > 3 && resource.server_trust_tier > 3 && context.hops_left < 1 }};"
    );
    prove((&floor, &candidate), (&floor, &previous)).unwrap();
}

/// How the candidate writes its cap.
#[derive(Debug, Clone, Copy)]
enum CandidateCap {
    /// `amount_usd > n` or `>= n` on a `Long` amount.
    Long { inclusive: bool, dollars: i64 },
    /// `greaterThan` or `greaterThanOrEqual` on a decimal amount.
    Decimal { inclusive: bool, tt: i64 },
}

fn cap(condition: &str) -> String {
    format!(
        "@id(\"cap-refunds\")\nforbid (principal, action, resource)\nwhen {{ if context.input has amount_usd then {condition} else true }};\n"
    )
}

fn decimal_cap(inclusive: bool, tt: i64) -> String {
    let method = if inclusive {
        "greaterThanOrEqual"
    } else {
        "greaterThan"
    };
    cap(&format!(
        "context.input.amount_usd.{method}(decimal(\"{}\"))",
        decimal_text(tt)
    ))
}

fn candidate_cap() -> impl Strategy<Value = (i64, bool, CandidateCap)> {
    (0_i64..=10_000_000_000, any::<bool>()).prop_flat_map(|(old_tt, old_inclusive)| {
        let near = prop_oneof![
            Just(old_tt),
            (-3_i64..=3).prop_map(move |d| old_tt.saturating_add(d)),
            0_i64..=10_000_000_000,
        ];
        let dollars = prop_oneof![
            // The reproducer's confusion: the raw count of ten-thousandths.
            Just(old_tt),
            Just(old_tt / DOLLAR),
            (-3_i64..=3).prop_map(move |d| (old_tt / DOLLAR).saturating_add(d)),
            0_i64..=1_000_000,
        ];
        let candidate = prop_oneof![
            (any::<bool>(), near)
                .prop_map(|(inclusive, tt)| CandidateCap::Decimal { inclusive, tt }),
            (any::<bool>(), dollars)
                .prop_map(|(inclusive, dollars)| CandidateCap::Long { inclusive, dollars }),
        ];
        (Just(old_tt), Just(old_inclusive), candidate)
    })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(48))]

    /// End to end, over mixed `Long` and decimal caps: a retype of the capped
    /// amount is always refused, and a publish that is accepted never turns a
    /// refund the previous floor denied into one the candidate allows, at any
    /// amount next to either bound (checked by `tatarus_policy::evaluate`).
    #[test]
    fn prop_an_accepted_publish_never_allows_a_refund_the_previous_floor_denied(
        (old_tt, old_inclusive, candidate) in candidate_cap(),
    ) {
        let decimal = decimal_schema();
        let previous = decimal_cap(old_inclusive, old_tt);
        let previous_store = first_floor(&previous, &decimal);
        match candidate {
            CandidateCap::Long { inclusive, dollars } => {
                let op = if inclusive { ">=" } else { ">" };
                let floor = cap(&format!("context.input.amount_usd {op} {dollars}"));
                let result = prove((&floor, &long_schema()), (&previous, &decimal));
                prop_assert!(
                    matches!(
                        &result,
                        Err(ProofError::FloorAttributeRedeclared {
                            change: AttributeRedeclaration::Retyped { .. },
                            ..
                        })
                    ),
                    "a retype to `amount_usd {} {}` over `{}` got {:?}",
                    op,
                    dollars,
                    previous.trim(),
                    result.map(|store| evaluate(&store, &long_refund(dollars.saturating_add(1)))),
                );
            }
            CandidateCap::Decimal { inclusive, tt } => {
                let floor = decimal_cap(inclusive, tt);
                match prove((&floor, &decimal), (&previous, &decimal)) {
                    Ok(store) => {
                        for amount in [old_tt, tt] {
                            for witness in [amount.saturating_sub(1), amount, amount.saturating_add(1)] {
                                let request = decimal_refund(witness);
                                let before = evaluate(&previous_store, &request);
                                let after = evaluate(&store, &request);
                                prop_assert!(
                                    !is_deny(&before) || is_deny(&after),
                                    "accepted `{}` over `{}`, and a refund of {} went from {:?} to {:?}",
                                    floor.trim(),
                                    previous.trim(),
                                    decimal_text(witness),
                                    before,
                                    after,
                                );
                            }
                        }
                    }
                    Err(error) => prop_assert!(
                        matches!(error, ProofError::FloorMonotonicityViolation(_)),
                        "refused for another reason: {}",
                        error
                    ),
                }
            }
        }
    }
}
