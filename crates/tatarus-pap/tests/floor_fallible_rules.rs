//! Proof 2 (`POL-062`) and floor rules that can raise an evaluation error
//! (T-016, review findings F3, R2-1 and R2-2).
//!
//! The Engine denies a request when a floor rule raises an evaluation error.
//! Cedar evaluates a rule's conditions in order and stops at the first that
//! decides it, so a candidate that reorders or drops a condition of such a
//! rule can turn that denial into an allow, although, read as true or false,
//! it is the same rule or a broader one. The floor comparison reads conditions
//! as true or false, so a previous floor rule with any construct that is not
//! known to be free of evaluation errors is kept exactly as it was, unless two
//! signers except it. Among those constructs: `Long` arithmetic on anything
//! but literals, which can overflow; an attribute of an entity the rule names,
//! which is not among the entities of a request whose principal and resource
//! are other entities; and every `datetime` and `duration` operation, some of
//! which can overflow.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

mod common;

use common::{NOW_MS, make_keyring};
use serde_json::json;
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Namespace, RuleId, TrustDomain, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_pap::bundle::{SignPlatformRequest, sign_rollback_platform_bundle};
use tatarus_pap::proofs::{PlatformProofInput, TeamInventory, prove_platform_bundle};
use tatarus_pap::{
    BundleLoadError, EngineBundleLoader, FallibleConstruct, POLICY_BUNDLE_SCHEMA,
    PolicyBundleDocument, PolicyBundleKind, ProofError, TeamBundleEntry, sign_platform_bundle,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleVersion, Decision, DecisionInput, DenialDetail,
    EvaluationErrorKind, PolicySchema, PolicyStore, evaluate,
};
use tatarus_trust::{payload_type, sign_statement};

const TEAM: &str = r#"@id("allow-refunds") permit (principal, action == Tatarus::Action::"tools/call", resource) when { resource.namespace == "finance" && principal.namespace == "finance" };"#;

const BULK_RULE: &str = "platform::block-untrusted-bulk";

/// Denies untrusted bulk refunds, the bulk test first. The multiplication
/// overflows for a quantity above `i64::MAX / 10000`.
const BULK_UNTRUSTED: &str = r#"
@id("block-untrusted-bulk")
forbid (principal, action, resource)
when { (if context.input has qty then context.input.qty * 10000 > 100000000 else true) && context.tree.untrusted_content };
"#;

/// The same rule with its two conditions swapped: read as true or false, the
/// same rule.
const BULK_UNTRUSTED_REORDERED: &str = r#"
@id("block-untrusted-bulk")
forbid (principal, action, resource)
when { context.tree.untrusted_content && (if context.input has qty then context.input.qty * 10000 > 100000000 else true) };
"#;

/// The same rule with the bulk test dropped: read as true or false, a broader
/// rule, which denies every untrusted refund.
const ALL_UNTRUSTED_SAME_ID: &str = r#"
@id("block-untrusted-bulk")
forbid (principal, action, resource)
when { context.tree.untrusted_content };
"#;

/// The bulk test in an `unless` clause written before the `when` clause.
const BULK_UNLESS_FIRST: &str = r#"
@id("block-untrusted-bulk")
forbid (principal, action, resource)
unless { if context.input has qty then context.input.qty * 10000 <= 100000000 else false }
when { context.tree.untrusted_content };
"#;

/// A rule without arithmetic.
const UNTRUSTED: &str = r#"
@id("block-untrusted-taint")
forbid (principal, action, resource)
when { context.tree.untrusted_content };
"#;

const REFERENCE_RULE: &str = "platform::below-reference";

/// The entity whose attribute [`BELOW_REFERENCE`] reads.
const REFERENCE_AGENT: &str =
    r#"Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference""#;

/// Denies an untrusted call by an agent ranked below a reference agent, read
/// from that agent's entity, for agents below autonomy level 4 (R2-1). The
/// read raises an error for every request whose principal is another agent,
/// so the rule denies every call such an agent makes. The probes Proof 2
/// evaluates run at level 4 and never reach the read.
const BELOW_REFERENCE: &str = r#"
@id("below-reference")
forbid (principal, action, resource)
when { (if principal.autonomy_level < 4 then principal.trust_tier < Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference".trust_tier else true) && context.tree.untrusted_content };
"#;

/// The same rule with its two conditions swapped: read as true or false, the
/// same rule, and a trusted call no longer reaches the read.
const BELOW_REFERENCE_REORDERED: &str = r#"
@id("below-reference")
forbid (principal, action, resource)
when { context.tree.untrusted_content && (if principal.autonomy_level < 4 then principal.trust_tier < Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference".trust_tier else true) };
"#;

/// The same rule with the read dropped: read as true or false, a broader rule.
const BELOW_REFERENCE_DROPPED: &str = r#"
@id("below-reference")
forbid (principal, action, resource)
when { context.tree.untrusted_content };
"#;

const TOOL_LITERAL_RULE: &str = "platform::tool-literal";

/// Reads an attribute of a tool the rule names, which is not the resource of a
/// call to any other tool.
const TOOL_LITERAL: &str = r#"
@id("tool-literal")
forbid (principal, action, resource)
when { (if principal.autonomy_level < 4 then Tatarus::Tool::"payments-mcp/void_refund".high_impact else false) || context.tree.untrusted_content };
"#;

const TOOL_LITERAL_REORDERED: &str = r#"
@id("tool-literal")
forbid (principal, action, resource)
when { context.tree.untrusted_content || (if principal.autonomy_level < 4 then Tatarus::Tool::"payments-mcp/void_refund".high_impact else false) };
"#;

const FAR_FUTURE_RULE: &str = "platform::far-future";

/// A `datetime` offset that overflows, for agents below autonomy level 4
/// (R2-2). The operands are literals, so every request that reaches it raises
/// the error, and the probes Proof 2 evaluates do not reach it.
const FAR_FUTURE: &str = r#"
@id("far-future")
forbid (principal, action, resource)
when { (if principal.autonomy_level < 4 then datetime("2024-01-01").offset(duration("9223372036854775807ms")) > datetime("2024-01-01") else true) && context.tree.untrusted_content };
"#;

const FAR_FUTURE_REORDERED: &str = r#"
@id("far-future")
forbid (principal, action, resource)
when { context.tree.untrusted_content && (if principal.autonomy_level < 4 then datetime("2024-01-01").offset(duration("9223372036854775807ms")) > datetime("2024-01-01") else true) };
"#;

const LARGE_RULE: &str = "platform::block-untrusted-large";

/// A rule made only of constructs known to be free of evaluation errors: a
/// guarded `decimal` comparison, a named entity compared but not read, and the
/// taint of the tree.
const LARGE_UNTRUSTED: &str = r#"
@id("block-untrusted-large")
forbid (principal, action, resource)
when { (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true) && principal != Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference" && context.tree.untrusted_content };
"#;

/// The same conditions in the opposite order.
const LARGE_UNTRUSTED_REORDERED: &str = r#"
@id("block-untrusted-large")
forbid (principal, action, resource)
when { context.tree.untrusted_content && principal != Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference" && (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true) };
"#;

/// The same rule with a lower limit.
const LARGE_UNTRUSTED_TIGHTER: &str = r#"
@id("block-untrusted-large")
forbid (principal, action, resource)
when { (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("400.0000")) else true) && principal != Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference" && context.tree.untrusted_content };
"#;

/// The base schema with an optional `Long` quantity and an optional `decimal`
/// amount.
fn schema() -> PolicySchema {
    PolicySchema::parse(
        &BASE_SCHEMA.replace("input: {},", "input: { qty?: Long, amount_usd?: decimal },"),
    )
    .unwrap()
}

/// A refund of `qty` units on a trusted tree, by an agent at autonomy level 3
/// that is not the reference agent.
fn refund_of(qty: i64) -> DecisionInput {
    let mut request = common::make_refund_input("0.0000");
    request.context.input = json!({ "qty": qty });
    request.context.arg_zones = json!({});
    request
}

/// 9 × 10¹⁵ units: below 2⁵³, so a canonical JSON integer, and times 10⁴ it
/// overflows a 64-bit `Long`.
const OVERFLOWING_QTY: i64 = 9_000_000_000_000_000;

fn rule(id: &str) -> RuleId {
    RuleId::parse(id).unwrap()
}

fn named_entity(entity: &str) -> FallibleConstruct {
    FallibleConstruct::NamedEntityAttribute {
        entity: entity.to_owned(),
    }
}

fn prove_with(
    candidate: &str,
    previous: &str,
    exceptions: &[&str],
    signers: usize,
) -> Result<PolicyStore, ProofError> {
    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let teams = vec![(Namespace::parse("finance").unwrap(), TEAM.to_owned())];
    let inventory = TeamInventory::default();
    let schema = schema();
    let exceptions: Vec<RuleId> = exceptions.iter().map(|id| rule(id)).collect();
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: candidate,
        teams: &teams,
        previous_floor: Some((previous, &schema)),
        floor_exceptions: &exceptions,
        distinct_signer_count: signers,
        inventory: &inventory,
        recorded_corpus: &[],
    })
    .map(|(store, _report)| store)
}

fn prove(candidate: &str, previous: &str) -> Result<PolicyStore, ProofError> {
    prove_with(candidate, previous, &[], 2)
}

/// The store of a first floor, which no previous floor constrains.
fn first_floor(floor: &str) -> PolicyStore {
    let trust_domain = TrustDomain::parse("prod.tatarus.internal").unwrap();
    let teams = vec![(Namespace::parse("finance").unwrap(), TEAM.to_owned())];
    let inventory = TeamInventory::default();
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &trust_domain,
        version: BundleVersion(1),
        schema: &schema(),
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

/// Whether a rule's evaluation error of this kind denied the call.
fn is_error_deny(decision: &Decision, kind: EvaluationErrorKind) -> bool {
    matches!(decision, Decision::Deny(denial) if *denial.detail() == DenialDetail::EvaluationError(kind))
}

fn is_deny(decision: &Decision) -> bool {
    matches!(decision, Decision::Deny(_))
}

fn is_allow(decision: &Decision) -> bool {
    matches!(decision, Decision::Allow(_))
}

/// The rule and construct a [`ProofError::FloorFallibleRuleChanged`] names,
/// with what a trusted refund gets if the publish was accepted instead.
fn fallible_refusal(result: Result<PolicyStore, ProofError>) -> (String, FallibleConstruct) {
    match result {
        Err(ProofError::FloorFallibleRuleChanged { rule, construct }) => {
            (rule.as_str().to_owned(), construct)
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(store) => panic!(
            "accepted; a trusted refund now gets {:?}, an overflowing one {:?}",
            evaluate(&store, &refund_of(5)),
            evaluate(&store, &refund_of(OVERFLOWING_QTY))
        ),
    }
}

/// A previous floor rule, the candidates that reorder or drop its conditions,
/// its identifier and the construct that holds it.
type ChangedRule = (
    &'static str,
    Vec<&'static str>,
    &'static str,
    FallibleConstruct,
);

/// Each previous floor rule above that can raise an evaluation error.
fn changed_rules() -> Vec<ChangedRule> {
    vec![
        (
            BULK_UNTRUSTED,
            vec![BULK_UNTRUSTED_REORDERED, ALL_UNTRUSTED_SAME_ID],
            BULK_RULE,
            FallibleConstruct::LongArithmetic,
        ),
        (
            BULK_UNLESS_FIRST,
            vec![BULK_UNTRUSTED_REORDERED, ALL_UNTRUSTED_SAME_ID],
            BULK_RULE,
            FallibleConstruct::LongArithmetic,
        ),
        (
            BELOW_REFERENCE,
            vec![BELOW_REFERENCE_REORDERED, BELOW_REFERENCE_DROPPED],
            REFERENCE_RULE,
            named_entity(REFERENCE_AGENT),
        ),
        (
            TOOL_LITERAL,
            vec![TOOL_LITERAL_REORDERED],
            TOOL_LITERAL_RULE,
            named_entity(r#"Tatarus::Tool::"payments-mcp/void_refund""#),
        ),
        (
            FAR_FUTURE,
            vec![FAR_FUTURE_REORDERED],
            FAR_FUTURE_RULE,
            FallibleConstruct::DatetimeOrDuration {
                function: "offset".to_owned(),
            },
        ),
    ]
}

#[test]
fn each_previous_rule_denies_a_refund_that_its_candidates_allow() {
    // Without this baseline the refusals below could be for a rule that never
    // denied anything.
    for previous in [BULK_UNTRUSTED, BULK_UNLESS_FIRST] {
        let store = first_floor(previous);
        let decision = evaluate(&store, &refund_of(OVERFLOWING_QTY));
        assert!(is_error_deny(
            &decision,
            EvaluationErrorKind::IntegerOverflow
        ));
        assert!(is_allow(&evaluate(&store, &refund_of(5))));
    }
    for candidate in [BULK_UNTRUSTED_REORDERED, ALL_UNTRUSTED_SAME_ID] {
        let store = first_floor(candidate);
        assert!(is_allow(&evaluate(&store, &refund_of(OVERFLOWING_QTY))));
    }
    // A trusted refund by an agent that is not the reference agent.
    let store = first_floor(BELOW_REFERENCE);
    let decision = evaluate(&store, &refund_of(5));
    assert!(is_error_deny(
        &decision,
        EvaluationErrorKind::EntityDoesNotExist
    ));
    for candidate in [BELOW_REFERENCE_REORDERED, BELOW_REFERENCE_DROPPED] {
        assert!(is_allow(&evaluate(&first_floor(candidate), &refund_of(5))));
    }
    let decision = evaluate(&first_floor(FAR_FUTURE), &refund_of(5));
    assert!(is_error_deny(
        &decision,
        EvaluationErrorKind::ExtensionFunction
    ));
    assert!(is_allow(&evaluate(
        &first_floor(FAR_FUTURE_REORDERED),
        &refund_of(5)
    )));
}

#[test]
fn reordering_or_dropping_a_condition_of_a_fallible_rule_is_refused() {
    for (previous, candidates, held, construct) in changed_rules() {
        for candidate in candidates {
            assert_eq!(
                fallible_refusal(prove(candidate, previous)),
                (held.to_owned(), construct.clone()),
                "{candidate}"
            );
        }
        // Dropping the rule, or keeping it under another identifier, is a
        // change too.
        assert_eq!(
            fallible_refusal(prove(UNTRUSTED, previous)),
            (held.to_owned(), construct.clone())
        );
        let (_, name) = held.split_once("::").unwrap();
        let renamed = previous.replace(name, &format!("{name}-v2"));
        assert_ne!(renamed, previous);
        assert_eq!(
            fallible_refusal(prove(&renamed, previous)),
            (held.to_owned(), construct)
        );
    }
    for (candidate, previous, parts) in [
        (
            BULK_UNTRUSTED_REORDERED,
            BULK_UNTRUSTED,
            vec![
                "`platform::block-untrusted-bulk`",
                "(`Long` arithmetic that can overflow)",
            ],
        ),
        (
            BELOW_REFERENCE_REORDERED,
            BELOW_REFERENCE,
            vec![
                "`platform::below-reference`",
                r#"(an attribute of the named entity `Tatarus::Agent::"spiffe://prod.tatarus.internal/ns/finance/sa/reference"`)"#,
            ],
        ),
        (
            FAR_FUTURE_REORDERED,
            FAR_FUTURE,
            vec![
                "`platform::far-future`",
                "(a datetime/duration operation (`offset`))",
            ],
        ),
    ] {
        let Err(error) = prove(candidate, previous) else {
            panic!("accepted");
        };
        let message = error.to_string();
        for part in parts.into_iter().chain([
            "can raise an evaluation error",
            "an evaluation error denies the request",
            "keep the rule exactly as it was",
            "two signers",
            "conditions in order",
        ]) {
            assert!(message.contains(part), "{message:?} lacks {part:?}");
        }
    }
}

#[test]
fn a_fallible_rule_kept_exactly_as_it_was_is_accepted() {
    // Exactly as it was means the same policy: the same identifier,
    // conditions and annotations, however the text is laid out, beside any
    // other rule.
    let reformatted = "// The bulk test first.\n@id(\"block-untrusted-bulk\") forbid(principal,action,resource) when {(if context.input has qty then context.input.qty*10000>100000000 else true)&&context.tree.untrusted_content};";
    for previous in [BULK_UNTRUSTED, BULK_UNLESS_FIRST] {
        let with_another = format!("{previous}{UNTRUSTED}");
        for candidate in [previous, with_another.as_str()] {
            let store = prove(candidate, previous).unwrap();
            assert!(is_deny(&evaluate(&store, &refund_of(OVERFLOWING_QTY))));
            assert!(is_allow(&evaluate(&store, &refund_of(5))));
        }
    }
    prove(reformatted, BULK_UNTRUSTED).unwrap();
    for previous in [BELOW_REFERENCE, FAR_FUTURE] {
        let with_another = format!("{previous}{UNTRUSTED}");
        for candidate in [previous, with_another.as_str()] {
            let store = prove(candidate, previous).unwrap();
            assert!(is_deny(&evaluate(&store, &refund_of(5))));
        }
    }
    // The rules beside it are judged as before: dropping one needs an
    // exception for it, and nothing more.
    let both = format!("{BULK_UNTRUSTED}{UNTRUSTED}");
    assert!(matches!(
        prove(BULK_UNTRUSTED, &both),
        Err(ProofError::FloorMonotonicityViolation(_))
    ));
    prove_with(
        BULK_UNTRUSTED,
        &both,
        &["platform::block-untrusted-taint"],
        2,
    )
    .unwrap();
    // An annotation is part of the rule.
    let annotated = BULK_UNTRUSTED.replace(
        "@id(\"block-untrusted-bulk\")",
        "@id(\"block-untrusted-bulk\")\n@note(\"bulk\")",
    );
    assert_eq!(
        fallible_refusal(prove(&annotated, BULK_UNTRUSTED)),
        (BULK_RULE.to_owned(), FallibleConstruct::LongArithmetic)
    );
}

#[test]
fn two_signers_may_except_a_changed_fallible_rule() {
    for previous in [BULK_UNTRUSTED, BULK_UNLESS_FIRST] {
        for candidate in [ALL_UNTRUSTED_SAME_ID, BULK_UNTRUSTED_REORDERED] {
            let store = prove_with(candidate, previous, &[BULK_RULE], 2).unwrap();
            // The exception says the denial may go, and it does.
            assert!(is_allow(&evaluate(&store, &refund_of(OVERFLOWING_QTY))));
        }
    }
    for candidate in [BELOW_REFERENCE_REORDERED, BELOW_REFERENCE_DROPPED] {
        let store = prove_with(candidate, BELOW_REFERENCE, &[REFERENCE_RULE], 2).unwrap();
        assert!(is_allow(&evaluate(&store, &refund_of(5))));
    }
    // One signer cannot, and an exception for another rule excepts nothing
    // here.
    assert!(matches!(
        prove_with(ALL_UNTRUSTED_SAME_ID, BULK_UNTRUSTED, &[BULK_RULE], 1),
        Err(ProofError::FloorExceptionNeedsTwoSigners { signer_count: 1 })
    ));
    let previous = format!("{BULK_UNTRUSTED}{UNTRUSTED}");
    assert_eq!(
        fallible_refusal(prove_with(
            &format!("{ALL_UNTRUSTED_SAME_ID}{UNTRUSTED}"),
            &previous,
            &["platform::block-untrusted-taint"],
            2,
        )),
        (BULK_RULE.to_owned(), FallibleConstruct::LongArithmetic)
    );
}

#[test]
fn a_rule_whose_arithmetic_is_on_literals_alone_is_not_held() {
    // `2 * 5` is worked out here and cannot overflow, so the rule raises no
    // error that a request decides, and the comparison judges it as before:
    // dropping a condition is a broadening.
    let previous = r#"
@id("block-untrusted-near-the-edge")
forbid (principal, action, resource)
when { context.tree.untrusted_content && context.hops_left < 2 * 5 };
"#;
    let broader = r#"
@id("block-untrusted-near-the-edge")
forbid (principal, action, resource)
when { context.tree.untrusted_content };
"#;
    prove(broader, previous).unwrap();
}

#[test]
fn a_rule_of_listed_constructs_is_judged_by_the_comparison_as_before() {
    // A guarded `decimal` limit, as the repository's floors write one, and a
    // named entity compared but not read: nothing here can raise an
    // evaluation error, so reordering, dropping a condition and tightening
    // the limit need no exception, and loosening it is still refused.
    for candidate in [
        LARGE_UNTRUSTED,
        LARGE_UNTRUSTED_REORDERED,
        LARGE_UNTRUSTED_TIGHTER,
        UNTRUSTED
            .replace("block-untrusted-taint", "block-untrusted-large")
            .as_str(),
    ] {
        prove(candidate, LARGE_UNTRUSTED).unwrap();
    }
    let looser = LARGE_UNTRUSTED.replace("500.0000", "600.0000");
    match prove(&looser, LARGE_UNTRUSTED) {
        Err(ProofError::FloorMonotonicityViolation(counterexample)) => {
            assert_eq!(counterexample.weakened_rule.as_str(), LARGE_RULE);
        }
        other => panic!("a looser limit got {other:?}"),
    }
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
    fn sign(&self, version: u64, floor: &str, previous: &str, exceptions: &[&str]) -> Envelope {
        let two: [&dyn Signer; 2] = [&self.keyring.alice, &self.keyring.bob];
        let schema = schema();
        sign_platform_bundle(SignPlatformRequest {
            trust_domain: self.keyring.trust_domain.clone(),
            version: BundleVersion(version),
            schema: &schema,
            floor_cedar: floor.to_owned(),
            teams: Self::team(),
            previous_floor: Some((previous, &schema)),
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
    fn sign_raw(&self, version: u64, floor: &str) -> Envelope {
        let doc = PolicyBundleDocument {
            schema: POLICY_BUNDLE_SCHEMA.to_owned(),
            trust_domain: self.keyring.trust_domain.clone(),
            version,
            annotation_semantics: ANNOTATION_SEMANTICS,
            policy_schema: schema().text().to_owned(),
            is_rollback: false,
            kind: PolicyBundleKind::Platform {
                floor_cedar: floor.to_owned(),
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
fn an_engine_refuses_a_bundle_that_reorders_or_drops_a_condition_of_a_fallible_rule() {
    // Two signers can sign a document without the publish-time proofs; the
    // Engine runs the floor check itself against the floor it holds.
    for (previous, candidate, held) in [
        (BULK_UNTRUSTED, BULK_UNTRUSTED_REORDERED, BULK_RULE),
        (BELOW_REFERENCE, BELOW_REFERENCE_REORDERED, REFERENCE_RULE),
        (BELOW_REFERENCE, BELOW_REFERENCE_DROPPED, REFERENCE_RULE),
        (FAR_FUTURE, FAR_FUTURE_REORDERED, FAR_FUTURE_RULE),
    ] {
        let engine = Engine::new();
        let v1 = engine.sign(1, previous, "", &[]);
        let v2 = engine.sign_raw(2, candidate);
        let mut loader = engine.open("engine-version.json");
        loader.apply_envelope(&v1, engine.as_of).unwrap();
        match loader.apply_envelope(&v2, engine.as_of) {
            Err(BundleLoadError::FloorMonotonicity(ProofError::FloorFallibleRuleChanged {
                rule,
                ..
            })) => assert_eq!(rule.as_str(), held),
            other => panic!("the changed bundle got {other:?}"),
        }
        assert_eq!(loader.running_version(), Some(BundleVersion(1)));
    }
}

#[test]
fn a_rollback_over_a_changed_fallible_rule_lists_it_and_loads() {
    // v2 changes the rule, which two signers except. The rollback to v1
    // changes it back, so its computed exceptions name it, and both an Engine
    // that followed v2 and one that skipped it load the rollback.
    for (previous, candidate, held) in [
        (BULK_UNTRUSTED, BULK_UNTRUSTED_REORDERED, BULK_RULE),
        (BELOW_REFERENCE, BELOW_REFERENCE_REORDERED, REFERENCE_RULE),
    ] {
        let engine = Engine::new();
        let v1 = engine.sign(1, previous, "", &[]);
        let v2 = engine.sign(2, candidate, previous, &[held]);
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
        assert!(rollback.floor_exceptions_computed);
        let PolicyBundleKind::Platform {
            floor_exceptions, ..
        } = &rollback.document.kind
        else {
            panic!("a rollback is a platform bundle");
        };
        assert_eq!(floor_exceptions, &vec![rule(held)]);

        let mut followed = engine.open("followed-version.json");
        followed.apply_envelope(&v1, engine.as_of).unwrap();
        followed.apply_envelope(&v2, engine.as_of).unwrap();
        assert_eq!(
            followed
                .apply_envelope(&rollback.envelope, engine.as_of)
                .unwrap(),
            BundleVersion(3)
        );
        let mut skipped = engine.open("skipped-version.json");
        skipped.apply_envelope(&v1, engine.as_of).unwrap();
        assert_eq!(
            skipped
                .apply_envelope(&rollback.envelope, engine.as_of)
                .unwrap(),
            BundleVersion(3)
        );
    }
}
