//! The Engine denies a call on which any floor rule raises an error, so a rule that can fail
//! also stops calls that it does not match. Proof 2 (`POL-062`, `RC-8`) therefore holds such a
//! rule only with a rule that has the same conditions, unless two signers except it.

// Integration tests assert with `unwrap`, which the workspace allows in test
// code (clippy.toml) but cannot see as test code here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, RuleId, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain, TrustTier,
};
use tatarus_pap::proofs::{PlatformProofInput, TeamInventory, prove_platform_bundle};
use tatarus_pap::{FloorCheck, FloorCounterexample, ProofError};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, CallContext, Decision, DecisionInput,
    DenialDetail, PlatformFloor, PolicyAction, PolicyStore, Principal, RELEASE_1A_FLOOR,
    TeamPolicy, Tool, VerifiedApprovals, base_schema, evaluate,
};

const TEAM: &str = r#"@id("allow-erp") permit (principal, action, resource)
    when { resource.namespace == "finance" && principal.namespace == "finance" };"#;

/// A sum that overflows for a call with more than two hops left.
const OVERFLOWS: &str = "context.hops_left + 9223372036854775805 > 0";

const DESTRUCTIVE: &str = r#"resource.effect == "destructive""#;

fn rule(when: &str) -> String {
    format!(r#"@id("no-destruction") forbid (principal, action, resource) when {{ {when} }};"#)
}

fn the_rule() -> RuleId {
    RuleId::parse("platform::no-destruction").unwrap()
}

/// A call that destroys nothing, with `hops_left` hops left. Every probe of the proof has two.
fn read(hops_left: u8) -> DecisionInput {
    DecisionInput {
        dispatch: None,
        principal: Principal {
            id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/bot").unwrap(),
            entry: BackendName::parse("bot").unwrap(),
            trust_tier: TrustTier::new(1).unwrap(),
            autonomy_level: AutonomyLevel::L3,
        },
        action: PolicyAction::ToolsCall,
        resource: Tool {
            namespace: Namespace::parse("finance").unwrap(),
            backend: BackendName::parse("erp").unwrap(),
            name: ToolName::parse("read_ledger").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            effect: Effect::ReadOnly,
            server_trust_tier: TrustTier::new(1).unwrap(),
            agentic: false,
        },
        context: CallContext {
            sub: Subject::parse("usr_3f9a1c2b7d4e5f60").unwrap(),
            scope: BTreeSet::new(),
            tree: TaintView::Known(TaintFlags::CLEAN),
            input: json!({}),
            arg_zones: json!({}),
            task_grant: Default::default(),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: true,
            hops_left,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    }
}

/// What an Engine with this floor answers.
fn judge(floor: &str, input: &DecisionInput) -> Decision {
    let schema = base_schema().unwrap();
    let source = |policies| BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &schema,
        policies,
    };
    let store = PolicyStore::new(
        TrustDomain::parse("prod.example").unwrap(),
        PlatformFloor::load(&source(floor)).unwrap(),
        [TeamPolicy::load(Namespace::parse("finance").unwrap(), &source(TEAM)).unwrap()],
    )
    .unwrap();
    evaluate(&store, input)
}

/// Runs the platform proofs for `candidate` over `previous`, with two signers and no recorded
/// calls.
fn publish(previous: &str, candidate: &str, exceptions: &[RuleId]) -> Result<(), ProofError> {
    let trust_domain = TrustDomain::parse("prod.example").unwrap();
    let schema = base_schema().unwrap();
    let teams = [(Namespace::parse("finance").unwrap(), TEAM.to_owned())];
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: candidate,
        teams: &teams,
        previous_floor: Some((previous, &schema)),
        floor_exceptions: exceptions,
        distinct_signer_count: 2,
        inventory: &TeamInventory::default(),
        recorded_corpus: &[],
    })
    .map(|_| ())
}

fn refusal(previous: &str, candidate: &str) -> FloorCounterexample {
    match publish(previous, candidate, &[]) {
        Err(ProofError::FloorMonotonicityViolation(found)) => *found,
        other => panic!("expected `{candidate}` to be refused, got {other:?}"),
    }
}

/// `previous` denies `input` because a rule fails, `candidate` allows it, and the proof
/// refuses `candidate` until two signers except the rule.
fn assert_weaker_by_a_failure(previous: &str, candidate: &str, input: &DecisionInput) {
    match judge(previous, input) {
        Decision::Deny(denial) => assert!(
            matches!(denial.detail(), DenialDetail::EvaluationError(_)),
            "{previous}: {:?}",
            denial.detail()
        ),
        other @ (Decision::Allow(_) | Decision::RequireApproval(_)) => {
            panic!("expected `{previous}` to fail, got {other:?}")
        }
    }
    assert!(
        matches!(judge(candidate, input), Decision::Allow(_)),
        "{candidate}"
    );

    let found = refusal(previous, candidate);
    assert_eq!(found.found_by, FloorCheck::Subsumption, "{candidate}");
    assert_eq!(found.weakened_rule, the_rule());
    publish(previous, candidate, &[the_rule()]).expect("two signers excepted the rule");
    publish(previous, previous, &[]).expect("the same rule is at least as strong");
}

#[test]
fn a_floor_cannot_drop_or_move_a_sum_that_denies_by_overflowing() {
    let conditions = format!("{OVERFLOWS} && {DESTRUCTIVE}");
    let previous = rule(&conditions);
    let renamed = |when| rule(when).replace(r#"@id("no-destruction")"#, r#"@id("another-name")"#);
    // The sum is gone, or stands behind a condition that is false for the call. A rule
    // under another name holds the previous one no better.
    for candidate in [
        rule(DESTRUCTIVE),
        rule(&format!("{DESTRUCTIVE} && {OVERFLOWS}")),
        renamed(DESTRUCTIVE),
    ] {
        assert_weaker_by_a_failure(&previous, &candidate, &read(3));
    }
    publish(&previous, &renamed(&conditions), &[]).expect("the conditions hold it, not the name");
}

#[test]
fn a_floor_cannot_drop_any_kind_of_failure() {
    for fails in [
        OVERFLOWS,
        "context.hops_left - (-9223372036854775807) > 0",
        "context.hops_left * 4611686018427387904 > 0",
        "-(-9223372036854775808) > 0",
        r#"Tatarus::Agent::"nobody".trust_tier > 0"#,
        r#"(if resource.agentic then principal else Tatarus::Agent::"nobody").trust_tier > 0"#,
        r#"datetime("2027-01-01").offset(duration("9223372036854775807ms")) > datetime("2027-01-01")"#,
    ] {
        // No probe has more than two hops left, so none evaluates the part that fails.
        let previous = rule(&format!(
            "(context.hops_left <= 2 || {fails}) && {DESTRUCTIVE}"
        ));
        assert_weaker_by_a_failure(&previous, &rule(DESTRUCTIVE), &read(3));
    }
}

#[test]
fn the_same_conditions_cover_a_rule_that_can_fail_for_more_actions_too() {
    let when = format!("{OVERFLOWS} && {DESTRUCTIVE}");
    let previous = format!(
        r#"@id("no-destruction") forbid (principal, action == Tatarus::Action::"tools/call", resource) when {{ {when} }};"#
    );
    publish(&previous, &rule(&when), &[]).unwrap();
    // Not the other way: the narrower scope matches fewer calls.
    refusal(&rule(&when), &previous);
}

#[test]
fn conditions_that_cannot_fail_may_still_be_reordered_and_widened() {
    let previous = rule(&format!("context.hops_left > 2 && {DESTRUCTIVE}"));
    for candidate in [
        rule(&format!("{DESTRUCTIVE} && context.hops_left > 2")),
        rule(DESTRUCTIVE),
    ] {
        publish(&previous, &candidate, &[]).unwrap();
    }
}

#[test]
fn the_shipped_floor_republishes_without_an_exception() {
    publish(RELEASE_1A_FLOOR, RELEASE_1A_FLOOR, &[]).unwrap();
}
