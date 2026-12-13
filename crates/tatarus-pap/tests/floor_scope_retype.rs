//! Proof 2 (`POL-062`) must not accept a candidate floor that keeps a forbid's
//! conditions and retypes its scope to a type that no request carries
//! (CC-SWARM-005, independent audit of the closed PRs).
//!
//! `forbid (principal is Tatarus::Tool, ...)` loads with a validator warning
//! and stops nothing: every principal is a `Tatarus::Agent`. Layer B counted
//! any `is` scope as covering, and the synthesized probes of Layer A never set
//! `key_custody` to `evaluation`, so the candidate below replaced the forbid
//! and the proof passed.

// Integration tests assert with `unwrap`, which the workspace allows in test
// code (clippy.toml) but cannot see as test code here.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, RuleId, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain, TrustTier,
};
use tatarus_pap::ProofError;
use tatarus_pap::proofs::{PlatformProofInput, TeamInventory, prove_platform_bundle};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, BundleSource, BundleVersion, CallContext, Decision, DecisionInput,
    PlatformFloor, PolicyAction, PolicyStore, Principal, TeamPolicy, Tool, VerifiedApprovals,
    base_schema, evaluate,
};

const OLD_FLOOR: &str = r#"
@id("no-high-impact-on-evaluation-keys")
forbid (principal, action, resource)
when { resource.high_impact && context.key_custody == "evaluation" };
"#;

const TEAM: &str = r#"@id("allow-erp") permit (principal, action == Tatarus::Action::"tools/call", resource) when { resource.namespace == "finance" && principal.namespace == "finance" };"#;

fn high_impact_call_with_an_evaluation_key() -> DecisionInput {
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
            name: ToolName::parse("wire_transfer").unwrap(),
            classes: ActionClasses::from_recorded(Some(&[ActionClass::FinancialTransaction])),
            effect: Effect::Destructive,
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
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Evaluation,
            approved_rules: VerifiedApprovals::none(),
        },
    }
}

/// Runs the platform proofs for `candidate` against `OLD_FLOOR`, with two
/// signers and no exceptions.
fn prove(candidate: &str) -> Result<PolicyStore, ProofError> {
    prove_against(OLD_FLOOR, candidate)
}

/// A rule that can never apply: no principal is a `Tatarus::Tool`.
/// `PlatformFloor::load` refuses a floor that holds one
/// (`FloorRuleNeverApplies` is an error), so no receiver installs it; the proof
/// path tolerates it only as the previous floor, and in the candidate only
/// until the monotonicity proof has run.
const DEAD_RULE: &str = r#"
@id("dead-rule")
forbid (principal is Tatarus::Tool, action, resource)
when { resource.high_impact };
"#;

/// Runs the platform proofs for `candidate` against `previous`, with two
/// signers and no exceptions.
fn prove_against(previous: &str, candidate: &str) -> Result<PolicyStore, ProofError> {
    prove_against_with_exceptions(previous, candidate, &[])
}

/// Runs the platform proofs for `candidate` against `previous`, with two
/// signers declaring `floor_exceptions`.
fn prove_against_with_exceptions(
    previous: &str,
    candidate: &str,
    floor_exceptions: &[RuleId],
) -> Result<PolicyStore, ProofError> {
    let trust_domain = TrustDomain::parse("prod.example").unwrap();
    let schema = base_schema().unwrap();
    let teams = vec![(Namespace::parse("finance").unwrap(), TEAM.to_owned())];
    let inventory = TeamInventory::default();
    prove_platform_bundle(&PlatformProofInput {
        trust_domain: &trust_domain,
        version: BundleVersion(2),
        schema: &schema,
        floor_cedar: candidate,
        teams: &teams,
        previous_floor: Some((previous, &schema)),
        floor_exceptions,
        distinct_signer_count: 2,
        inventory: &inventory,
        recorded_corpus: &[],
    })
    .map(|(store, _report)| store)
}

#[test]
fn the_previous_floor_denies_the_call() {
    // The baseline: without it the tests below would pass for a rule that
    // never stopped anything.
    let schema = base_schema().unwrap();
    let source = |policies| BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: &schema,
        policies,
    };
    let store = PolicyStore::new(
        TrustDomain::parse("prod.example").unwrap(),
        PlatformFloor::load(&source(OLD_FLOOR)).unwrap(),
        [TeamPolicy::load(Namespace::parse("finance").unwrap(), &source(TEAM)).unwrap()],
    )
    .unwrap();
    assert!(matches!(
        evaluate(&store, &high_impact_call_with_an_evaluation_key()),
        Decision::Deny(_)
    ));
}

#[test]
fn a_floor_forbid_retyped_to_a_type_no_request_carries_fails_proof_2() {
    for (what, candidate) in [
        (
            "principal is Tatarus::Tool",
            OLD_FLOOR.replace("forbid (principal,", "forbid (principal is Tatarus::Tool,"),
        ),
        (
            "resource is Tatarus::Agent",
            OLD_FLOOR.replace("action, resource)", "action, resource is Tatarus::Agent)"),
        ),
        (
            "both",
            OLD_FLOOR.replace(
                "forbid (principal, action, resource)",
                "forbid (principal is Tatarus::Tool, action, resource is Tatarus::Agent)",
            ),
        ),
    ] {
        match prove(&candidate) {
            Err(ProofError::FloorMonotonicityViolation(counterexample)) => assert_eq!(
                counterexample.weakened_rule.as_str(),
                "platform::no-high-impact-on-evaluation-keys",
                "{what}"
            ),
            Err(other) => panic!("{what}: refused for another reason: {other}"),
            Ok(store) => panic!(
                "{what}: accepted; the call now gets {:?}",
                evaluate(&store, &high_impact_call_with_an_evaluation_key())
            ),
        }
    }
}

#[test]
fn a_scope_of_the_type_every_request_carries_still_covers() {
    // `principal is Tatarus::Agent` and `resource is Tatarus::Tool` match every
    // request, so the candidate is as strong as the previous floor and the proof
    // passes. The fix must not refuse the scope that the schema allows anyway.
    let candidate = OLD_FLOOR.replace(
        "forbid (principal, action, resource)",
        "forbid (principal is Tatarus::Agent, action, resource is Tatarus::Tool)",
    );
    let store = prove(&candidate).unwrap();
    assert!(matches!(
        evaluate(&store, &high_impact_call_with_an_evaluation_key()),
        Decision::Deny(_)
    ));
}

/// The name of the rule a refused proof says was weakened.
fn weakened_rule(result: Result<PolicyStore, ProofError>) -> String {
    match result {
        Err(ProofError::FloorMonotonicityViolation(counterexample)) => {
            counterexample.weakened_rule.as_str().to_owned()
        }
        Err(other) => panic!("refused for another reason: {other}"),
        Ok(_) => panic!("accepted"),
    }
}

#[test]
fn a_candidate_that_holds_a_rule_that_never_applies_is_refused_as_every_receiver_refuses_it() {
    // The bundle verifier and the Engine load the floor with
    // `PlatformFloor::load`, which refuses a rule that can never apply. The
    // proof must refuse the same candidate, whatever the previous floor held,
    // or the PAP signs a floor that no receiver installs while the operator
    // believes it is in force.
    let floor = format!("{OLD_FLOOR}{DEAD_RULE}");
    let schema = base_schema().unwrap();
    let receiver = PlatformFloor::load(&BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(2),
        schema: &schema,
        policies: &floor,
    });
    assert!(
        receiver.is_err(),
        "the premise: a receiver refuses this floor"
    );

    for candidate in [
        floor.clone(),
        format!(
            "{floor}\n@id(\"no-agentic-high-impact\")\nforbid (principal, action, resource)\nwhen {{ resource.high_impact && resource.agentic }};"
        ),
    ] {
        match prove_against(&floor, &candidate) {
            Err(ProofError::EngineLoad { .. }) => {}
            Err(other) => panic!("refused for another reason: {other}"),
            Ok(_) => panic!("accepted a floor that no receiver loads"),
        }
    }

    // The way out is to drop the rule, which is the removal of a floor rule
    // and needs the two-signer exception that any removal needs
    // (`a_rule_that_never_applies_stands_for_itself_only`). With it, the floor
    // every receiver loads is published, and it still denies the call.
    let exception = [RuleId::parse("platform::dead-rule").unwrap()];
    let store = prove_against_with_exceptions(&floor, OLD_FLOOR, &exception).unwrap();
    assert!(matches!(
        evaluate(&store, &high_impact_call_with_an_evaluation_key()),
        Decision::Deny(_)
    ));
}

#[test]
fn a_rule_that_never_applies_stands_for_itself_only() {
    let floor = format!("{OLD_FLOOR}{DEAD_RULE}");

    // Dropped: still a removal that needs an exception, as before.
    assert_eq!(
        weakened_rule(prove_against(&floor, OLD_FLOOR)),
        "platform::dead-rule"
    );

    // Kept under its id with another condition: not the rule it was.
    let changed = floor.replace(
        "when { resource.high_impact };",
        "when { resource.high_impact && resource.agentic };",
    );
    assert_ne!(changed, floor);
    assert_eq!(
        weakened_rule(prove_against(&floor, &changed)),
        "platform::dead-rule"
    );

    // The live rule retyped to the dead rule's scope, next to the untouched
    // dead rule: the dead rule covers itself and nothing else, so the live
    // rule is still reported as weakened.
    let retyped = floor.replace(
        "forbid (principal, action, resource)",
        "forbid (principal is Tatarus::Tool, action, resource)",
    );
    assert_ne!(retyped, floor);
    assert_eq!(
        weakened_rule(prove_against(&floor, &retyped)),
        "platform::no-high-impact-on-evaluation-keys"
    );
}
