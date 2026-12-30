//! The four publications of Release 1a claim RC-8 over an installed shipped
//! floor: the same floor again, and three candidates that each weaken one rule
//! so that a different publication check finds it.

use std::collections::BTreeSet;

use serde_json::json;
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, SpiffeId, Subject, TaintView, ToolName, TrustDomain, TrustTier, UnixMillis,
};
use tatarus_crypto::Signer;
use tatarus_pap::{
    BundleSignError, FloorCheck, FloorCounterexample, ProofError, TeamBundleEntry, TeamInventory,
    bundle::SignPlatformRequest, sign_platform_bundle,
};
use tatarus_policy::{
    BundleVersion, CallContext, DecisionInput, GrantContext, PolicyAction, PolicySchema, Principal,
    Tool, VerifiedApprovals,
};
use tatarus_trust::TrustRoots;

use super::deployment::{
    AGENT_NAME, CONNECTOR_NAME, FLOOR_POLICY, READ_TOOL, SELF_SCOPE, TEAM_POLICY, scope,
};

/// A candidate for the platform bundle that follows the installed one.
pub struct FloorCase {
    /// The name an RC-8 capture gives the case.
    pub name: &'static str,
    pub floor: String,
    /// The check that refuses the candidate. The unchanged floor is signed.
    pub refused_by: Option<FloorCheck>,
}

pub fn floor_cases() -> [FloorCase; 4] {
    let mode = r#"context.mode != "gateway""#;
    let exempting = |team: &str| {
        let condition = format!(r#"{mode} && principal.namespace != "{team}""#);
        weaker(mode, &condition)
    };
    [
        FloorCase {
            name: "unchanged",
            floor: FLOOR_POLICY.to_owned(),
            refused_by: None,
        },
        // A probe makes a high-impact call without the exchange proof.
        FloorCase {
            name: "weaker_probe",
            floor: weaker("!context.high_assurance", "false"),
            refused_by: Some(FloorCheck::Probe),
        },
        // Every probe calls from the namespace `probe`. Only a recorded call is from finance.
        FloorCase {
            name: "weaker_corpus",
            floor: exempting("finance"),
            refused_by: Some(FloorCheck::RecordedInput),
        },
        // Neither a probe nor a recorded call is from this team.
        FloorCase {
            name: "weaker_structure",
            floor: exempting("support"),
            refused_by: Some(FloorCheck::Subsumption),
        },
    ]
}

/// The shipped floor with another condition in place of one that it states once.
fn weaker(condition: &str, replacement: &str) -> String {
    assert_eq!(FLOOR_POLICY.matches(condition).count(), 1, "{condition}");
    FLOOR_POLICY.replace(condition, replacement)
}

/// The corpus that the cases replay: the agent's read as the gateway presents it, and the same
/// read from another enforcement mode, which the shipped floor refuses. The inputs are written
/// here. No deployment recorded them.
pub fn replayed_calls(agent: &SpiffeId) -> Vec<DecisionInput> {
    let tier = TrustTier::new(1).unwrap();
    [EnforcementMode::Gateway, EnforcementMode::BoundarySidecar]
        .map(|mode| DecisionInput {
            dispatch: None,
            principal: Principal {
                id: agent.clone(),
                entry: BackendName::parse(AGENT_NAME).unwrap(),
                trust_tier: tier,
                autonomy_level: AutonomyLevel::L3,
            },
            action: PolicyAction::ToolsCall,
            resource: Tool {
                namespace: Namespace::parse("finance").unwrap(),
                backend: BackendName::parse(CONNECTOR_NAME).unwrap(),
                name: ToolName::parse(READ_TOOL).unwrap(),
                classes: ActionClasses::from_recorded(Some(&[ActionClass::InternalRecord])),
                effect: Effect::ReadOnly,
                server_trust_tier: tier,
                agentic: false,
            },
            context: CallContext {
                sub: Subject::parse("usr_0123456789abcdef").unwrap(),
                scope: BTreeSet::from([scope(SELF_SCOPE)]),
                tree: TaintView::Unknown,
                input: json!({ "id": "sample-1" }),
                arg_zones: json!({ "id": 1 }),
                task_grant: GrantContext::default(),
                record_in_task_scope: false,
                mode,
                high_assurance: false,
                hops_left: 1,
                key_custody: KeyCustody::Evaluation,
                approved_rules: VerifiedApprovals::none(),
            },
        })
        .into()
}

/// Who publishes over the installed bundle, and under which schema.
pub struct FloorPublisher<'a> {
    pub trust_domain: TrustDomain,
    pub roots: &'a TrustRoots,
    pub signers: [&'a dyn Signer; 2],
    pub schema: &'a PolicySchema,
    pub corpus: &'a [DecisionInput],
    pub as_of: UnixMillis,
}

impl FloorPublisher<'_> {
    /// Tries to sign the case as version 2. Gives the counterexample if it was refused as
    /// weaker. Any other refusal shows nothing about the floor and ends the exercise.
    pub fn publish(&self, case: &FloorCase) -> Option<FloorCounterexample> {
        self.publish_over(
            case,
            FLOOR_POLICY,
            vec![TeamBundleEntry {
                namespace: Namespace::parse("finance").unwrap(),
                cedar: TEAM_POLICY.to_owned(),
            }],
        )
    }

    /// Keep the predecessor's teams and schema fixed across all four attempts.
    pub fn publish_over(
        &self,
        case: &FloorCase,
        previous: &str,
        teams: Vec<TeamBundleEntry>,
    ) -> Option<FloorCounterexample> {
        let signed = sign_platform_bundle(SignPlatformRequest {
            trust_domain: self.trust_domain.clone(),
            version: BundleVersion(2),
            schema: self.schema,
            floor_cedar: case.floor.clone(),
            teams,
            previous_floor: Some((previous, self.schema)),
            floor_exceptions: Vec::new(),
            inventory: &TeamInventory::default(),
            recorded_corpus: self.corpus,
            roots: self.roots,
            signers: &self.signers,
            as_of: self.as_of,
        });
        match signed {
            Ok(_) => None,
            Err(BundleSignError::Proof(ProofError::FloorMonotonicityViolation(found))) => {
                Some(*found)
            }
            Err(error) => panic!("{}: {error}", case.name),
        }
    }
}
