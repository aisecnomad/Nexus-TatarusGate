//! Publish-time proofs and static lint built on [`tatarus_policy`] (`POL-053`, `POL-060..065`,
//! `POL-070`, `POL-123`, `POL-136..137`, `RMP-049`).
//!
//! No policy bundle may be signed by the Policy Administration Point unless the
//! proofs in this module hold:
//! - **Proof 1 (`POL-061`)**: Every team `permit` is confined to that team's own
//!   principals (`principal.namespace == "<team>"` or `SpiffeId` in `<team>`) and
//!   resources (`resource.namespace == "<team>"` or a backend owned by `<team>`).
//! - **Proof 2 (`POL-062`)**: Every request that a previous [`PlatformFloor`]
//!   denied or held is still denied or held with at least equal strength by the
//!   new floor, unless two distinct [`tatarus_trust::Role::PolicySigner`] signers
//!   explicitly list the loosened/removed rule in `floor_exceptions`.
//! - **Proof 3 (`POL-055`, `POL-056`, `POL-063`, `POL-070`, `POL-123`)**: Every
//!   forbid guards every optional attribute it reads without `||` bypasses, never
//!   compares an unqualified `amount` without testing an ISO 4217 `currency` code,
//!   and pairs financial per-call thresholds with Registry velocity limits.

use std::collections::{BTreeMap, BTreeSet};

use cedar_policy::{
    ActionConstraint, Effect as CedarEffect, Policy, PolicySet, PrincipalConstraint,
    ResourceConstraint,
};
use serde_json::{Map, Value, json};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, Reason, RuleId, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain,
    TrustTier,
};
use tatarus_policy::{
    ANNOTATION_SEMANTICS, ApproverCount, BundleOwner, BundleSource, BundleVersion, CEDAR_NAMESPACE,
    CallContext, CodeMode, Decision, DecisionInput, DenialDetail, FindingKind, Hold, LoadError,
    MAX_POLICY_DEPTH, PlatformFloor, PolicyAction, PolicyRef, PolicySchema, PolicyStore, Principal,
    TeamPolicy, Tool, VerifiedApprovals, evaluate, explain, lint,
};
use tatarus_registry::{BackendEntry, Registry, RemoteSaasMcpEntry, ToolEntry};

/// Deepest Cedar JSON AST expression followed by PAP static checks.
const MAX_AST_DEPTH: usize = 256;

/// Known ISO 4217 3-letter currency codes accepted in currency guards and suffixes (`POL-070`).
const ISO_4217_CODES: [&str; 36] = [
    "AED", "ARS", "AUD", "BRL", "CAD", "CHF", "CLP", "CNY", "COP", "CZK", "DKK", "EUR", "GBP",
    "HKD", "HUF", "IDR", "ILS", "INR", "JPY", "KRW", "MXN", "MYR", "NOK", "NZD", "PEN", "PHP",
    "PLN", "RON", "SAR", "SEK", "SGD", "THB", "TRY", "TWD", "USD", "ZAR",
];

/// Optional Registry-backed ownership facts for a team's principals, backends, and
/// `remote_saas_mcp` servers (`NTG-SWARM-009`).
#[derive(Debug, Clone, Default)]
pub struct TeamInventory {
    /// Backends (and `remote_saas_mcp` servers) owned by each team namespace.
    pub backends_by_team: BTreeMap<Namespace, BTreeSet<BackendName>>,
    /// Approved Registry backend entries used to check cumulative velocity limits (`POL-123`)
    /// and synthesize realistic probe requests.
    pub backends: Vec<BackendEntry>,
    /// Approved Registry `remote_saas_mcp` entries (`NTG-SWARM-009`).
    pub remote_saas_mcp: Vec<RemoteSaasMcpEntry>,
}

impl TeamInventory {
    /// Builds a [`TeamInventory`] from approved [`BackendEntry`] items tagged with their owner namespaces.
    #[must_use]
    pub fn from_owned_backends(items: impl IntoIterator<Item = (Namespace, BackendEntry)>) -> Self {
        let mut backends_by_team: BTreeMap<Namespace, BTreeSet<BackendName>> = BTreeMap::new();
        let mut backends = Vec::new();
        for (ns, entry) in items {
            backends_by_team
                .entry(ns)
                .or_default()
                .insert(entry.name.clone());
            backends.push(entry);
        }
        Self {
            backends_by_team,
            backends,
            remote_saas_mcp: Vec::new(),
        }
    }

    /// Builds a complete [`TeamInventory`] from a verified [`Registry`], covering both
    /// internal `backends` and third-party `remote_saas_mcp` entries (`NTG-SWARM-009`).
    #[must_use]
    pub fn from_registry(registry: &Registry) -> Self {
        let owned = registry
            .backends()
            .iter()
            .map(|b| (b.namespace.clone(), b.clone()));
        Self::from_owned_backends(owned)
            .with_remote_saas_mcp(registry.remote_saas_mcp().iter().cloned())
    }

    /// Attaches approved `remote_saas_mcp` entries and indexes their team ownership (`NTG-SWARM-009`).
    #[must_use]
    pub fn with_remote_saas_mcp(
        mut self,
        entries: impl IntoIterator<Item = RemoteSaasMcpEntry>,
    ) -> Self {
        for entry in entries {
            self.backends_by_team
                .entry(entry.namespace.clone())
                .or_default()
                .insert(entry.name.clone());
            self.remote_saas_mcp.push(entry);
        }
        self
    }

    /// Whether this inventory carries any tool-bearing backend or `remote_saas_mcp` entry.
    #[must_use]
    pub fn has_tool_inventory(&self) -> bool {
        !self.backends.is_empty() || !self.remote_saas_mcp.is_empty()
    }

    fn iter_tool_owners(&self) -> impl Iterator<Item = (&Namespace, &BackendName, &[ToolEntry])> {
        self.backends
            .iter()
            .map(|b| (&b.namespace, &b.name, b.tools.as_slice()))
            .chain(
                self.remote_saas_mcp
                    .iter()
                    .map(|r| (&r.namespace, &r.name, r.tools.as_slice())),
            )
    }

    fn owns_backend(&self, team: &Namespace, backend: &str) -> bool {
        BackendName::parse(backend).is_ok_and(|parsed| {
            self.backends_by_team
                .get(team)
                .is_some_and(|set| set.contains(&parsed))
        })
    }
}

/// Which confinement axis a team permit failed to restrict (`POL-061`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfinementAxis {
    /// The permit can match an agent (`principal`) outside the team's namespace.
    Principal,
    /// The permit can match a tool (`resource`) outside the team's namespace.
    Resource,
}

/// Counterexample showing how an unconfined team permit reaches outside its team (`POL-061`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfinementCounterexample {
    /// Team namespace whose bundle was checked.
    pub team: Namespace,
    /// Offending permit rule identifier.
    pub rule: RuleId,
    /// Axis (`Principal` or `Resource`) that was not confined to `team`.
    pub axis: ConfinementAxis,
    /// Principal SPIFFE ID used in the counterexample probe.
    pub probe_principal: SpiffeId,
    /// Resource namespace used in the counterexample probe.
    pub probe_resource_namespace: Namespace,
    /// Resource `<backend>/<tool>` used in the counterexample probe.
    pub probe_tool: String,
    /// Whether [`tatarus_policy::evaluate`] itself matched `rule` on the synthesized probe.
    pub confirmed_by_engine: bool,
}

/// Summary of a [`Decision`] for counterexamples and shadow diffs, without uncloneable [`tatarus_policy::Permit`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OutcomeSummary {
    /// Policy permitted the call under the named sorted permit rules.
    Allow {
        /// Matching permit rules.
        matching_permits: Vec<RuleId>,
    },
    /// Policy denied the call with `reason` and optional `deciding_rule`.
    Deny {
        /// Stable denial reason.
        reason: Reason,
        /// Deciding forbid rule, when a single rule caused the denial.
        deciding_rule: Option<RuleId>,
    },
    /// Policy held the call for human approval on the named rules.
    RequireApproval {
        /// Sorted `(rule_id, approver_count, code_mode)` tuples.
        holds: Vec<(RuleId, ApproverCount, CodeMode)>,
    },
}

impl OutcomeSummary {
    /// Summarizes a [`tatarus_policy::Decision`].
    #[must_use]
    pub fn from_decision(decision: &Decision) -> Self {
        match decision {
            Decision::Allow(permit) => Self::Allow {
                matching_permits: permit.rules().to_vec(),
            },
            Decision::Deny(denial) => Self::Deny {
                reason: denial.reason(),
                deciding_rule: denial.deciding_rule().cloned(),
            },
            Decision::RequireApproval(holds) => Self::RequireApproval {
                holds: holds
                    .iter()
                    .map(|h| (h.rule().clone(), h.approver_count(), h.code_mode()))
                    .collect(),
            },
        }
    }
}

/// The check that found a weakened floor rule (`POL-062`, `RMP-049`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FloorCheck {
    /// The candidate decides a synthesized boundary probe less strictly.
    Probe,
    /// The candidate decides an input of the recorded corpus less strictly.
    RecordedInput,
    /// No rule of the candidate subsumes a rule of the previous floor.
    Subsumption,
}

impl FloorCheck {
    /// The name a record of a publication gives the check.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::RecordedInput => "recorded_input",
            Self::Subsumption => "subsumption",
        }
    }
}

/// Counterexample showing a request whose floor restriction was loosened (`POL-062`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorCounterexample {
    /// The check that found it. The probes run first, then the corpus, then subsumption.
    pub found_by: FloorCheck,
    /// Floor rule in the previous bundle whose restriction was removed or weakened.
    pub weakened_rule: RuleId,
    /// Summary of the previous floor's decision on the probe request (or structural witness).
    pub previous_outcome: OutcomeSummary,
    /// Summary of the candidate floor's decision on the probe request.
    pub candidate_outcome: OutcomeSummary,
    /// Human-readable description of the probe request (`principal -> backend/tool`).
    pub probe_description: String,
}

/// Why a bundle failed publish-time verification (`POL-060..064`, `POL-070`, `POL-123`).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// [`tatarus_policy`] rejected the bundle during load/strict validation (includes `POL-039`, `POL-063`).
    #[error("engine loader rejected bundle `{owner}`: {error}")]
    EngineLoad {
        /// Owner of the bundle (`platform` or team namespace).
        owner: String,
        /// Underlying [`tatarus_policy::LoadError`].
        error: LoadError,
    },
    /// Proof 1 (`POL-061`): A team permit is not confined to the team's own principals and resources.
    #[error(
        "team `{}` permit `{}` is not confined on {:?} (probe {} -> {})",
        .0.team,
        .0.rule,
        .0.axis,
        .0.probe_principal,
        .0.probe_tool
    )]
    TeamConfinementViolation(Box<ConfinementCounterexample>),
    /// Proof 2 (`POL-062`): A floor change removed or loosened a prior deny/hold without a valid two-signer exception.
    #[error(
        "candidate floor weakens rule `{}` without a two-signer exception ({}: {})",
        .0.weakened_rule,
        .0.found_by.as_str(),
        .0.probe_description
    )]
    FloorMonotonicityViolation(Box<FloorCounterexample>),
    /// Proof 2 (`POL-062`): Both floors must judge each recorded input before their
    /// decisions can be compared.
    #[error("the {floor} floor cannot judge recorded input {index}: {detail:?}")]
    RecordedInputNotJudged {
        /// Which floor could not judge the input, previous or candidate.
        floor: &'static str,
        /// Position of the input in the corpus, from zero.
        index: usize,
        /// Why the engine denied it before it read a policy.
        detail: DenialDetail,
    },
    /// Proof 2 (`POL-062`): Floor exceptions were named without at least two distinct signers.
    #[error("floor exceptions require at least 2 distinct policy signers; {signer_count} provided")]
    FloorExceptionNeedsTwoSigners {
        /// Number of signers provided.
        signer_count: usize,
    },
    /// Proof 2 (`POL-062`): A declared floor exception does not belong to `platform` or did not exist in the prior floor.
    #[error("declared floor exception `{rule}` is not a rule of the previous platform floor")]
    UnknownFloorException {
        /// Invalid exception rule identifier.
        rule: RuleId,
    },
    /// Proof 3 (`POL-056`, `POL-063`): A forbid combines a `has` presence guard with `||`.
    #[error("forbid rule `{rule}` combines an attribute presence guard (`has`) with `||`")]
    DisjunctiveGuardInForbid {
        /// Offending rule identifier.
        rule: RuleId,
    },
    /// `POL-070`: A rule compares an unqualified `amount` attribute without testing an ISO 4217 currency code.
    #[error(
        "rule `{rule}` compares unqualified `{attribute}` without testing an ISO 4217 `currency` attribute"
    )]
    UnqualifiedAmountWithoutCurrency {
        /// Offending rule identifier.
        rule: RuleId,
        /// Unqualified attribute name.
        attribute: String,
    },
    /// `POL-123`: A rule applies a per-call threshold to a financial tool that has no cumulative velocity limit.
    #[error(
        "rule `{rule}` sets a per-call threshold on financial tool `{backend}/{tool}` which has no velocity limit"
    )]
    ThresholdWithoutVelocityLimit {
        /// Offending rule identifier.
        rule: RuleId,
        /// Backend name.
        backend: BackendName,
        /// Tool name.
        tool: ToolName,
    },
    /// A policy could not be converted to Cedar JSON AST for structural proof inspection.
    #[error("policy structure could not be inspected: {0}")]
    UninspectablePolicy(String),
}

/// Summary of which publish-time proofs ran and passed (`POL-064`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofReport {
    /// Whether Proof 1 (team confinement) ran and passed for every team bundle.
    pub team_confinement_proved: bool,
    /// Whether Proof 2 (floor monotonicity) ran and passed against a prior floor.
    pub floor_monotonicity_proved: bool,
    /// Whether Proof 3 (non-skippable guarded forbids + currency/velocity invariants) ran and passed.
    pub non_skippable_forbids_proved: bool,
    /// Number of team bundles verified.
    pub verified_team_count: usize,
}

/// Static lint finding kinds beyond fatal load/proof errors (`POL-136`, `POL-137`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PapLintKind {
    /// `POL-136`: The rule's scope/conditions are contradictory so it can never match any request.
    UnmatchableRule,
    /// `POL-137`: Every request matched by this `permit` is also matched by `overriding_forbid`.
    PermitAlwaysOverridden {
        /// Plain `forbid` rule that covers this permit.
        overriding_forbid: RuleId,
    },
    /// Underlying [`tatarus_policy::lint`] finding.
    EngineFinding(FindingKind),
}

/// One static lint report item emitted by [`lint_bundle`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PapLintFinding {
    /// Rule identifier when the policy has a valid `@id`.
    pub rule: Option<RuleId>,
    /// What lint found.
    pub kind: PapLintKind,
}

/// Runs PAP static lint on a Cedar bundle (`POL-136` unmatchable rules, `POL-137` overridden permits,
/// plus all [`tatarus_policy::lint`] findings).
#[must_use]
pub fn lint_bundle(
    owner: &BundleOwner,
    source: &BundleSource<'_>,
    floor_cedar_for_override_check: Option<&str>,
) -> Vec<PapLintFinding> {
    let engine_findings = lint(owner, source);
    let mut out = Vec::new();
    let mut unmatchable_reported = BTreeSet::new();

    for finding in engine_findings {
        let rule = match &finding.policy {
            Some(tatarus_policy::PolicyRef::Rule(r)) => Some(r.clone()),
            Some(tatarus_policy::PolicyRef::Position(_)) | None => None,
        };
        if let FindingKind::ValidationWarning(msg) = &finding.kind
            && msg.to_ascii_lowercase().contains("impossible")
            && let Some(r) = &rule
        {
            unmatchable_reported.insert(r.clone());
            out.push(PapLintFinding {
                rule: Some(r.clone()),
                kind: PapLintKind::UnmatchableRule,
            });
            continue;
        }
        out.push(PapLintFinding {
            rule,
            kind: PapLintKind::EngineFinding(finding.kind),
        });
    }

    let Ok(parsed) = PolicySet::from_str_with_depth_limit(source.policies, MAX_POLICY_DEPTH) else {
        return out;
    };

    let mut parsed_policies: Vec<(RuleId, &Policy, Value)> = Vec::new();
    for policy in parsed.policies() {
        let Some(raw_id) = policy.annotation("id") else {
            continue;
        };
        let qualified = qualify_id(owner, raw_id);
        let Ok(rule_id) = RuleId::parse(&qualified) else {
            continue;
        };
        let Ok(json_ast) = policy.to_json() else {
            continue;
        };
        parsed_policies.push((rule_id, policy, json_ast));
    }
    parsed_policies.sort_by(|a, b| a.0.cmp(&b.0));

    // POL-136: Contradictory conditions (`when { false }`, `unless { true }`, `x == a && x == b`, `x == a && x != a`, `x > 10 && x < 5`, `e && !e`).
    for (rule_id, _, json_ast) in &parsed_policies {
        if !unmatchable_reported.contains(rule_id) && is_contradictory_policy(json_ast) {
            unmatchable_reported.insert(rule_id.clone());
            out.push(PapLintFinding {
                rule: Some(rule_id.clone()),
                kind: PapLintKind::UnmatchableRule,
            });
        }
    }

    // Collect plain forbids (without `@effect("require_approval")`) from this bundle and optional floor.
    let mut plain_forbids: Vec<(RuleId, Policy, Value)> = Vec::new();
    for (rule_id, policy, json_ast) in &parsed_policies {
        if policy.effect() == CedarEffect::Forbid && policy.annotation("effect").is_none() {
            plain_forbids.push((rule_id.clone(), (*policy).clone(), json_ast.clone()));
        }
    }
    if let Some(floor_text) = floor_cedar_for_override_check
        && let Ok(floor_set) = PolicySet::from_str_with_depth_limit(floor_text, MAX_POLICY_DEPTH)
    {
        for policy in floor_set.policies() {
            if policy.effect() == CedarEffect::Forbid
                && policy.annotation("effect").is_none()
                && let Some(raw_id) = policy.annotation("id")
                && let Ok(rule_id) = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
                && let Ok(json_ast) = policy.to_json()
            {
                plain_forbids.push((rule_id, policy.clone(), json_ast));
            }
        }
    }
    plain_forbids.sort_by(|a, b| a.0.cmp(&b.0));

    // POL-137: Report every permit completely covered (subsumed) by a plain forbid.
    for (permit_id, permit_policy, permit_json) in &parsed_policies {
        if permit_policy.effect() != CedarEffect::Permit {
            continue;
        }
        for (forbid_id, forbid_policy, forbid_json) in &plain_forbids {
            if policy_subsumes(
                forbid_policy,
                forbid_json,
                permit_policy,
                permit_json,
                source.schema,
            ) {
                out.push(PapLintFinding {
                    rule: Some(permit_id.clone()),
                    kind: PapLintKind::PermitAlwaysOverridden {
                        overriding_forbid: forbid_id.clone(),
                    },
                });
                break;
            }
        }
    }

    out
}

/// Proves a standalone team bundle (`POL-061`, `POL-063`, `POL-064`, `POL-070`, `POL-123`).
///
/// # Errors
/// Returns [`ProofError`] if Engine loading fails, if any permit can match outside
/// `namespace`, or if any forbid/currency/velocity invariant fails.
pub fn prove_team_bundle(
    trust_domain: &TrustDomain,
    namespace: &Namespace,
    version: BundleVersion,
    schema: &PolicySchema,
    team_cedar: &str,
    inventory: &TeamInventory,
) -> Result<(TeamPolicy, ProofReport), ProofError> {
    let source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        schema,
        policies: team_cedar,
    };
    let loaded =
        TeamPolicy::load(namespace.clone(), &source).map_err(|error| ProofError::EngineLoad {
            owner: namespace.as_str().to_owned(),
            error,
        })?;

    let owner = BundleOwner::Team(namespace.clone());
    prove_non_skippable_and_value_rules(&owner, schema, team_cedar, inventory)?;
    prove_team_confinement_internal(
        trust_domain,
        namespace,
        schema,
        team_cedar,
        &loaded,
        inventory,
    )?;

    Ok((
        loaded,
        ProofReport {
            team_confinement_proved: true,
            floor_monotonicity_proved: false,
            non_skippable_forbids_proved: true,
            verified_team_count: 1,
        },
    ))
}

/// Parameters for proving a platform bundle (`PlatformFloor` + optional team policies).
pub struct PlatformProofInput<'a> {
    /// Deployment trust domain.
    pub trust_domain: &'a TrustDomain,
    /// Candidate bundle version.
    pub version: BundleVersion,
    /// Validated Cedar [`PolicySchema`].
    pub schema: &'a PolicySchema,
    /// Candidate platform floor Cedar text.
    pub floor_cedar: &'a str,
    /// Team `(Namespace, cedar_text)` entries included in the platform bundle.
    pub teams: &'a [(Namespace, String)],
    /// Previous `(floor_cedar, floor_schema)` when proving a floor change (`POL-062`, `POL-064`).
    pub previous_floor: Option<(&'a str, &'a PolicySchema)>,
    /// Floor rule exceptions explicitly named in the signed payload (`POL-062`).
    pub floor_exceptions: &'a [RuleId],
    /// Number of distinct [`tatarus_trust::Role::PolicySigner`] people co-signing the bundle.
    pub distinct_signer_count: usize,
    /// Optional Registry-backed team backend ownership and cumulative limit metadata.
    pub inventory: &'a TeamInventory,
    /// Optional recorded [`DecisionInput`] corpus evaluated alongside the synthetic probe set
    /// when there is a previous floor. The candidate floor must decide each input at least as
    /// strictly as the previous one, whatever the bundles of the input's teams say. An input
    /// that either floor cannot judge refuses the bundle.
    pub recorded_corpus: &'a [DecisionInput],
}

/// Proves a platform bundle (`POL-060..064`, `POL-070`, `POL-123`, `RMP-049`) and returns the
/// verified [`PolicyStore`] + [`ProofReport`].
///
/// # Errors
/// Returns [`ProofError`] if any Engine load, non-skippable forbid, team confinement,
/// or floor monotonicity check fails.
pub fn prove_platform_bundle(
    input: &PlatformProofInput<'_>,
) -> Result<(PolicyStore, ProofReport), ProofError> {
    let floor_source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: input.version,
        schema: input.schema,
        policies: input.floor_cedar,
    };
    // Every load error but a rule that can never apply refuses the candidate
    // here, before the proofs. That one is left to the strict load at the end:
    // the monotonicity proof reads the candidate with such a rule tolerated,
    // so that a live rule retyped into a scope no request carries is reported
    // as the weakened rule it is, and not as a load error.
    PlatformFloor::load_tolerating_dead_rules(&floor_source).map_err(|error| {
        ProofError::EngineLoad {
            owner: RuleId::PLATFORM.to_owned(),
            error,
        }
    })?;

    prove_non_skippable_and_value_rules(
        &BundleOwner::Platform,
        input.schema,
        input.floor_cedar,
        input.inventory,
    )?;

    let mut loaded_teams = Vec::with_capacity(input.teams.len());
    for (namespace, cedar) in input.teams {
        let (team_policy, _) = prove_team_bundle(
            input.trust_domain,
            namespace,
            input.version,
            input.schema,
            cedar,
            input.inventory,
        )?;
        loaded_teams.push(team_policy);
    }

    let floor_monotonicity_proved = if let Some((prev_cedar, prev_schema)) = input.previous_floor {
        prove_floor_monotonicity(
            input.trust_domain,
            prev_cedar,
            prev_schema,
            input.floor_cedar,
            input.schema,
            input.floor_exceptions,
            input.distinct_signer_count,
            input.recorded_corpus,
        )?;
        true
    } else {
        if !input.floor_exceptions.is_empty() {
            let first =
                input.floor_exceptions.first().cloned().ok_or_else(|| {
                    ProofError::UninspectablePolicy("empty exceptions".to_owned())
                })?;
            return Err(ProofError::UnknownFloorException { rule: first });
        }
        false
    };

    // The store is built from the floor as every receiver loads it
    // (`PlatformFloor::load`, in the bundle verifier and in the Engine). A
    // candidate that a receiver would refuse is not published, whatever the
    // previous floor held: a rule that can never apply is dropped, with the
    // two-signer exception that its removal needs, not carried forward.
    let floor = PlatformFloor::load(&floor_source).map_err(|error| ProofError::EngineLoad {
        owner: RuleId::PLATFORM.to_owned(),
        error,
    })?;
    let store = PolicyStore::new(input.trust_domain.clone(), floor, loaded_teams).map_err(|e| {
        ProofError::UninspectablePolicy(format!("store assembly failed after load: {e}"))
    })?;

    Ok((
        store,
        ProofReport {
            team_confinement_proved: true,
            floor_monotonicity_proved,
            non_skippable_forbids_proved: true,
            verified_team_count: input.teams.len(),
        },
    ))
}

fn qualify_id(owner: &BundleOwner, raw_id: &str) -> String {
    if raw_id.contains("::") {
        raw_id.to_owned()
    } else {
        format!("{}::{raw_id}", owner.segment())
    }
}

/// Proof 3 (`POL-056`, `POL-063`) + `POL-070` (polarity/branch-aware currency pairing)
/// + `POL-123` (full candidate-tool velocity limit pairing).
fn prove_non_skippable_and_value_rules(
    owner: &BundleOwner,
    schema: &PolicySchema,
    cedar_text: &str,
    inventory: &TeamInventory,
) -> Result<(), ProofError> {
    let parsed = PolicySet::from_str_with_depth_limit(cedar_text, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    let schema_fields = parse_schema_input_fields(schema.text());
    let schema_decimals: BTreeSet<String> = schema_fields
        .into_iter()
        .filter_map(|(k, (ty, _))| (ty == "decimal").then_some(k))
        .collect();

    let mut rules: Vec<(RuleId, &Policy)> = Vec::new();
    for policy in parsed.policies() {
        let raw_id = policy
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rule_id = RuleId::parse(&qualify_id(owner, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        rules.push((rule_id, policy));
    }
    rules.sort_by(|a, b| a.0.cmp(&b.0));

    for (rule_id, policy) in rules {
        let json_ast = policy
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let Some(conditions) = json_ast.get("conditions").and_then(Value::as_array) else {
            return Err(ProofError::UninspectablePolicy(
                "missing conditions array".to_owned(),
            ));
        };

        // POL-056: Reject any forbid whose `when`/`unless` uses `||` directly combining a `has` test.
        if policy.effect() == CedarEffect::Forbid {
            for cond in conditions {
                if let Some(body) = cond.get("body")
                    && contains_disjunctive_has_guard(body, 0)?
                {
                    return Err(ProofError::DisjunctiveGuardInForbid { rule: rule_id });
                }
            }
        }

        // POL-070 (`Grok-2`, `AG-AUD-004`, `NTG-SWARM-010`): Polarity- and branch-aware ISO-4217
        // currency check across BOTH `when` and `unless` clauses and nested `context.input.*` paths.
        let mut rule_guarantees_currency = CurrencyScope::none();
        let mut compared_attrs = BTreeSet::new();
        for cond in conditions {
            let Some(body) = cond.get("body") else {
                continue;
            };
            collect_all_compared_input_attrs(body, &mut compared_attrs, 0)?;
            match cond.get("kind").and_then(Value::as_str) {
                Some("when") => {
                    rule_guarantees_currency = rule_guarantees_currency.union(
                        &currency_guarantees(body, policy.effect() == CedarEffect::Forbid, 0)?.0,
                    );
                }
                Some("unless") => {
                    rule_guarantees_currency =
                        rule_guarantees_currency.union(&currency_guarantees(body, false, 0)?.1);
                }
                _ => {}
            }
        }
        for cond in conditions {
            let Some(body) = cond.get("body") else {
                continue;
            };
            let polarity = match cond.get("kind").and_then(Value::as_str) {
                Some("when") => true,
                Some("unless") => false,
                _ => continue,
            };
            verify_amount_comparisons_guarded(
                body,
                policy.effect(),
                polarity,
                &rule_guarantees_currency,
                &rule_id,
                0,
            )?;
        }

        // POL-123 (`F105-2`, `F105-3`, `NTG-SWARM-011`): Resolve ALL candidate financial tools
        // in `inventory` (`backends` + `remote_saas_mcp`) reachable under the policy head and
        // condition predicates; any matched `FinancialTransaction` tool lacking `cumulative_limit`
        // fails closed!
        let has_monetary_cmp = compared_attrs
            .iter()
            .any(|a| is_monetary_attr(a) || schema_decimals.contains(a));
        if has_monetary_cmp && inventory.has_tool_inventory() && policy_allows_tools_call(policy) {
            let scope_filter = extract_resource_filter(owner, policy, conditions);
            for (ns, backend_name, tools) in inventory.iter_tool_owners() {
                if !scope_filter.matches_owner(inventory, ns, backend_name) {
                    continue;
                }
                for tool in tools {
                    if !scope_filter.matches_tool(backend_name, tool) {
                        continue;
                    }
                    if tool
                        .action_classes()
                        .contains(ActionClass::FinancialTransaction)
                        && tool.cumulative_limit.is_none()
                    {
                        return Err(ProofError::ThresholdWithoutVelocityLimit {
                            rule: rule_id,
                            backend: backend_name.clone(),
                            tool: tool.name.clone(),
                        });
                    }
                }
            }
        }
    }

    Ok(())
}

fn policy_allows_tools_call(policy: &Policy) -> bool {
    match policy.action_constraint() {
        ActionConstraint::Any => true,
        ActionConstraint::Eq(euid) => AsRef::<str>::as_ref(euid.id()) == "tools/call",
        ActionConstraint::In(set) => set
            .iter()
            .any(|euid| AsRef::<str>::as_ref(euid.id()) == "tools/call"),
    }
}

#[derive(Default)]
struct ResourceFilter {
    scoped_pair: Option<(String, String)>,
    team_owner: Option<Namespace>,
    namespaces: BTreeSet<String>,
    backends: BTreeSet<String>,
    tools: BTreeSet<String>,
    effects: BTreeSet<String>,
    classes: BTreeSet<String>,
}

impl ResourceFilter {
    fn matches_owner(
        &self,
        inventory: &TeamInventory,
        ns: &Namespace,
        backend: &BackendName,
    ) -> bool {
        if let Some((sb, _)) = &self.scoped_pair
            && sb != backend.as_str()
        {
            return false;
        }
        if !self.namespaces.is_empty() && !self.namespaces.contains(ns.as_str()) {
            return false;
        }
        if !self.backends.is_empty() && !self.backends.contains(backend.as_str()) {
            return false;
        }
        if let Some(team_ns) = &self.team_owner
            && self.namespaces.is_empty()
            && self.backends.is_empty()
            && self.scoped_pair.is_none()
            && ns != team_ns
            && !inventory.owns_backend(team_ns, backend.as_str())
        {
            return false;
        }
        true
    }

    fn matches_tool(&self, backend: &BackendName, tool: &ToolEntry) -> bool {
        if let Some((sb, st)) = &self.scoped_pair
            && (sb != backend.as_str() || st != tool.name.as_str())
        {
            return false;
        }
        if !self.tools.is_empty() && !self.tools.contains(tool.name.as_str()) {
            return false;
        }
        if !self.effects.is_empty() && !self.effects.contains(tool.effect().as_str()) {
            return false;
        }
        if !self.classes.is_empty() {
            let tool_classes = tool.action_classes();
            let has_all = self
                .classes
                .iter()
                .all(|c| tool_classes.iter().any(|tc| tc.as_str() == c.as_str()));
            if !has_all {
                return false;
            }
        }
        true
    }
}

fn extract_resource_filter(
    owner: &BundleOwner,
    policy: &Policy,
    conditions: &[Value],
) -> ResourceFilter {
    let mut filter = ResourceFilter::default();
    if let BundleOwner::Team(ns) = owner {
        filter.team_owner = Some(ns.clone());
    }
    if let ResourceConstraint::Eq(euid)
    | ResourceConstraint::In(euid)
    | ResourceConstraint::IsIn(_, euid) = policy.resource_constraint()
    {
        let raw: &str = euid.id().as_ref();
        if let Some((b, t)) = raw.split_once('/') {
            filter.scoped_pair = Some((b.to_owned(), t.to_owned()));
        }
    }
    for cond in conditions {
        if cond.get("kind").and_then(Value::as_str) != Some("when") {
            continue;
        }
        let Some(body) = cond.get("body") else {
            continue;
        };
        let mut conjuncts = Vec::new();
        flatten_and(body, &mut conjuncts);
        for c in conjuncts {
            let Some(obj) = c.as_object().filter(|o| o.len() == 1) else {
                continue;
            };
            let Some((op, b)) = obj.iter().next() else {
                continue;
            };
            let Some(m) = b.as_object() else {
                continue;
            };
            match op.as_str() {
                "==" => {
                    record_resource_eq(m.get("left"), m.get("right"), &mut filter);
                    record_resource_eq(m.get("right"), m.get("left"), &mut filter);
                }
                "contains" => {
                    if m.get("left")
                        .and_then(attr_path)
                        .is_some_and(|p| p == ["resource", "classes"])
                        && let Some(s) = scalar_string(m.get("right"))
                    {
                        filter.classes.insert(s.to_owned());
                    }
                }
                _ => {}
            }
        }
    }
    filter
}

fn record_resource_eq(
    path_side: Option<&Value>,
    lit_side: Option<&Value>,
    filter: &mut ResourceFilter,
) {
    let (Some(path), Some(lit)) = (path_side.and_then(attr_path), scalar_string(lit_side)) else {
        return;
    };
    if path.len() == 2 && path.first().map(String::as_str) == Some("resource") {
        match path.get(1).map(String::as_str) {
            Some("namespace") => {
                filter.namespaces.insert(lit.to_owned());
            }
            Some("backend") => {
                filter.backends.insert(lit.to_owned());
            }
            Some("name") => {
                filter.tools.insert(lit.to_owned());
            }
            Some("effect") => {
                filter.effects.insert(lit.to_owned());
            }
            _ => {}
        }
    }
}

fn contains_disjunctive_has_guard(expr: &Value, depth: usize) -> Result<bool, ProofError> {
    if depth > MAX_AST_DEPTH {
        return Err(ProofError::UninspectablePolicy(
            "expression exceeds maximum proof depth".to_owned(),
        ));
    }
    let Some(obj) = expr.as_object() else {
        return Ok(false);
    };
    if obj.len() == 1
        && let Some(or_body) = obj.get("||").and_then(Value::as_object)
    {
        let left = or_body.get("left");
        let right = or_body.get("right");
        if left.is_some_and(subtree_contains_has) || right.is_some_and(subtree_contains_has) {
            return Ok(true);
        }
    }
    for val in obj.values() {
        match val {
            Value::Object(_) => {
                if contains_disjunctive_has_guard(val, depth.saturating_add(1))? {
                    return Ok(true);
                }
            }
            Value::Array(items) => {
                for item in items {
                    if contains_disjunctive_has_guard(item, depth.saturating_add(1))? {
                        return Ok(true);
                    }
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(false)
}

fn subtree_contains_has(expr: &Value) -> bool {
    let mut stack = vec![expr];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::Object(map) => {
                if map.len() == 1 && map.contains_key("has") {
                    return true;
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    false
}

/// The `context.input` records whose ISO-4217 currency attribute is pinned by an expression.
///
/// A record is named by its path below `context.input` (the empty path is `context.input`
/// itself). An amount is paired with a currency only when the currency attribute is its sibling,
/// that is, when both live in the same record: `context.input.fee.currency` says nothing about
/// `context.input.amount`, and the reverse (`POL-070`).
#[derive(Clone, Debug, PartialEq, Eq)]
enum CurrencyScope {
    /// Every record: the expression is vacuous, so it pins whatever is asked.
    All,
    /// Exactly these records.
    Parents(BTreeSet<Vec<String>>),
}

impl CurrencyScope {
    fn none() -> Self {
        Self::Parents(BTreeSet::new())
    }

    fn of(parent: Vec<String>) -> Self {
        Self::Parents(BTreeSet::from([parent]))
    }

    /// Pinned in `self` or in `other` (`||` of the guarantees).
    fn union(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::All, _) | (_, Self::All) => Self::All,
            (Self::Parents(a), Self::Parents(b)) => Self::Parents(a.union(b).cloned().collect()),
        }
    }

    /// Pinned in both `self` and `other` (`&&` of the guarantees).
    fn intersect(&self, other: &Self) -> Self {
        match (self, other) {
            (Self::All, x) | (x, Self::All) => x.clone(),
            (Self::Parents(a), Self::Parents(b)) => {
                Self::Parents(a.intersection(b).cloned().collect())
            }
        }
    }

    fn covers(&self, parent: &[String]) -> bool {
        match self {
            Self::All => true,
            Self::Parents(set) => set.contains(parent),
        }
    }
}

/// Returns `(pinned_when_true, pinned_when_false)`: the `context.input` records whose ISO-4217
/// currency equality is guaranteed whenever `expr` evaluates to `true` or `false`.
///
/// `allow_forbid_fail_closed` is `true` only when `expr == true` directly triggers a `forbid`
/// rule (positive polarity in `forbid`), never under `unless` or `!`.
fn currency_guarantees(
    expr: &Value,
    allow_forbid_fail_closed: bool,
    depth: usize,
) -> Result<(CurrencyScope, CurrencyScope), ProofError> {
    if depth > MAX_AST_DEPTH {
        return Err(ProofError::UninspectablePolicy(
            "expression exceeds maximum proof depth".to_owned(),
        ));
    }
    let nothing = || (CurrencyScope::none(), CurrencyScope::none());
    let Some(obj) = expr.as_object().filter(|o| o.len() == 1) else {
        return Ok(nothing());
    };
    let Some((op, body)) = obj.iter().next() else {
        return Ok(nothing());
    };
    let next = depth.saturating_add(1);
    match op.as_str() {
        "Value" => match body.as_bool() {
            Some(false) => Ok((CurrencyScope::All, CurrencyScope::none())),
            Some(true) => Ok((CurrencyScope::none(), CurrencyScope::All)),
            None => Ok(nothing()),
        },
        "!" => {
            let Some(arg) = body.get("arg") else {
                return Ok(nothing());
            };
            // Negation flips polarity, so `else true` inside `arg` is not fail-closed.
            let (t, f) = currency_guarantees(arg, false, next)?;
            Ok((f, t))
        }
        "&&" => {
            let (Some(l), Some(r)) = (body.get("left"), body.get("right")) else {
                return Ok(nothing());
            };
            let (lt, lf) = currency_guarantees(l, allow_forbid_fail_closed, next)?;
            let (rt, rf) = currency_guarantees(r, allow_forbid_fail_closed, next)?;
            Ok((lt.union(&rt), lf.intersect(&rf)))
        }
        "||" => {
            let (Some(l), Some(r)) = (body.get("left"), body.get("right")) else {
                return Ok(nothing());
            };
            let (lt, lf) = currency_guarantees(l, allow_forbid_fail_closed, next)?;
            let (rt, rf) = currency_guarantees(r, allow_forbid_fail_closed, next)?;
            Ok((lt.intersect(&rt), lf.union(&rf)))
        }
        "if-then-else" => {
            let (Some(c), Some(th), Some(el)) =
                (body.get("if"), body.get("then"), body.get("else"))
            else {
                return Ok(nothing());
            };
            let (ct, cf) = currency_guarantees(c, false, next)?;
            let (th_t, th_f) = currency_guarantees(th, allow_forbid_fail_closed, next)?;
            let (el_t, el_f) = currency_guarantees(el, allow_forbid_fail_closed, next)?;
            // Do NOT propagate `else true` out of an `if (has currency) then ... else true`
            // guard into outer `&&` siblings: when conjoined with an amount clause, omitting
            // `currency` makes the currency clause `true` while the amount clause can evaluate
            // to `false`, causing the whole `forbid` to miss. Amount comparisons that rely on
            // an optional currency must sit inside the `then` branch of the `has currency`
            // guard so missing currency unconditionally fires the `forbid`.
            let _ = allow_forbid_fail_closed;
            let when_true = ct.union(&th_t).intersect(&cf.union(&el_t));
            let when_false = ct.union(&th_f).intersect(&cf.union(&el_f));
            Ok((when_true, when_false))
        }
        "==" | "!=" => {
            let Some(map) = body.as_object() else {
                return Ok(nothing());
            };
            let pinned = iso_currency_eq_parent(map.get("left"), map.get("right"))
                .or_else(|| iso_currency_eq_parent(map.get("right"), map.get("left")))
                .map_or_else(CurrencyScope::none, CurrencyScope::of);
            if op == "==" {
                Ok((pinned, CurrencyScope::none()))
            } else {
                Ok((CurrencyScope::none(), pinned))
            }
        }
        "in" => {
            let Some(map) = body.as_object() else {
                return Ok(nothing());
            };
            let pinned = iso_currency_set_in_parent(map.get("left"), map.get("right"))
                .map_or_else(CurrencyScope::none, CurrencyScope::of);
            Ok((pinned, CurrencyScope::none()))
        }
        _ => Ok(nothing()),
    }
}

/// The record a `context.input.<...>.currency` (or `currency_code`) path lives in, relative to
/// `context.input`; `None` for any other path.
fn currency_attr_parent(path: &[String]) -> Option<Vec<String>> {
    if path.len() >= 3
        && path.first().map(String::as_str) == Some("context")
        && path.get(1).map(String::as_str) == Some("input")
        && matches!(
            path.last().map(String::as_str),
            Some("currency" | "currency_code")
        )
    {
        path.get(2..path.len().saturating_sub(1))
            .map(<[String]>::to_vec)
    } else {
        None
    }
}

/// If `attr_side` is a `context.input.<...>.currency` path and `lit_side` an ISO-4217 literal,
/// the record the currency attribute lives in.
fn iso_currency_eq_parent(
    attr_side: Option<&Value>,
    lit_side: Option<&Value>,
) -> Option<Vec<String>> {
    let (Some(path), Some(lit)) = (attr_side.and_then(attr_path), scalar_string(lit_side)) else {
        return None;
    };
    ISO_4217_CODES
        .contains(&lit)
        .then(|| currency_attr_parent(&path))
        .flatten()
}

/// As [`iso_currency_eq_parent`] for `context.input.<...>.currency in [<ISO-4217 literals>]`.
fn iso_currency_set_in_parent(
    attr_side: Option<&Value>,
    set_side: Option<&Value>,
) -> Option<Vec<String>> {
    let parent = attr_side
        .and_then(attr_path)
        .and_then(|p| currency_attr_parent(&p))?;
    let items = set_side
        .and_then(Value::as_object)
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("Set"))
        .and_then(Value::as_array)?;
    (!items.is_empty()
        && items
            .iter()
            .all(|item| scalar_string(Some(item)).is_some_and(|s| ISO_4217_CODES.contains(&s))))
    .then_some(parent)
}

fn verify_amount_comparisons_guarded(
    expr: &Value,
    effect: CedarEffect,
    polarity: bool,
    assumed_currency: &CurrencyScope,
    rule_id: &RuleId,
    depth: usize,
) -> Result<(), ProofError> {
    if depth > MAX_AST_DEPTH {
        return Err(ProofError::UninspectablePolicy(
            "expression exceeds maximum proof depth".to_owned(),
        ));
    }
    let Some(obj) = expr.as_object() else {
        return Ok(());
    };
    let next = depth.saturating_add(1);
    if obj.len() == 1
        && let Some((op, body)) = obj.iter().next()
    {
        match op.as_str() {
            "!" => {
                if let Some(arg) = body.get("arg") {
                    return verify_amount_comparisons_guarded(
                        arg,
                        effect,
                        !polarity,
                        assumed_currency,
                        rule_id,
                        next,
                    );
                }
            }
            "&&" => {
                if let (Some(l), Some(r)) = (body.get("left"), body.get("right")) {
                    if polarity {
                        let allow_forbid_fc = effect == CedarEffect::Forbid;
                        let lg = currency_guarantees(l, allow_forbid_fc, next)?.0;
                        let rg = currency_guarantees(r, allow_forbid_fc, next)?.0;
                        verify_amount_comparisons_guarded(
                            l,
                            effect,
                            true,
                            &assumed_currency.union(&rg),
                            rule_id,
                            next,
                        )?;
                        verify_amount_comparisons_guarded(
                            r,
                            effect,
                            true,
                            &assumed_currency.union(&lg),
                            rule_id,
                            next,
                        )?;
                    } else {
                        // De Morgan: `!(A && B)` is `(!A) || (!B)` — neither side guarantees the other!
                        verify_amount_comparisons_guarded(
                            l,
                            effect,
                            false,
                            assumed_currency,
                            rule_id,
                            next,
                        )?;
                        verify_amount_comparisons_guarded(
                            r,
                            effect,
                            false,
                            assumed_currency,
                            rule_id,
                            next,
                        )?;
                    }
                    return Ok(());
                }
            }
            "||" => {
                if let (Some(l), Some(r)) = (body.get("left"), body.get("right")) {
                    if polarity {
                        // Disjunction: neither branch guarantees the other!
                        verify_amount_comparisons_guarded(
                            l,
                            effect,
                            true,
                            assumed_currency,
                            rule_id,
                            next,
                        )?;
                        verify_amount_comparisons_guarded(
                            r,
                            effect,
                            true,
                            assumed_currency,
                            rule_id,
                            next,
                        )?;
                    } else {
                        // De Morgan: `!(A || B)` is `(!A) && (!B)` — both must be false!
                        let lg_false = currency_guarantees(l, false, next)?.1;
                        let rg_false = currency_guarantees(r, false, next)?.1;
                        verify_amount_comparisons_guarded(
                            l,
                            effect,
                            false,
                            &assumed_currency.union(&rg_false),
                            rule_id,
                            next,
                        )?;
                        verify_amount_comparisons_guarded(
                            r,
                            effect,
                            false,
                            &assumed_currency.union(&lg_false),
                            rule_id,
                            next,
                        )?;
                    }
                    return Ok(());
                }
            }
            "if-then-else" => {
                if let (Some(c), Some(th), Some(el)) =
                    (body.get("if"), body.get("then"), body.get("else"))
                {
                    let (ct, cf) =
                        currency_guarantees(c, effect == CedarEffect::Forbid && polarity, next)?;
                    verify_amount_comparisons_guarded(
                        c,
                        effect,
                        polarity,
                        assumed_currency,
                        rule_id,
                        next,
                    )?;
                    verify_amount_comparisons_guarded(
                        th,
                        effect,
                        polarity,
                        &assumed_currency.union(&ct),
                        rule_id,
                        next,
                    )?;
                    verify_amount_comparisons_guarded(
                        el,
                        effect,
                        polarity,
                        &assumed_currency.union(&cf),
                        rule_id,
                        next,
                    )?;
                    return Ok(());
                }
            }
            op if is_comparison_op(op) => {
                // Every `context.input.*` path anywhere in either operand is compared, however
                // the operand is wrapped (arithmetic, negation, if-then-else, method calls). An
                // amount needs the currency attribute of its own record (`POL-070`).
                for path in collect_operand_paths(body)? {
                    let attr = path.join(".");
                    let parent = path.get(..path.len().saturating_sub(1)).unwrap_or_default();
                    if is_unqualified_amount_attr(&attr) && !assumed_currency.covers(parent) {
                        return Err(ProofError::UnqualifiedAmountWithoutCurrency {
                            rule: rule_id.clone(),
                            attribute: attr,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    for val in obj.values() {
        match val {
            Value::Object(_) => {
                verify_amount_comparisons_guarded(
                    val,
                    effect,
                    polarity,
                    assumed_currency,
                    rule_id,
                    next,
                )?;
            }
            Value::Array(items) => {
                for item in items {
                    verify_amount_comparisons_guarded(
                        item,
                        effect,
                        polarity,
                        assumed_currency,
                        rule_id,
                        next,
                    )?;
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

fn collect_all_compared_input_attrs(
    expr: &Value,
    compared_attrs: &mut BTreeSet<String>,
    depth: usize,
) -> Result<(), ProofError> {
    if depth > MAX_AST_DEPTH {
        return Err(ProofError::UninspectablePolicy(
            "expression exceeds maximum proof depth".to_owned(),
        ));
    }
    let Some(obj) = expr.as_object() else {
        return Ok(());
    };
    if obj.len() == 1
        && let Some((op, body)) = obj.iter().next()
        && is_comparison_op(op)
    {
        compared_attrs.extend(
            collect_operand_paths(body)?
                .into_iter()
                .map(|p| p.join(".")),
        );
    }
    let next = depth.saturating_add(1);
    for val in obj.values() {
        match val {
            Value::Object(_) => collect_all_compared_input_attrs(val, compared_attrs, next)?,
            Value::Array(items) => {
                for item in items {
                    collect_all_compared_input_attrs(item, compared_attrs, next)?;
                }
            }
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

/// The operators whose operands `POL-070` and `POL-123` inspect: the binary comparisons, the
/// `decimal` ordering methods (`a.lessThan(b)` is `{"lessThan": [a, b]}` in the Cedar JSON AST)
/// and the set-membership methods (`contains`, `containsAll`, `containsAny`), which compare the
/// elements of a set with a value or with another set.
fn is_comparison_op(op: &str) -> bool {
    matches!(
        op,
        "==" | "!="
            | "<"
            | "<="
            | ">"
            | ">="
            | "lessThan"
            | "lessThanOrEqual"
            | "greaterThan"
            | "greaterThanOrEqual"
            | "contains"
            | "containsAll"
            | "containsAny"
    )
}

/// Every `context.input.<path>` (as the path below `context.input`) read anywhere in the
/// operands of the comparison whose JSON body is `body`, however deeply the operand wraps it
/// in arithmetic, negation, if-then-else or method calls.
///
/// An attribute read through a computed record (`(if c then context.input else x).amount`),
/// or a whole-record comparison involving `context.input` or a record literal, names no
/// inspectable scalar path, so no currency attribute can be shown to be its sibling and no
/// velocity pairing can be tied to it: it fails closed with [`ProofError::UninspectablePolicy`].
fn collect_operand_paths(body: &Value) -> Result<BTreeSet<Vec<String>>, ProofError> {
    let mut out = BTreeSet::new();
    let mut saw_record_literal = false;
    match body {
        Value::Array(args) => {
            for arg in args {
                collect_input_paths(arg, &mut out, &mut saw_record_literal, 0)?;
            }
        }
        Value::Object(map) => {
            for key in ["left", "right"] {
                if let Some(operand) = map.get(key) {
                    collect_input_paths(operand, &mut out, &mut saw_record_literal, 0)?;
                }
            }
            if let Some(Value::Array(args)) = map.get("args") {
                for arg in args {
                    collect_input_paths(arg, &mut out, &mut saw_record_literal, 0)?;
                }
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    if saw_record_literal && !out.is_empty() {
        return Err(ProofError::UninspectablePolicy(
            "comparison inspects a `context.input` record against a record literal; its currency and velocity pairing cannot be proven".to_owned(),
        ));
    }
    Ok(out)
}

fn collect_input_paths(
    expr: &Value,
    out: &mut BTreeSet<Vec<String>>,
    saw_record_literal: &mut bool,
    depth: usize,
) -> Result<(), ProofError> {
    if depth > MAX_AST_DEPTH {
        return Err(ProofError::UninspectablePolicy(
            "expression exceeds maximum proof depth".to_owned(),
        ));
    }
    if let Some(path) = attr_path(expr) {
        // A plain `Var` / `.` chain: it has no sub-expressions to walk.
        if path.first().map(String::as_str) == Some("context") {
            if path.len() == 1
                || (path.len() == 2 && path.get(1).map(String::as_str) == Some("input"))
            {
                return Err(ProofError::UninspectablePolicy(
                    "comparison inspects `context` or `context.input` as a whole record; its currency and velocity pairing cannot be proven".to_owned(),
                ));
            }
            if path.len() >= 3
                && path.get(1).map(String::as_str) == Some("input")
                && let Some(subpath) = path.get(2..)
            {
                out.insert(subpath.to_vec());
            }
        }
        return Ok(());
    }
    if let Some(has_body) = expr
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("has"))
        .and_then(Value::as_object)
        && has_body.get("left").and_then(attr_path).is_some()
    {
        return Ok(());
    }
    if expr
        .as_object()
        .filter(|o| o.len() == 1)
        .is_some_and(|o| o.contains_key("Record"))
    {
        *saw_record_literal = true;
    }
    if let Some(dot) = expr
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("."))
        .and_then(Value::as_object)
        && let Some(base) = dot.get("left")
        && subtree_mentions_context(base)
    {
        let attr = dot.get("attr").and_then(Value::as_str).unwrap_or("?");
        return Err(ProofError::UninspectablePolicy(format!(
            "attribute `{attr}` is read from a record computed from `context`; its currency and velocity pairing cannot be proven"
        )));
    }
    let next = depth.saturating_add(1);
    match expr {
        Value::Object(map) => {
            for val in map.values() {
                collect_input_paths(val, out, saw_record_literal, next)?;
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_input_paths(item, out, saw_record_literal, next)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
    Ok(())
}

fn subtree_mentions_context(expr: &Value) -> bool {
    let mut stack = vec![expr];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::Object(map) => {
                if map.get("Var").and_then(Value::as_str) == Some("context") {
                    return true;
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    false
}

fn has_iso_currency_suffix(leaf: &str) -> Option<&str> {
    let (prefix, suffix) = leaf.rsplit_once('_')?;
    if prefix.is_empty() || suffix.len() != 3 {
        return None;
    }
    let upper = suffix.to_ascii_uppercase();
    ISO_4217_CODES.contains(&upper.as_str()).then_some(prefix)
}

fn is_monetary_stem(name: &str) -> bool {
    matches!(
        name,
        "amount"
            | "amount_minor"
            | "minor_units"
            | "price"
            | "cost"
            | "fee"
            | "charge"
            | "total"
            | "spend"
    ) || name.starts_with("amount_")
        || name.ends_with("_amount")
        || name.ends_with("_minor_units")
        || name.ends_with("_price")
        || name.ends_with("_cost")
        || name.ends_with("_fee")
}

fn is_unqualified_amount_attr(attr: &str) -> bool {
    let leaf = attr.rsplit('.').next().unwrap_or(attr);
    if has_iso_currency_suffix(leaf).is_some() {
        return false;
    }
    is_monetary_stem(leaf)
}

fn is_monetary_attr(attr: &str) -> bool {
    let leaf = attr.rsplit('.').next().unwrap_or(attr);
    if let Some(prefix) = has_iso_currency_suffix(leaf) {
        return is_monetary_stem(prefix)
            || matches!(
                prefix,
                "limit" | "max" | "min" | "value" | "transfer" | "refund" | "payment"
            );
    }
    is_monetary_stem(leaf)
}

/// Proof 1 (`POL-061`): Proves every `permit` in `team_cedar` is confined to `team`'s own
/// principals and resources, or synthesizes a concrete counterexample verified on `tatarus_policy::evaluate`.
fn prove_team_confinement_internal(
    trust_domain: &TrustDomain,
    team: &Namespace,
    schema: &PolicySchema,
    team_cedar: &str,
    loaded_team: &TeamPolicy,
    inventory: &TeamInventory,
) -> Result<(), ProofError> {
    let parsed = PolicySet::from_str_with_depth_limit(team_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    let mut permits: Vec<(RuleId, &Policy)> = Vec::new();
    for policy in parsed.policies() {
        if policy.effect() != CedarEffect::Permit {
            continue;
        }
        let raw_id = policy
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rule_id = RuleId::parse(&qualify_id(&BundleOwner::Team(team.clone()), raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        permits.push((rule_id, policy));
    }
    permits.sort_by(|a, b| a.0.cmp(&b.0));

    for (rule_id, policy) in permits {
        let json_ast = policy
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

        if !is_principal_confined_to_team(trust_domain, team, policy, &json_ast)? {
            let cx = build_confinement_counterexample(
                trust_domain,
                team,
                &rule_id,
                ConfinementAxis::Principal,
                policy,
                &json_ast,
                schema,
                team_cedar,
                loaded_team.version(),
            )?;
            return Err(ProofError::TeamConfinementViolation(Box::new(cx)));
        }

        if !is_resource_confined_to_team(team, policy, &json_ast, inventory)? {
            let cx = build_confinement_counterexample(
                trust_domain,
                team,
                &rule_id,
                ConfinementAxis::Resource,
                policy,
                &json_ast,
                schema,
                team_cedar,
                loaded_team.version(),
            )?;
            return Err(ProofError::TeamConfinementViolation(Box::new(cx)));
        }
    }

    Ok(())
}

fn is_principal_confined_to_team(
    trust_domain: &TrustDomain,
    team: &Namespace,
    policy: &Policy,
    json_ast: &Value,
) -> Result<bool, ProofError> {
    // 1. Scope-level confinement: `principal == Tatarus::Agent::"spiffe://<td >/ns/<team>/sa/..."`
    //    (or `in` / `is ... in`, since Agent entities have no parent hierarchy).
    let scope_confined = match policy.principal_constraint() {
        PrincipalConstraint::Any | PrincipalConstraint::Is(_) => false,
        PrincipalConstraint::Eq(euid)
        | PrincipalConstraint::In(euid)
        | PrincipalConstraint::IsIn(_, euid) => {
            let raw: &str = euid.id().as_ref();
            SpiffeId::parse(raw).is_ok_and(|spiffe| {
                spiffe.trust_domain() == trust_domain.as_str()
                    && spiffe.namespace().as_ref() == Some(team)
            })
        }
    };
    if scope_confined {
        return Ok(true);
    }

    // 2. Condition-level confinement: under abstract environment where `principal.namespace`
    //    is a foreign namespace `!= team`, the policy must evaluate to guaranteed `false`.
    let env = ForeignEnv::ForeignPrincipal { team };
    policy_guaranteed_not_matching(json_ast, &env)
}

fn is_resource_confined_to_team(
    team: &Namespace,
    policy: &Policy,
    json_ast: &Value,
    inventory: &TeamInventory,
) -> Result<bool, ProofError> {
    let scope_confined = match policy.resource_constraint() {
        ResourceConstraint::Any | ResourceConstraint::Is(_) => false,
        ResourceConstraint::Eq(euid)
        | ResourceConstraint::In(euid)
        | ResourceConstraint::IsIn(_, euid) => {
            let raw: &str = euid.id().as_ref();
            raw.split_once('/')
                .is_some_and(|(backend, _)| inventory.owns_backend(team, backend))
        }
    };
    if scope_confined {
        return Ok(true);
    }

    let env = ForeignEnv::ForeignResource { team, inventory };
    policy_guaranteed_not_matching(json_ast, &env)
}

enum ForeignEnv<'a> {
    ForeignPrincipal {
        team: &'a Namespace,
    },
    ForeignResource {
        team: &'a Namespace,
        inventory: &'a TeamInventory,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TriBool {
    True,
    False,
    Unknown,
}

impl TriBool {
    const fn not(self) -> Self {
        match self {
            Self::True => Self::False,
            Self::False => Self::True,
            Self::Unknown => Self::Unknown,
        }
    }

    const fn and(self, other: Self) -> Self {
        match (self, other) {
            (Self::False, _) | (_, Self::False) => Self::False,
            (Self::True, Self::True) => Self::True,
            _ => Self::Unknown,
        }
    }

    const fn or(self, other: Self) -> Self {
        match (self, other) {
            (Self::True, _) | (_, Self::True) => Self::True,
            (Self::False, Self::False) => Self::False,
            _ => Self::Unknown,
        }
    }
}

/// Returns `Ok(true)` iff for every foreign entity described by `env`, at least one
/// `when` body is guaranteed `false` or at least one `unless` body is guaranteed `true`.
fn policy_guaranteed_not_matching(
    json_ast: &Value,
    env: &ForeignEnv<'_>,
) -> Result<bool, ProofError> {
    let Some(conditions) = json_ast.get("conditions").and_then(Value::as_array) else {
        return Err(ProofError::UninspectablePolicy(
            "missing conditions list".to_owned(),
        ));
    };
    for cond in conditions {
        let Some(body) = cond.get("body") else {
            return Err(ProofError::UninspectablePolicy(
                "condition missing body".to_owned(),
            ));
        };
        match cond.get("kind").and_then(Value::as_str) {
            Some("when") => {
                if eval_foreign_tri(body, env, 0)? == TriBool::False {
                    return Ok(true);
                }
            }
            Some("unless") => {
                if eval_foreign_tri(body, env, 0)? == TriBool::True {
                    return Ok(true);
                }
            }
            Some(_) | None => {
                return Err(ProofError::UninspectablePolicy(
                    "unknown condition kind".to_owned(),
                ));
            }
        }
    }
    Ok(false)
}

fn eval_foreign_tri(
    expr: &Value,
    env: &ForeignEnv<'_>,
    depth: usize,
) -> Result<TriBool, ProofError> {
    if depth > MAX_AST_DEPTH {
        return Err(ProofError::UninspectablePolicy(
            "expression exceeds maximum proof depth".to_owned(),
        ));
    }
    let Some(obj) = expr.as_object() else {
        return Ok(TriBool::Unknown);
    };
    if obj.len() != 1 {
        return Ok(TriBool::Unknown);
    };
    let Some((op, body)) = obj.iter().next() else {
        return Ok(TriBool::Unknown);
    };
    let next = depth.saturating_add(1);
    Ok(match op.as_str() {
        "Value" => match body.as_bool() {
            Some(true) => TriBool::True,
            Some(false) => TriBool::False,
            None => TriBool::Unknown,
        },
        "!" => match body.get("arg") {
            Some(arg) => eval_foreign_tri(arg, env, next)?.not(),
            None => TriBool::Unknown,
        },
        "&&" => match (body.get("left"), body.get("right")) {
            (Some(l), Some(r)) => {
                eval_foreign_tri(l, env, next)?.and(eval_foreign_tri(r, env, next)?)
            }
            _ => TriBool::Unknown,
        },
        "||" => match (body.get("left"), body.get("right")) {
            (Some(l), Some(r)) => {
                eval_foreign_tri(l, env, next)?.or(eval_foreign_tri(r, env, next)?)
            }
            _ => TriBool::Unknown,
        },
        "if-then-else" => match (body.get("if"), body.get("then"), body.get("else")) {
            (Some(c), Some(t), Some(e)) => {
                let cv = eval_foreign_tri(c, env, next)?;
                let tv = eval_foreign_tri(t, env, next)?;
                let ev = eval_foreign_tri(e, env, next)?;
                match cv {
                    TriBool::True => tv,
                    TriBool::False => ev,
                    TriBool::Unknown => {
                        if tv == ev {
                            tv
                        } else {
                            TriBool::Unknown
                        }
                    }
                }
            }
            _ => TriBool::Unknown,
        },
        "==" | "!=" => {
            let eq = eval_foreign_equality(body.get("left"), body.get("right"), env);
            if op == "==" { eq } else { eq.not() }
        }
        _ => TriBool::Unknown,
    })
}

fn eval_foreign_equality(
    left: Option<&Value>,
    right: Option<&Value>,
    env: &ForeignEnv<'_>,
) -> TriBool {
    if let (Some(l_lit), Some(r_lit)) = (scalar_value(left), scalar_value(right)) {
        return if l_lit == r_lit {
            TriBool::True
        } else {
            TriBool::False
        };
    }
    check_path_vs_literal_foreign(left, right, env)
        .or_else(|| check_path_vs_literal_foreign(right, left, env))
        .unwrap_or(TriBool::Unknown)
}

fn check_path_vs_literal_foreign(
    path_side: Option<&Value>,
    lit_side: Option<&Value>,
    env: &ForeignEnv<'_>,
) -> Option<TriBool> {
    let path = attr_path(path_side?)?;
    let lit = scalar_string(Some(lit_side?))?;
    match env {
        ForeignEnv::ForeignPrincipal { team } => {
            if path.len() == 2
                && path.first().map(String::as_str) == Some("principal")
                && path.get(1).map(String::as_str) == Some("namespace")
                && lit == team.as_str()
            {
                return Some(TriBool::False);
            }
            None
        }
        ForeignEnv::ForeignResource { team, inventory } => {
            if path.len() == 2 && path.first().map(String::as_str) == Some("resource") {
                match path.get(1).map(String::as_str) {
                    Some("namespace") if lit == team.as_str() => return Some(TriBool::False),
                    Some("backend") if inventory.owns_backend(team, lit) => {
                        return Some(TriBool::False);
                    }
                    _ => {}
                }
            }
            None
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "counterexample synthesis threads both the offending policy AST and the store context"
)]
fn build_confinement_counterexample(
    trust_domain: &TrustDomain,
    team: &Namespace,
    rule_id: &RuleId,
    axis: ConfinementAxis,
    policy: &Policy,
    json_ast: &Value,
    schema: &PolicySchema,
    team_cedar: &str,
    version: BundleVersion,
) -> Result<ConfinementCounterexample, ProofError> {
    let foreign_ns_name = if team.as_str() == "tatarus-foreign" {
        "tatarus-other"
    } else {
        "tatarus-foreign"
    };
    let foreign_ns = Namespace::parse(foreign_ns_name)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    let (principal_ns, resource_ns) = match axis {
        ConfinementAxis::Principal => (&foreign_ns, team),
        ConfinementAxis::Resource => (team, &foreign_ns),
    };

    let mut hints = LiteralHints::default();
    collect_literal_hints(json_ast, &mut hints);

    let scoped_spiffe = match (axis, policy.principal_constraint()) {
        (
            ConfinementAxis::Resource,
            PrincipalConstraint::Eq(euid)
            | PrincipalConstraint::In(euid)
            | PrincipalConstraint::IsIn(_, euid),
        ) => {
            let raw: &str = euid.id().as_ref();
            SpiffeId::parse(raw).ok()
        }
        _ => None,
    };
    let principal_id = match scoped_spiffe {
        Some(id) => id,
        None => SpiffeId::parse(&format!(
            "spiffe://{trust_domain}/ns/{principal_ns}/sa/probe-agent"
        ))
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?,
    };

    let (backend_name, tool_name) = extract_scope_or_hint_tool(policy, &hints)?;
    let action = match policy.action_constraint() {
        ActionConstraint::Eq(euid) => {
            let raw: &str = euid.id().as_ref();
            if raw == "tools/list" {
                PolicyAction::ToolsList
            } else {
                PolicyAction::ToolsCall
            }
        }
        ActionConstraint::Any | ActionConstraint::In(_) => PolicyAction::ToolsCall,
    };

    let probe_input = build_probe_decision_input(
        schema,
        principal_id.clone(),
        action,
        resource_ns.clone(),
        backend_name.clone(),
        tool_name.clone(),
        &hints,
    )?;

    // Evaluate on `tatarus_policy::evaluate` (`RMP-049`) with an empty floor and a permissive
    // foreign peer bundle so we verify directly via the Engine's own evaluator when `probe_input` triggers `rule_id`.
    let confirmed_by_engine = confirm_team_match_with_engine(
        trust_domain,
        team,
        &foreign_ns,
        version,
        schema,
        team_cedar,
        rule_id,
        &probe_input,
    );

    Ok(ConfinementCounterexample {
        team: team.clone(),
        rule: rule_id.clone(),
        axis,
        probe_principal: principal_id,
        probe_resource_namespace: resource_ns.clone(),
        probe_tool: format!("{backend_name}/{tool_name}"),
        confirmed_by_engine,
    })
}

#[expect(
    clippy::too_many_arguments,
    reason = "builds minimal two-team PolicyStore to evaluate the synthesized cross-team probe"
)]
fn confirm_team_match_with_engine(
    trust_domain: &TrustDomain,
    team: &Namespace,
    foreign_ns: &Namespace,
    version: BundleVersion,
    schema: &PolicySchema,
    team_cedar: &str,
    rule_id: &RuleId,
    probe_input: &DecisionInput,
) -> bool {
    let empty_floor_src = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        schema,
        policies: "",
    };
    let team_src = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        schema,
        policies: team_cedar,
    };
    let peer_cedar = format!(
        "@id(\"peer-probe\")\npermit (\n  principal,\n  action,\n  resource\n) when {{ principal.namespace == \"{}\" || resource.namespace == \"{}\" }};",
        foreign_ns.as_str(),
        foreign_ns.as_str()
    );
    let peer_src = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version,
        schema,
        policies: &peer_cedar,
    };
    let (Ok(floor), Ok(team_pol), Ok(peer_pol)) = (
        PlatformFloor::load(&empty_floor_src),
        TeamPolicy::load(team.clone(), &team_src),
        TeamPolicy::load(foreign_ns.clone(), &peer_src),
    ) else {
        return false;
    };
    let Ok(store) = PolicyStore::new(trust_domain.clone(), floor, [team_pol, peer_pol]) else {
        return false;
    };
    match evaluate(&store, probe_input) {
        Decision::Allow(permit) => permit.rules().contains(rule_id),
        Decision::Deny(_) | Decision::RequireApproval(_) => false,
    }
}

/// The ids of the rules of a platform floor, loaded as [`prove_floor_monotonicity`]
/// loads the previous floor.
pub(crate) fn floor_rule_ids(
    floor_cedar: &str,
    schema: &PolicySchema,
) -> Result<BTreeSet<RuleId>, ProofError> {
    let source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema,
        policies: floor_cedar,
    };
    let floor = PlatformFloor::load(&source).map_err(|error| ProofError::EngineLoad {
        owner: RuleId::PLATFORM.to_owned(),
        error,
    })?;
    Ok(floor.rule_ids().cloned().collect())
}

/// One team for each namespace with a permit for every call that the namespace makes or
/// receives, so that only a platform floor restricts what a store with these teams allows.
fn permissive_teams(
    namespaces: &BTreeSet<Namespace>,
    version: BundleVersion,
    schema: &PolicySchema,
) -> Result<Vec<TeamPolicy>, ProofError> {
    namespaces
        .iter()
        .map(|namespace| {
            // The loader refuses a permit without a condition. A namespace is a DNS label, so
            // its text needs no escape in a Cedar string.
            let policies = format!(
                r#"@id("allow-probe")
                permit (principal, action, resource)
                when {{ principal.namespace == "{namespace}" || resource.namespace == "{namespace}" }};"#
            );
            TeamPolicy::load(
                namespace.clone(),
                &BundleSource {
                    annotation_semantics: ANNOTATION_SEMANTICS,
                    version,
                    schema,
                    policies: &policies,
                },
            )
            .map_err(|error| ProofError::EngineLoad {
                owner: namespace.as_str().to_owned(),
                error,
            })
        })
        .collect()
}

/// Proof 2 (`POL-062`, `POL-064`, `RMP-049`): Proves `candidate_floor_cedar` is at least as
/// restrictive as `prev_floor_cedar` unless two distinct policy signers declare each loosened
/// rule in `floor_exceptions`.
#[expect(
    clippy::too_many_arguments,
    reason = "floor monotonicity proof compares previous and candidate floors across schemas, signers, and corpus"
)]
pub(crate) fn prove_floor_monotonicity(
    trust_domain: &TrustDomain,
    prev_floor_cedar: &str,
    prev_schema: &PolicySchema,
    candidate_floor_cedar: &str,
    candidate_schema: &PolicySchema,
    floor_exceptions: &[RuleId],
    distinct_signer_count: usize,
    recorded_corpus: &[DecisionInput],
) -> Result<(), ProofError> {
    if !floor_exceptions.is_empty() && distinct_signer_count < 2 {
        return Err(ProofError::FloorExceptionNeedsTwoSigners {
            signer_count: distinct_signer_count,
        });
    }

    let prev_source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: prev_schema,
        policies: prev_floor_cedar,
    };
    let (prev_floor, _) =
        PlatformFloor::load_tolerating_dead_rules(&prev_source).map_err(|error| {
            ProofError::EngineLoad {
                owner: RuleId::PLATFORM.to_owned(),
                error,
            }
        })?;

    let cand_source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(2),
        schema: candidate_schema,
        policies: candidate_floor_cedar,
    };
    let (cand_floor, _) =
        PlatformFloor::load_tolerating_dead_rules(&cand_source).map_err(|error| {
            ProofError::EngineLoad {
                owner: RuleId::PLATFORM.to_owned(),
                error,
            }
        })?;

    let prev_rule_set: BTreeSet<RuleId> = prev_floor.rule_ids().cloned().collect();
    let exceptions: BTreeSet<RuleId> = floor_exceptions.iter().cloned().collect();
    for exc in &exceptions {
        if exc.owner() != RuleId::PLATFORM || !prev_rule_set.contains(exc) {
            return Err(ProofError::UnknownFloorException { rule: exc.clone() });
        }
    }

    // Build filtered previous floor excluding explicitly two-signer-excepted rules so that
    // `tatarus_policy::evaluate` directly compares non-excepted floor behaviour (`RMP-049`).
    let prev_non_excepted_cedar = filter_floor_cedar_excluding(prev_floor_cedar, &exceptions)?;
    let prev_filtered_src = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(1),
        schema: prev_schema,
        policies: &prev_non_excepted_cedar,
    };
    let (prev_filtered_floor, _) = PlatformFloor::load_tolerating_dead_rules(&prev_filtered_src)
        .map_err(|error| ProofError::EngineLoad {
            owner: RuleId::PLATFORM.to_owned(),
            error,
        })?;

    let probe_ns =
        Namespace::parse("probe").map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    // The engine denies a call before it reads the floor when the caller's team or the tool's
    // team has no bundle. Each namespace that a recorded input names therefore gets a team that
    // permits every call, as the probes' namespace does, and the floor alone decides.
    let mut namespaces = BTreeSet::from([probe_ns.clone()]);
    for input in recorded_corpus {
        namespaces.extend(input.principal.id.namespace());
        namespaces.insert(input.resource.namespace.clone());
    }
    let prev_teams = permissive_teams(&namespaces, BundleVersion(1), prev_schema)?;
    let cand_teams = permissive_teams(&namespaces, BundleVersion(2), candidate_schema)?;

    let prev_store = PolicyStore::new(trust_domain.clone(), prev_filtered_floor, prev_teams)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let cand_store = PolicyStore::new(trust_domain.clone(), cand_floor, cand_teams)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    // Layer A: Evaluate synthesized boundary probes + caller's recorded corpus through
    // `tatarus_policy::evaluate` (`RMP-049`).
    let probes = synthesize_floor_probes(
        trust_domain,
        &probe_ns,
        prev_schema,
        &prev_non_excepted_cedar,
        candidate_floor_cedar,
    )?;
    let probes = probes.iter().map(|probe| (None, probe));
    let recorded = recorded_corpus
        .iter()
        .enumerate()
        .map(|(index, input)| (Some(index), input));

    for (recorded_index, probe) in probes.chain(recorded) {
        let old_dec = evaluate(&prev_store, probe);
        let new_dec = evaluate(&cand_store, probe);
        // An incompatible schema or trust domain can deny a call before a
        // single policy runs. Only compare actual judgments on recorded inputs.
        if let Some(index) = recorded_index {
            for (floor, decision) in [("previous", &old_dec), ("candidate", &new_dec)] {
                if let Decision::Deny(denial) = decision
                    && explain(decision).passes.is_empty()
                {
                    return Err(ProofError::RecordedInputNotJudged {
                        floor,
                        index,
                        detail: denial.detail().clone(),
                    });
                }
            }
        }
        if let Some(weakened_rule) = floor_decision_weakened(&old_dec, &new_dec) {
            return Err(ProofError::FloorMonotonicityViolation(Box::new(
                FloorCounterexample {
                    found_by: match recorded_index {
                        Some(_) => FloorCheck::RecordedInput,
                        None => FloorCheck::Probe,
                    },
                    weakened_rule,
                    previous_outcome: OutcomeSummary::from_decision(&old_dec),
                    candidate_outcome: OutcomeSummary::from_decision(&new_dec),
                    probe_description: format!(
                        "{} -> {}/{} ({:?})",
                        probe.principal.id,
                        probe.resource.backend,
                        probe.resource.name,
                        probe.action
                    ),
                },
            )));
        }
    }

    // Layer B: Sound canonical subsumption check over every non-excepted rule of `prev_floor`,
    // catching rules whose narrow string literals were not hit by synthetic probes.
    let prev_set = PolicySet::from_str_with_depth_limit(&prev_non_excepted_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let cand_set = PolicySet::from_str_with_depth_limit(candidate_floor_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    let prev_warnings = validator_warnings(&prev_non_excepted_cedar, prev_schema);
    let cand_warnings = validator_warnings(candidate_floor_cedar, candidate_schema);
    let mut cand_rules: Vec<(RuleId, &Policy, Value)> = Vec::new();
    let mut warned_rules: Vec<(RuleId, Value)> = Vec::new();
    for cp in cand_set.policies() {
        let raw_id = cp
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rid = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let json_ast = cp
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        if cand_warnings.contains_key(&rid) {
            warned_rules.push((rid, json_ast));
        } else {
            cand_rules.push((rid, cp, json_ast));
        }
    }

    let mut prev_rules: Vec<(RuleId, &Policy)> = Vec::new();
    for pp in prev_set.policies() {
        let raw_id = pp
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rid = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        prev_rules.push((rid, pp));
    }
    prev_rules.sort_by(|a, b| a.0.cmp(&b.0));

    for (old_id, old_policy) in prev_rules {
        let old_json = old_policy
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let covered = cand_rules.iter().any(|(cand_id, cand_policy, cand_json)| {
            floor_rule_at_least_as_strong(
                cand_policy,
                cand_json,
                old_policy,
                &old_json,
                cand_id == &old_id,
                prev_schema,
            )
        }) || kept_as_it_was(
            &old_id,
            &old_json,
            &prev_warnings,
            &warned_rules,
            &cand_warnings,
        );
        if !covered {
            let mut hints = LiteralHints::default();
            collect_literal_hints(&old_json, &mut hints);
            let (backend_name, tool_name) = extract_scope_or_hint_tool(old_policy, &hints)?;
            let spiffe =
                SpiffeId::parse(&format!("spiffe://{trust_domain}/ns/{probe_ns}/sa/probe"))
                    .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
            let witness = build_probe_decision_input(
                prev_schema,
                spiffe,
                PolicyAction::ToolsCall,
                probe_ns.clone(),
                backend_name.clone(),
                tool_name.clone(),
                &hints,
            )?;
            let old_dec = evaluate(&prev_store, &witness);
            let new_dec = evaluate(&cand_store, &witness);
            let why = if rule_can_fail(&old_json) {
                "; it can fail, which denies, so a rule that covers it needs the same conditions"
            } else {
                ""
            };
            return Err(ProofError::FloorMonotonicityViolation(Box::new(
                FloorCounterexample {
                    found_by: FloorCheck::Subsumption,
                    weakened_rule: old_id.clone(),
                    previous_outcome: OutcomeSummary::from_decision(&old_dec),
                    candidate_outcome: OutcomeSummary::from_decision(&new_dec),
                    probe_description: format!(
                        "non-excepted floor rule `{old_id}` removed or narrowed ({backend_name}/{tool_name}){why}"
                    ),
                },
            )));
        }
    }

    Ok(())
}

/// Computes the deterministic sorted list of platform floor `RuleId`s in `prev_floor_cedar`
/// that are either absent from or structurally weakened in `candidate_floor_cedar`, so a
/// two-signer rollback bundle can explicitly list every loosened rule in `floor_exceptions`
/// (`Grok-4`, `TG-AUD-016`, `NTG-SWARM-018`).
pub(crate) fn compute_weakened_or_removed_floor_rules(
    prev_floor_cedar: &str,
    prev_schema: &PolicySchema,
    candidate_floor_cedar: &str,
    candidate_schema: &PolicySchema,
) -> Result<Vec<RuleId>, ProofError> {
    let prev_set = PolicySet::from_str_with_depth_limit(prev_floor_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let cand_set = PolicySet::from_str_with_depth_limit(candidate_floor_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    let prev_warnings = validator_warnings(prev_floor_cedar, prev_schema);
    let cand_warnings = validator_warnings(candidate_floor_cedar, candidate_schema);
    let mut cand_rules: Vec<(RuleId, &Policy, Value)> = Vec::new();
    let mut warned_rules: Vec<(RuleId, Value)> = Vec::new();
    for cp in cand_set.policies() {
        let raw_id = cp
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rid = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let json_ast = cp
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        if cand_warnings.contains_key(&rid) {
            warned_rules.push((rid, json_ast));
        } else {
            cand_rules.push((rid, cp, json_ast));
        }
    }

    let mut exceptions = BTreeSet::new();
    for pp in prev_set.policies() {
        let raw_id = pp
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rid = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let old_json = pp
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let covered = cand_rules.iter().any(|(cand_id, cand_policy, cand_json)| {
            floor_rule_at_least_as_strong(
                cand_policy,
                cand_json,
                pp,
                &old_json,
                cand_id == &rid,
                prev_schema,
            )
        }) || kept_as_it_was(
            &rid,
            &old_json,
            &prev_warnings,
            &warned_rules,
            &cand_warnings,
        );
        if !covered {
            exceptions.insert(rid);
        }
    }
    Ok(exceptions.into_iter().collect())
}

/// The validator's warnings about each rule of a floor, by rule. Cedar warns
/// that a rule can never apply (`ImpossiblePolicy`, `InvalidActionApplication`),
/// and a rule that never applies stops nothing, so a candidate rule with a
/// warning must never count as covering a different rule of the previous
/// floor: `forbid (principal is Tatarus::Tool, ...)` loads with a warning, and
/// before this it passed Layer B in place of the forbid it replaced
/// (CC-SWARM-005). A rule with any other warning is treated the same way,
/// which can only make the proof stricter. The one thing such a rule may
/// stand for is itself: see [`kept_as_it_was`].
fn validator_warnings(
    floor_cedar: &str,
    schema: &PolicySchema,
) -> BTreeMap<RuleId, BTreeSet<String>> {
    let source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(2),
        schema,
        policies: floor_cedar,
    };
    let mut warnings: BTreeMap<RuleId, BTreeSet<String>> = BTreeMap::new();
    for finding in lint(&BundleOwner::Platform, &source) {
        if let (
            Some(PolicyRef::Rule(rule)),
            FindingKind::ValidationWarning(msg) | FindingKind::FloorRuleNeverApplies(msg),
        ) = (finding.policy, finding.kind)
        {
            warnings.entry(rule).or_default().insert(msg);
        }
    }
    warnings
}

/// Whether the candidate floor keeps the previous rule `old_id` exactly as it
/// was, where that rule carries a validator warning on the candidate side.
///
/// A rule with a warning never covers another rule. Left at that, a floor
/// that already held such a rule could not be published again unchanged: the
/// rule would cover nothing, itself included, and the proof would report the
/// untouched rule as weakened. So a previous rule counts as kept when the
/// candidate has a rule with the same id and the same policy (its JSON form,
/// annotations included), and the validator says the same about it under
/// each side's schema. The last condition matters when the schema changes: a
/// rule that applied before and can no longer apply is not the rule it was,
/// although its text is the same.
fn kept_as_it_was(
    old_id: &RuleId,
    old_json: &Value,
    prev_warnings: &BTreeMap<RuleId, BTreeSet<String>>,
    warned_rules: &[(RuleId, Value)],
    cand_warnings: &BTreeMap<RuleId, BTreeSet<String>>,
) -> bool {
    warned_rules.iter().any(|(cand_id, cand_json)| {
        cand_id == old_id
            && cand_json == old_json
            && prev_warnings.get(old_id).is_some()
            && prev_warnings.get(old_id) == cand_warnings.get(cand_id)
    })
}

fn filter_floor_cedar_excluding(
    floor_cedar: &str,
    exceptions: &BTreeSet<RuleId>,
) -> Result<String, ProofError> {
    if exceptions.is_empty() {
        return Ok(floor_cedar.to_owned());
    }
    let parsed = PolicySet::from_str_with_depth_limit(floor_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let mut kept = Vec::new();
    for policy in parsed.policies() {
        let raw_id = policy
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rid = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        if !exceptions.contains(&rid) {
            kept.push(policy.to_string());
        }
    }
    Ok(kept.join("\n"))
}

fn floor_decision_weakened(old_dec: &Decision, new_dec: &Decision) -> Option<RuleId> {
    match (old_dec, new_dec) {
        (Decision::Allow(_), _) => None,
        (Decision::Deny(old_denial), Decision::Deny(_)) => {
            let _ = old_denial;
            None
        }
        (Decision::Deny(old_denial), Decision::Allow(_) | Decision::RequireApproval(_)) => {
            old_denial
                .deciding_rule()
                .cloned()
                .or_else(|| RuleId::parse("platform::floor-deny").ok())
        }
        (Decision::RequireApproval(_), Decision::Deny(_)) => None,
        (Decision::RequireApproval(old_holds), Decision::Allow(_)) => {
            old_holds.iter().next().map(|h| h.rule().clone())
        }
        (Decision::RequireApproval(old_holds), Decision::RequireApproval(new_holds)) => {
            for old_h in old_holds.iter() {
                if old_h.rule().owner() != RuleId::PLATFORM {
                    continue;
                }
                let satisfied = new_holds
                    .iter()
                    .any(|new_h| hold_at_least_as_strong(new_h, old_h));
                if !satisfied {
                    return Some(old_h.rule().clone());
                }
            }
            None
        }
    }
}

fn hold_at_least_as_strong(new_h: &Hold, old_h: &Hold) -> bool {
    new_h.rule() == old_h.rule()
        && new_h.approver_count() >= old_h.approver_count()
        && new_h.code_mode() >= old_h.code_mode()
        && new_h.approvers() == old_h.approvers()
}

fn floor_rule_at_least_as_strong(
    cand: &Policy,
    cand_json: &Value,
    old: &Policy,
    old_json: &Value,
    same_rule: bool,
    schema: &PolicySchema,
) -> bool {
    let cand_is_hold = cand.annotation("effect") == Some("require_approval");
    let old_is_hold = old.annotation("effect") == Some("require_approval");
    match (old_is_hold, cand_is_hold) {
        (false, true) => return false, // Plain forbid downgraded to require_approval!
        (true, true) => {
            // Approval facts name a qualified rule. Stripping the approval
            // clause below must not let one hold stand in for several.
            if !same_rule {
                return false;
            }
            let cand_count = cand.annotation("approver_count").unwrap_or("1");
            let old_count = old.annotation("approver_count").unwrap_or("1");
            if cand_count < old_count {
                return false;
            }
            let cand_mode = if cand_count == "2" {
                "entry"
            } else {
                cand.annotation("code_mode").unwrap_or("compare")
            };
            let old_mode = if old_count == "2" {
                "entry"
            } else {
                old.annotation("code_mode").unwrap_or("compare")
            };
            if cand_mode == "compare" && old_mode == "entry" {
                return false;
            }
            if cand.annotation("approvers") != old.annotation("approvers")
                || cand.annotation("rota") != old.annotation("rota")
            {
                return false;
            }
        }
        (false | true, false) => {} // Plain forbid is at least as strong as either plain forbid or hold.
    }
    // The Engine denies a call when a rule errors, so a rule that can fail also stops calls
    // that it does not match. Only the same conditions are known to fail for the same calls:
    // the same terms in the same order, because an earlier false term hides a later failure.
    if rule_can_fail(old_json) && cand_json.get("conditions") != old_json.get("conditions") {
        return false;
    }
    policy_subsumes(cand, cand_json, old, old_json, schema)
}

/// Whether evaluating any condition of a rule, in Cedar's JSON form, can raise an error. A
/// scope cannot.
fn rule_can_fail(rule: &Value) -> bool {
    rule.get("conditions")
        .and_then(Value::as_array)
        .is_none_or(|all| all.iter().any(|one| one.get("body").is_none_or(can_fail)))
}

/// Whether evaluating an expression that passed strict validation can raise an error.
///
/// With `cedar-policy` 4.16.0, whose core is built with its default extensions, these can:
/// - `+`, `-`, `*` and negation, which overflow a `Long`;
/// - `offset`, `durationSince` and `toDate`, which overflow a datetime or a duration;
/// - an attribute or a tag of an entity that the request does not hold, such as
///   `Tatarus::Agent::"a".trust_tier`.
///
/// An attribute path from a variable cannot: strict validation admits it only where the
/// attribute is there. The match names what cannot fail, so anything it does not name counts
/// as able to fail, an operator of a later Cedar included. Cedar's recursion limit is not
/// counted: it follows the stack of the evaluating thread, not the request (known limit PAP-1).
fn can_fail(expression: &Value) -> bool {
    let mut pending = vec![expression];
    while let Some(next) = pending.pop() {
        let Some((operator, operands)) = next
            .as_object()
            .filter(|node| node.len() == 1)
            .and_then(|node| node.iter().next())
        else {
            return true;
        };
        match operator.as_str() {
            "Value" | "Var" => {}
            "." if attr_path(next).is_some() => {}
            // Validation refuses a `decimal` of anything but a literal that parses.
            "Set" | "decimal" | "lessThan" | "lessThanOrEqual" | "greaterThan"
            | "greaterThanOrEqual" => {
                let Some(items) = operands.as_array() else {
                    return true;
                };
                pending.extend(items);
            }
            "!" | "&&" | "||" | "if-then-else" | "==" | "!=" | "<" | "<=" | ">" | ">="
            | "contains" | "containsAll" | "containsAny" | "isEmpty" | "in" | "is" | "has"
            | "like" => {
                let Some(parts) = operands.as_object() else {
                    return true;
                };
                for (name, part) in parts {
                    match name.as_str() {
                        "left" | "right" | "arg" | "if" | "then" | "else" | "in" => {
                            pending.push(part);
                        }
                        // Names and patterns, not expressions.
                        "attr" | "pattern" | "entity_type" => {}
                        _ => return true,
                    }
                }
            }
            _ => return true,
        }
    }
    false
}

/// Conservative structural subsumption: returns `true` when every request matched by
/// `narrow` (`old` or `permit`) is guaranteed to be matched by `broad` (`cand` or `forbid`),
/// stripping approval `unless { context.approved_rules.contains(...) }` clauses when comparing holds.
fn policy_subsumes(
    broad: &Policy,
    broad_json: &Value,
    narrow: &Policy,
    narrow_json: &Value,
    _schema: &PolicySchema,
) -> bool {
    if !principal_subsumes(broad.principal_constraint(), narrow.principal_constraint())
        || !action_subsumes(&broad.action_constraint(), &narrow.action_constraint())
        || !resource_subsumes(broad.resource_constraint(), narrow.resource_constraint())
    {
        return false;
    }

    let (Some(b_conds), Some(n_conds)) = (
        broad_json.get("conditions").and_then(Value::as_array),
        narrow_json.get("conditions").and_then(Value::as_array),
    ) else {
        return false;
    };

    let b_when = collect_conjuncts_for_kind(b_conds, "when");
    let n_when = collect_conjuncts_for_kind(n_conds, "when");
    for req in &b_when {
        if !is_constant_true(req) && !n_when.iter().any(|given| expr_implies(given, req)) {
            return false;
        }
    }

    let b_unless = collect_non_approval_unless(b_conds);
    let n_unless = collect_non_approval_unless(n_conds);
    for exc in &b_unless {
        if !n_unless.contains(exc) {
            return false;
        }
    }

    true
}

/// Whether `name` is `Tatarus::<basename>`, the one entity type that requests
/// build for a principal (`Agent`) or for a resource (`Tool`).
fn is_request_type(name: &cedar_policy::EntityTypeName, basename: &str) -> bool {
    name.to_string() == format!("{CEDAR_NAMESPACE}::{basename}")
}

/// Every principal of a request is a `Tatarus::Agent`, so `principal is
/// Tatarus::Agent` covers every principal and `principal is` any other type
/// covers none: such a scope must never stand in for a broader one
/// (CC-SWARM-005).
fn principal_subsumes(broad: PrincipalConstraint, narrow: PrincipalConstraint) -> bool {
    match broad {
        PrincipalConstraint::Any => true,
        PrincipalConstraint::Is(name) => is_request_type(&name, "Agent"),
        PrincipalConstraint::Eq(_) | PrincipalConstraint::In(_) | PrincipalConstraint::IsIn(..) => {
            broad == narrow
        }
    }
}

fn action_subsumes(broad: &ActionConstraint, narrow: &ActionConstraint) -> bool {
    match broad {
        ActionConstraint::Any => true,
        ActionConstraint::Eq(b_act) => match narrow {
            ActionConstraint::Eq(n_act) => b_act == n_act,
            ActionConstraint::In(n_set) => n_set.len() == 1 && n_set.contains(b_act),
            ActionConstraint::Any => false,
        },
        ActionConstraint::In(b_set) => match narrow {
            ActionConstraint::Eq(n_act) => b_set.contains(n_act),
            ActionConstraint::In(n_set) => n_set.iter().all(|a| b_set.contains(a)),
            ActionConstraint::Any => {
                b_set
                    .iter()
                    .any(|a| AsRef::<str>::as_ref(a.id()) == "tools/call")
                    && b_set
                        .iter()
                        .any(|a| AsRef::<str>::as_ref(a.id()) == "tools/list")
            }
        },
    }
}

/// As [`principal_subsumes`], for the resource, which is always a
/// `Tatarus::Tool`.
fn resource_subsumes(broad: ResourceConstraint, narrow: ResourceConstraint) -> bool {
    match broad {
        ResourceConstraint::Any => true,
        ResourceConstraint::Is(name) => is_request_type(&name, "Tool"),
        ResourceConstraint::Eq(_) | ResourceConstraint::In(_) | ResourceConstraint::IsIn(..) => {
            broad == narrow
        }
    }
}

fn collect_conjuncts_for_kind<'a>(conds: &'a [Value], kind: &str) -> Vec<&'a Value> {
    let mut out = Vec::new();
    for cond in conds {
        if cond.get("kind").and_then(Value::as_str) == Some(kind)
            && let Some(body) = cond.get("body")
        {
            flatten_and(body, &mut out);
        }
    }
    out
}

fn flatten_and<'a>(expr: &'a Value, out: &mut Vec<&'a Value>) {
    if let Some(obj) = expr.as_object()
        && obj.len() == 1
        && let Some(and_body) = obj.get("&&").and_then(Value::as_object)
        && let (Some(l), Some(r)) = (and_body.get("left"), and_body.get("right"))
    {
        flatten_and(l, out);
        flatten_and(r, out);
        return;
    }
    out.push(expr);
}

fn collect_non_approval_unless(conds: &[Value]) -> Vec<&Value> {
    let mut out = Vec::new();
    for cond in conds {
        if cond.get("kind").and_then(Value::as_str) == Some("unless")
            && let Some(body) = cond.get("body")
            && !is_approved_rules_contains(body)
        {
            out.push(body);
        }
    }
    out
}

fn is_approved_rules_contains(body: &Value) -> bool {
    let Some(obj) = body.as_object() else {
        return false;
    };
    let Some(contains) = obj.get("contains").and_then(Value::as_object) else {
        return false;
    };
    contains
        .get("left")
        .and_then(attr_path)
        .is_some_and(|p| p == ["context", "approved_rules"])
}

fn is_constant_true(expr: &Value) -> bool {
    expr.as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("Value"))
        .and_then(Value::as_bool)
        == Some(true)
}

/// Checks whether `given` implies `req` (exact AST equality, guarded `if has x then ... else true`
/// threshold tightening, or integer comparison tightening).
fn expr_implies(given: &Value, req: &Value) -> bool {
    if given == req {
        return true;
    }
    // Unwrap matching `if context.input has x then <inner> else true` guards.
    if let (Some((g_cond, g_then, g_else)), Some((r_cond, r_then, r_else))) =
        (as_if_then_else(given), as_if_then_else(req))
        && g_cond == r_cond
        && g_else == r_else
    {
        return expr_implies(g_then, r_then);
    }
    // Numeric & decimal comparison tightening: e.g., `x > 500` implies `x > 100`,
    // and `x.greaterThan(decimal("1000.0000"))` implies `x.greaterThan(decimal("100.0000"))`.
    // Never compare raw `Long` integers against `10^-4`-scaled `decimal` values: a schema
    // retyping between `Long` and `decimal` must require an explicit dual-signer exception.
    if let (Some((g_kind, g_path, g_op, g_val)), Some((r_kind, r_path, r_op, r_val))) = (
        as_int_cmp(given).or_else(|| as_decimal_cmp(given)),
        as_int_cmp(req).or_else(|| as_decimal_cmp(req)),
    ) && g_kind == r_kind
        && g_path == r_path
    {
        return match (g_op, r_op) {
            (">", ">") | (">=", ">=") | (">", ">=") => g_val >= r_val,
            (">=", ">") => g_val > r_val,
            ("<", "<") | ("<=", "<=") | ("<", "<=") => g_val <= r_val,
            ("<=", "<") => g_val < r_val,
            ("==", ">") => g_val > r_val,
            ("==", ">=") => g_val >= r_val,
            ("==", "<") => g_val < r_val,
            ("==", "<=") => g_val <= r_val,
            _ => false,
        };
    }
    false
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NumericKind {
    Long,
    Decimal,
}

fn as_if_then_else(expr: &Value) -> Option<(&Value, &Value, &Value)> {
    let ite = expr
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("if-then-else")?
        .as_object()?;
    Some((ite.get("if")?, ite.get("then")?, ite.get("else")?))
}

fn as_int_cmp(expr: &Value) -> Option<(NumericKind, Vec<String>, &str, i64)> {
    let obj = expr.as_object().filter(|o| o.len() == 1)?;
    let (op, body) = obj.iter().next()?;
    let map = body.as_object()?;
    match op.as_str() {
        ">" | ">=" | "<" | "<=" | "==" => {
            let path = attr_path(map.get("left")?)?;
            let val = scalar_value(map.get("right"))?.as_i64()?;
            Some((NumericKind::Long, path, op.as_str(), val))
        }
        _ => None,
    }
}

fn as_decimal_cmp(expr: &Value) -> Option<(NumericKind, Vec<String>, &'static str, i64)> {
    let obj = expr.as_object().filter(|o| o.len() == 1)?;
    let (op, body) = obj.iter().next()?;
    let canon_op = match op.as_str() {
        "greaterThan" => ">",
        "greaterThanOrEqual" => ">=",
        "lessThan" => "<",
        "lessThanOrEqual" => "<=",
        "==" => "==",
        _ => return None,
    };
    let (left_node, right_node) = match body {
        Value::Array(items) => (items.first()?, items.get(1)?),
        Value::Object(map) => {
            if canon_op == "==" {
                (map.get("left")?, map.get("right")?)
            } else {
                (map.get("left")?, map.get("args")?.as_array()?.first()?)
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => return None,
    };
    let path = attr_path(left_node)?;
    let dec_str = extract_decimal_literal(right_node)?;
    let val = parse_decimal_ten_thousandths(&dec_str)?;
    Some((NumericKind::Decimal, path, canon_op, val))
}

/// Checks if a policy's `when`/`unless` clauses contain a direct contradiction (`POL-136`).
fn is_contradictory_policy(json_ast: &Value) -> bool {
    let Some(conds) = json_ast.get("conditions").and_then(Value::as_array) else {
        return false;
    };
    let mut eq_map: BTreeMap<Vec<String>, Value> = BTreeMap::new();
    let mut neq_map: BTreeMap<Vec<String>, Vec<Value>> = BTreeMap::new();
    let mut lower_exclusive: BTreeMap<Vec<String>, i64> = BTreeMap::new();
    let mut upper_exclusive: BTreeMap<Vec<String>, i64> = BTreeMap::new();
    let mut positive_atoms: Vec<Value> = Vec::new();
    let mut negative_atoms: Vec<Value> = Vec::new();

    for cond in conds {
        let Some(body) = cond.get("body") else {
            continue;
        };
        match cond.get("kind").and_then(Value::as_str) {
            Some("unless") => {
                if is_constant_true(body) {
                    return true;
                }
                negative_atoms.push(body.clone());
            }
            Some("when") => {
                let mut conjuncts = Vec::new();
                flatten_and(body, &mut conjuncts);
                for c in conjuncts {
                    if c.as_object()
                        .filter(|o| o.len() == 1)
                        .and_then(|o| o.get("Value"))
                        .and_then(Value::as_bool)
                        == Some(false)
                    {
                        return true;
                    }
                    if let Some(neg) = c
                        .as_object()
                        .filter(|o| o.len() == 1)
                        .and_then(|o| o.get("!"))
                        .and_then(Value::as_object)
                        .and_then(|m| m.get("arg"))
                    {
                        negative_atoms.push(neg.clone());
                    } else {
                        positive_atoms.push(c.clone());
                    }
                    if let Some(obj) = c.as_object().filter(|o| o.len() == 1)
                        && let Some((op, b)) = obj.iter().next()
                        && let Some(m) = b.as_object()
                    {
                        match op.as_str() {
                            "==" => {
                                if let (Some(p), Some(v)) = (
                                    m.get("left").and_then(attr_path),
                                    scalar_value(m.get("right")),
                                ) {
                                    if let Some(prev) = eq_map.get(&p)
                                        && prev != v
                                    {
                                        return true;
                                    }
                                    eq_map.insert(p, v.clone());
                                }
                            }
                            "!=" => {
                                if let (Some(p), Some(v)) = (
                                    m.get("left").and_then(attr_path),
                                    scalar_value(m.get("right")),
                                ) {
                                    neq_map.entry(p).or_default().push(v.clone());
                                }
                            }
                            ">" => {
                                if let (Some(p), Some(v)) = (
                                    m.get("left").and_then(attr_path),
                                    scalar_value(m.get("right")).and_then(Value::as_i64),
                                ) {
                                    let entry = lower_exclusive.entry(p).or_insert(v);
                                    *entry = (*entry).max(v);
                                }
                            }
                            "<" => {
                                if let (Some(p), Some(v)) = (
                                    m.get("left").and_then(attr_path),
                                    scalar_value(m.get("right")).and_then(Value::as_i64),
                                ) {
                                    let entry = upper_exclusive.entry(p).or_insert(v);
                                    *entry = (*entry).min(v);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
            _ => {}
        }
    }

    for (path, eq_val) in &eq_map {
        if neq_map
            .get(path)
            .is_some_and(|neqs| neqs.iter().any(|n| n == eq_val))
        {
            return true;
        }
    }
    for (path, lo) in &lower_exclusive {
        if let Some(hi) = upper_exclusive.get(path)
            && hi <= &(lo.saturating_add(1))
        {
            return true;
        }
    }
    positive_atoms.iter().any(|p| negative_atoms.contains(p))
}

#[derive(Default)]
struct LiteralHints {
    tools: BTreeSet<String>,
    backends: BTreeSet<String>,
    effects: BTreeSet<String>,
    classes: BTreeSet<String>,
    input_strings: BTreeMap<String, String>,
    input_ints: BTreeMap<String, i64>,
    input_decimals: BTreeMap<String, String>,
}

fn collect_literal_hints(expr: &Value, hints: &mut LiteralHints) {
    let mut stack = vec![expr];
    while let Some(cur) = stack.pop() {
        match cur {
            Value::Object(map) => {
                if map.len() == 1
                    && let Some((op, body)) = map.iter().next()
                {
                    if let Some(bmap) = body.as_object() {
                        match op.as_str() {
                            "==" | ">" | ">=" | "<" | "<=" => {
                                harvest_cmp_hint(bmap.get("left"), bmap.get("right"), op, hints);
                            }
                            "contains" => {
                                if bmap
                                    .get("left")
                                    .and_then(attr_path)
                                    .is_some_and(|p| p == ["resource", "classes"])
                                    && let Some(s) = scalar_string(bmap.get("right"))
                                {
                                    hints.classes.insert(s.to_owned());
                                }
                            }
                            _ => {}
                        }
                    }
                    // Catch decimal extension calls in either EST array form `[recv, arg]` or object form `{left, args}`.
                    if matches!(
                        op.as_str(),
                        "greaterThan" | "greaterThanOrEqual" | "lessThan" | "lessThanOrEqual"
                    ) {
                        let pair = match body {
                            Value::Array(items) => Some((items.first(), items.get(1))),
                            Value::Object(bmap) => Some((
                                bmap.get("left"),
                                bmap.get("args")
                                    .and_then(Value::as_array)
                                    .and_then(|a| a.first()),
                            )),
                            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                                None
                            }
                        };
                        if let Some((Some(recv), Some(arg_node))) = pair
                            && let Some(p) = attr_path(recv)
                            && p.len() == 3
                            && p.first().map(String::as_str) == Some("context")
                            && p.get(1).map(String::as_str) == Some("input")
                            && let Some(attr_name) = p.get(2)
                            && let Some(dec_str) = extract_decimal_literal(arg_node)
                        {
                            let adjusted = nudge_decimal_for_op(&dec_str, op);
                            hints.input_decimals.insert(attr_name.clone(), adjusted);
                        }
                    }
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}

fn harvest_cmp_hint(
    left: Option<&Value>,
    right: Option<&Value>,
    op: &str,
    hints: &mut LiteralHints,
) {
    let Some(path) = left.and_then(attr_path) else {
        return;
    };
    if path == ["resource", "name"]
        && let Some(s) = scalar_string(right)
    {
        hints.tools.insert(s.to_owned());
    } else if path == ["resource", "backend"]
        && let Some(s) = scalar_string(right)
    {
        hints.backends.insert(s.to_owned());
    } else if path == ["resource", "effect"]
        && let Some(s) = scalar_string(right)
    {
        hints.effects.insert(s.to_owned());
    } else if path.len() == 3
        && path.first().map(String::as_str) == Some("context")
        && path.get(1).map(String::as_str) == Some("input")
        && let Some(attr) = path.get(2)
    {
        if let Some(s) = scalar_string(right) {
            hints.input_strings.insert(attr.clone(), s.to_owned());
        } else if let Some(n) = scalar_value(right).and_then(Value::as_i64) {
            let probe_val = match op {
                ">" => n.saturating_add(1),
                "<" => n.saturating_sub(1),
                _ => n,
            };
            hints.input_ints.insert(attr.clone(), probe_val);
        }
    }
}

fn extract_decimal_literal(node: &Value) -> Option<String> {
    let obj = node.as_object()?;
    let dec_val = obj.get("decimal")?;
    match dec_val {
        Value::Array(items) => scalar_string(items.first()).map(str::to_owned),
        Value::Object(map) => {
            let dec_args = map.get("args")?.as_array()?;
            scalar_string(dec_args.first()).map(str::to_owned)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => None,
    }
}

fn nudge_decimal_for_op(dec_str: &str, op: &str) -> String {
    let Some(units) = parse_decimal_ten_thousandths(dec_str) else {
        return dec_str.to_owned();
    };
    let nudged = match op {
        "greaterThan" => units.saturating_add(1),
        "lessThan" => units.saturating_sub(1),
        _ => units,
    };
    tatarus_canon::Decimal4::from_ten_thousandths(nudged).to_string()
}

fn parse_decimal_ten_thousandths(dec_str: &str) -> Option<i64> {
    let (neg, rest) = match dec_str.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, dec_str),
    };
    let (whole_str, frac_str) = match rest.split_once('.') {
        Some((w, f)) => (w, f),
        None => (rest, "0000"),
    };
    if frac_str.len() > 4 {
        return None;
    }
    let whole: i64 = whole_str.parse().ok()?;
    let mut padded = frac_str.to_owned();
    while padded.len() < 4 {
        padded.push('0');
    }
    let frac: i64 = padded.parse().ok()?;
    let mag = whole.checked_mul(10_000)?.checked_add(frac)?;
    if neg { mag.checked_neg() } else { Some(mag) }
}

fn extract_scope_or_hint_tool(
    policy: &Policy,
    hints: &LiteralHints,
) -> Result<(BackendName, ToolName), ProofError> {
    if let ResourceConstraint::Eq(euid)
    | ResourceConstraint::In(euid)
    | ResourceConstraint::IsIn(_, euid) = policy.resource_constraint()
    {
        let raw: &str = euid.id().as_ref();
        if let Some((b, t)) = raw.split_once('/')
            && let (Ok(bn), Ok(tn)) = (BackendName::parse(b), ToolName::parse(t))
        {
            return Ok((bn, tn));
        }
    }
    let backend = match hints
        .backends
        .iter()
        .find_map(|b| BackendName::parse(b).ok())
    {
        Some(b) => b,
        None => BackendName::parse("probe-backend")
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?,
    };
    let tool = match hints.tools.iter().find_map(|t| ToolName::parse(t).ok()) {
        Some(t) => t,
        None => ToolName::parse("probe_tool")
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?,
    };
    Ok((backend, tool))
}

fn build_probe_decision_input(
    schema: &PolicySchema,
    principal_id: SpiffeId,
    action: PolicyAction,
    resource_ns: Namespace,
    backend: BackendName,
    tool: ToolName,
    hints: &LiteralHints,
) -> Result<DecisionInput, ProofError> {
    let effect = hints
        .effects
        .iter()
        .find_map(|e| match e.as_str() {
            "read_only" => Some(Effect::ReadOnly),
            "additive" => Some(Effect::Additive),
            "destructive" => Some(Effect::Destructive),
            _ => None,
        })
        .unwrap_or(Effect::Destructive);

    let mut classes_vec = Vec::new();
    for c in &hints.classes {
        let parsed = match c.as_str() {
            "code_execution" => Some(ActionClass::CodeExecution),
            "financial_transaction" => Some(ActionClass::FinancialTransaction),
            "production_filesystem" => Some(ActionClass::ProductionFilesystem),
            "production_database" => Some(ActionClass::ProductionDatabase),
            "external_sink" => Some(ActionClass::ExternalSink),
            "internal_record" => Some(ActionClass::InternalRecord),
            _ => None,
        };
        if let Some(ac) = parsed {
            classes_vec.push(ac);
        }
    }
    let classes = if classes_vec.is_empty() {
        ActionClasses::from_recorded(None)
    } else {
        ActionClasses::from_recorded(Some(&classes_vec))
    };

    let input_obj = if action == PolicyAction::ToolsList {
        Map::new()
    } else {
        synthesize_schema_conforming_input(schema, hints)
    };
    let entry_backend = BackendName::parse("probe-backend")
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let tier_1 = TrustTier::new(1).map_err(|e| ProofError::UninspectablePolicy(e.to_owned()))?;
    let sub = Subject::parse("usr_0123456789abcdef")
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    Ok(DecisionInput {
        dispatch: None,
        principal: Principal {
            id: principal_id,
            entry: entry_backend,
            trust_tier: tier_1,
            autonomy_level: AutonomyLevel::L4,
        },
        action,
        resource: Tool {
            namespace: resource_ns,
            backend,
            name: tool,
            classes,
            effect,
            server_trust_tier: tier_1,
            agentic: false,
        },
        context: CallContext {
            sub,
            scope: BTreeSet::new(),
            tree: TaintView::Known(TaintFlags {
                untrusted_content: true,
                sensitive_data: true,
            }),
            input: Value::Object(input_obj),
            arg_zones: json!({}),
            task_grant: Default::default(),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        },
    })
}

/// Reads declared required & hinted attributes of `type CallContext { input: { ... } }`
/// from `schema.text()` so synthesized probes always pass Cedar schema validation!
fn synthesize_schema_conforming_input(
    schema: &PolicySchema,
    hints: &LiteralHints,
) -> Map<String, Value> {
    let mut map = Map::new();
    let declared = parse_schema_input_fields(schema.text());
    for (name, (cedar_ty, is_required)) in declared {
        if let Some(s) = hints.input_strings.get(&name)
            && cedar_ty == "String"
        {
            map.insert(name, Value::String(s.clone()));
        } else if let Some(n) = hints.input_ints.get(&name)
            && cedar_ty == "Long"
        {
            map.insert(name, json!(*n));
        } else if let Some(d) = hints.input_decimals.get(&name)
            && cedar_ty == "decimal"
        {
            map.insert(name, json!({ "__extn": { "fn": "decimal", "arg": d } }));
        } else if is_required {
            let default_val = match cedar_ty.as_str() {
                "String" => Value::String("USD".to_owned()),
                "Long" => json!(1),
                "Bool" => Value::Bool(true),
                "decimal" => json!({ "__extn": { "fn": "decimal", "arg": "1.0000" } }),
                _ if cedar_ty.starts_with("Set<") => json!([]),
                _ if cedar_ty.starts_with('{') => json!({}),
                _ => continue,
            };
            map.insert(name, default_val);
        }
    }
    map
}

fn split_top_level_commas(body: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut brace_depth: usize = 0;
    let mut angle_depth: usize = 0;
    let mut start: usize = 0;
    for (idx, ch) in body.char_indices() {
        match ch {
            '{' => brace_depth = brace_depth.saturating_add(1),
            '}' => brace_depth = brace_depth.saturating_sub(1),
            '<' => angle_depth = angle_depth.saturating_add(1),
            '>' => angle_depth = angle_depth.saturating_sub(1),
            ',' if brace_depth == 0 && angle_depth == 0 => {
                parts.push(body.get(start..idx).unwrap_or(""));
                start = idx.saturating_add(1);
            }
            _ => {}
        }
    }
    if start <= body.len() {
        parts.push(body.get(start..).unwrap_or(""));
    }
    parts
}

fn parse_schema_input_fields(schema_text: &str) -> BTreeMap<String, (String, bool)> {
    let mut out = BTreeMap::new();
    let search_scope = schema_text
        .find("type CallContext")
        .and_then(|pos| schema_text.get(pos..))
        .unwrap_or(schema_text);
    let Some(idx) = search_scope.find("input:") else {
        return out;
    };
    let after = search_scope.get(idx..).unwrap_or("");
    let Some(open) = after.find('{') else {
        return out;
    };
    let inside_start = after.get(open.saturating_add(1)..).unwrap_or("");
    let mut depth: usize = 1;
    let mut end_pos = 0;
    for (i, ch) in inside_start.char_indices() {
        if ch == '{' {
            depth = depth.saturating_add(1);
        } else if ch == '}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                end_pos = i;
                break;
            }
        }
    }
    let body = inside_start.get(..end_pos).unwrap_or("").trim();
    if body.is_empty() {
        return out;
    }
    for part in split_top_level_commas(body) {
        let trimmed = part.trim();
        let Some((raw_name, raw_ty)) = trimmed.split_once(':') else {
            continue;
        };
        let raw_name = raw_name.trim();
        let (clean_name, required) = match raw_name.strip_suffix('?') {
            Some(stripped) => (stripped.trim(), false),
            None => (raw_name, true),
        };
        if !clean_name.is_empty() {
            out.insert(clean_name.to_owned(), (raw_ty.trim().to_owned(), required));
        }
    }
    out
}

fn synthesize_floor_probes(
    trust_domain: &TrustDomain,
    probe_ns: &Namespace,
    schema: &PolicySchema,
    prev_cedar: &str,
    cand_cedar: &str,
) -> Result<Vec<DecisionInput>, ProofError> {
    let mut probes = Vec::new();
    let spiffe = SpiffeId::parse(&format!("spiffe://{trust_domain}/ns/{probe_ns}/sa/probe"))
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    for text in [prev_cedar, cand_cedar] {
        let parsed = PolicySet::from_str_with_depth_limit(text, MAX_POLICY_DEPTH)
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        for policy in parsed.policies() {
            let json_ast = policy
                .to_json()
                .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
            let mut hints = LiteralHints::default();
            collect_literal_hints(&json_ast, &mut hints);
            let (backend, tool) = extract_scope_or_hint_tool(policy, &hints)?;
            for (taint_u, taint_s) in [(false, false), (true, false), (false, true), (true, true)] {
                for effect in [Effect::ReadOnly, Effect::Additive, Effect::Destructive] {
                    let mut p = build_probe_decision_input(
                        schema,
                        spiffe.clone(),
                        PolicyAction::ToolsCall,
                        probe_ns.clone(),
                        backend.clone(),
                        tool.clone(),
                        &hints,
                    )?;
                    p.resource.effect = effect;
                    p.context.tree = TaintView::Known(TaintFlags {
                        untrusted_content: taint_u,
                        sensitive_data: taint_s,
                    });
                    probes.push(p);
                }
            }
            // Also probe with optional arguments omitted (empty `input` when all input fields are optional)
            // and probe `Action::"tools/list"` (`AG-AUD-005`).
            let mut empty_hints = LiteralHints::default();
            empty_hints.backends.clone_from(&hints.backends);
            empty_hints.tools.clone_from(&hints.tools);
            probes.push(build_probe_decision_input(
                schema,
                spiffe.clone(),
                PolicyAction::ToolsCall,
                probe_ns.clone(),
                backend.clone(),
                tool.clone(),
                &empty_hints,
            )?);
            probes.push(build_probe_decision_input(
                schema,
                spiffe.clone(),
                PolicyAction::ToolsList,
                probe_ns.clone(),
                backend,
                tool,
                &empty_hints,
            )?);
        }
    }
    Ok(probes)
}

fn attr_path(expr: &Value) -> Option<Vec<String>> {
    let mut names = Vec::new();
    let mut current = expr;
    loop {
        let node = current.as_object()?;
        if node.len() != 1 {
            return None;
        }
        if let Some(Value::String(var)) = node.get("Var") {
            let mut path = vec![var.clone()];
            path.extend(names.into_iter().rev());
            return Some(path);
        }
        let dot = node.get(".")?.as_object()?;
        names.push(dot.get("attr")?.as_str()?.to_owned());
        current = dot.get("left")?;
    }
}

fn scalar_value(expr: Option<&Value>) -> Option<&Value> {
    let obj = expr?.as_object()?;
    if obj.len() != 1 {
        return None;
    }
    match obj.get("Value")? {
        v @ (Value::Bool(_) | Value::Number(_) | Value::String(_)) => Some(v),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn scalar_string(expr: Option<&Value>) -> Option<&str> {
    scalar_value(expr)?.as_str()
}

#[cfg(test)]
mod floor_rollback_tests {
    use super::*;

    #[test]
    fn rollback_names_the_lost_approval_even_when_the_other_hold_is_unchanged()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = tatarus_policy::base_schema()?;
        let target = r#"@id("first")
            @effect("require_approval")
            @approvers("self")
            forbid (principal, action, resource)
            when { resource.agentic }
            unless { context.approved_rules.contains("platform::first") };"#;
        let current = format!("{target}\n{}", target.replace("first", "second"));
        let exceptions =
            compute_weakened_or_removed_floor_rules(&current, &schema, target, &schema)?;
        assert_eq!(exceptions, [RuleId::parse("platform::second")?]);
        Ok(())
    }

    #[test]
    fn rollback_names_a_rule_that_can_fail_unless_its_conditions_are_kept()
    -> Result<(), Box<dyn std::error::Error>> {
        let schema = tatarus_policy::base_schema()?;
        let target = r#"@id("stop") forbid (principal, action, resource)
            when { resource.agentic };"#;
        let current = target.replace(
            "resource.agentic",
            "context.hops_left + 1 > 0 && resource.agentic",
        );
        let exceptions =
            compute_weakened_or_removed_floor_rules(&current, &schema, target, &schema)?;
        assert_eq!(exceptions, [RuleId::parse("platform::stop")?]);
        let kept = compute_weakened_or_removed_floor_rules(&current, &schema, &current, &schema)?;
        assert!(kept.is_empty());
        Ok(())
    }
}

#[cfg(test)]
mod can_fail_tests {
    use std::str::FromStr;

    use super::*;

    /// Whether any rule of `cedar` can fail.
    fn any_can_fail(cedar: &str) -> Result<bool, Box<dyn std::error::Error>> {
        let mut any = false;
        for policy in PolicySet::from_str(cedar)?.policies() {
            any |= rule_can_fail(&policy.to_json()?);
        }
        Ok(any)
    }

    fn when(condition: &str) -> Result<bool, Box<dyn std::error::Error>> {
        any_can_fail(&format!(
            "forbid (principal, action, resource) when {{ {condition} }};"
        ))
    }

    #[test]
    fn no_rule_of_the_shipped_floor_can_fail() -> Result<(), Box<dyn std::error::Error>> {
        assert!(!any_can_fail(tatarus_policy::RELEASE_1A_FLOOR)?);
        Ok(())
    }

    #[test]
    fn a_condition_can_fail_unless_everything_in_it_is_known_not_to()
    -> Result<(), Box<dyn std::error::Error>> {
        for condition in [
            "context.hops_left > -5",
            r#"context.input has a && context.input.a <= 1"#,
            r#"if context has input.a then context.input.a >= 1 else true"#,
            r#"context.input.d.greaterThanOrEqual(decimal("1.0"))"#,
            r#"context.input.d.lessThan(decimal("1.0")) || context.input.d.greaterThan(decimal("2.0"))"#,
            r#"["a", "b"].containsAny(context.scope) && !context.scope.isEmpty()"#,
            r#"context.scope.containsAll(["a"]) || context.scope.contains("b")"#,
            r#"resource.name like "delete*" || principal in Tatarus::Agent::"a""#,
            r#"resource is Tatarus::Tool && context.sub != "x""#,
            r#"resource is Tatarus::Tool in Tatarus::Tool::"a" || context.tree.assumed"#,
        ] {
            assert!(!when(condition)?, "{condition}");
        }
        for condition in [
            // Overflow of a Long, a datetime or a duration.
            "context.hops_left + 1 > 0",
            "context.hops_left - 1 > 0",
            "context.hops_left * 2 > 0",
            "-context.hops_left > 0",
            r#"datetime("2027-01-01").offset(duration("1d")) == datetime("2027-01-02")"#,
            r#"datetime("2027-01-02").durationSince(datetime("2027-01-01")) == duration("1d")"#,
            r#"datetime("2027-01-01").toDate() == datetime("2027-01-01")"#,
            // An entity that the request does not hold.
            r#"Tatarus::Agent::"nobody".trust_tier > 0"#,
            r#"principal.getTag("a") == "x""#,
            // Wherever it stands.
            r#"context.boundary && (context.sub == "x" || context.hops_left + 1 > 0)"#,
            r#"!(if context.boundary then context.input has a else [context.hops_left + 1].contains(1))"#,
            r#"context.scope.contains(Tatarus::Agent::"nobody".namespace)"#,
            // These do not fail, and the list does not say so.
            r#"(if context.boundary then principal else principal).trust_tier > 0"#,
            r#"ip("10.0.0.1").isInRange(ip("10.0.0.0/8"))"#,
            r#"{ a: 1 } == { a: 2 }"#,
        ] {
            assert!(when(condition)?, "{condition}");
        }
        // A rule without a condition has nothing to fail.
        assert!(!any_can_fail("forbid (principal, action, resource);")?);
        // An `unless` counts as a `when` does.
        assert!(any_can_fail(
            "forbid (principal, action, resource) unless { context.hops_left + 1 > 0 };"
        )?);
        Ok(())
    }
}

#[cfg(test)]
mod negative_polarity_tests {
    use std::str::FromStr;

    use super::*;

    #[test]
    fn negative_polarity_forbid_if_then_else_never_satisfies_pol070_directly()
    -> Result<(), Box<dyn std::error::Error>> {
        let cedar = r#"
            @id("bypass_forbid_unless")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
                principal.namespace == "finance" &&
                resource.namespace == "finance"
            }
            unless {
                if (if context.input has currency then context.input.currency == "USD" else true)
                then (context.input has amount && context.input.amount.lessThan(decimal("100.0000")))
                else false
            };
        "#;
        let pset = PolicySet::from_str(cedar)?;
        let policy = pset
            .policies()
            .next()
            .ok_or("test policy must contain one rule")?;
        let ast = policy.to_json()?;
        let conditions = ast
            .get("conditions")
            .and_then(Value::as_array)
            .ok_or("test policy must have conditions")?;
        let unless_body = conditions
            .iter()
            .find(|c| c.get("kind").and_then(Value::as_str) == Some("unless"))
            .and_then(|c| c.get("body"))
            .ok_or("test policy must have an unless body")?;
        let rule_id = RuleId::parse("finance::bypass_forbid_unless")?;

        let (_, unless_false_scope) = currency_guarantees(unless_body, false, 0)?;
        let err = verify_amount_comparisons_guarded(
            unless_body,
            CedarEffect::Forbid,
            false,
            &unless_false_scope,
            &rule_id,
            0,
        );
        assert!(
            matches!(
                err,
                Err(ProofError::UnqualifiedAmountWithoutCurrency { .. })
            ),
            "Proof 3 must directly refuse negative-polarity `forbid unless` else-true guard, got {err:?}"
        );

        let negated_body = serde_json::json!({ "!": { "arg": unless_body } });
        let (when_not_scope, _) = currency_guarantees(&negated_body, true, 0)?;
        let err_not = verify_amount_comparisons_guarded(
            &negated_body,
            CedarEffect::Forbid,
            true,
            &when_not_scope,
            &rule_id,
            0,
        );
        assert!(
            matches!(
                err_not,
                Err(ProofError::UnqualifiedAmountWithoutCurrency { .. })
            ),
            "Proof 3 must directly refuse `forbid when !(...)` else-true guard, got {err_not:?}"
        );
        Ok(())
    }
}
