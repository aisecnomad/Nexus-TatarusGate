//! Publish-time proofs and static lint built on [`tatarus_policy`] (`POL-053`, `POL-060..065`,
//! `POL-070`, `POL-123`, `POL-136..137`, `RMP-049`).
//!
//! No policy bundle may be signed by the Policy Administration Point unless the
//! checks in this module pass:
//! - **Proof 1 (`POL-061`)**: Every team `permit` is confined to that team's own
//!   principals (`principal.namespace == "<team>"` or `SpiffeId` in `<team>`) and
//!   resources (`resource.namespace == "<team>"` or a backend owned by `<team>`).
//! - **Proof 2 (`POL-062`)**: Every rule of the previous [`PlatformFloor`] is
//!   matched by a candidate rule that, reading each condition as true or false,
//!   matches at least the requests it matched and denies or holds them at least as
//!   strongly, unless two distinct [`tatarus_trust::Role::PolicySigner`] signers
//!   explicitly list the loosened/removed rule in `floor_exceptions`. Two further
//!   rules cover what that comparison cannot see (T-016):
//!   - The candidate schema may not change how it declares an attribute path that a
//!     previous floor rule reads ([`AttributeRedeclaration`]: another type, removed,
//!     made optional, or declared where the previous schema did not), unless that
//!     exception names every previous floor rule that reads it. A rule that only
//!     tests the path with `has` reads whether it is present, not its value, so a
//!     change of type alone does not concern it. A path that no previous floor rule
//!     reads may change: a candidate rule that reads it is new, and can stand in for
//!     no previous rule.
//!   - The Engine denies a request when a rule raises an evaluation error, and Cedar
//!     evaluates a rule's conditions in order, stopping at the first that decides
//!     it. Reordering or dropping a condition that can raise an error can therefore
//!     turn that denial into an allow, while the comparison finds the rule no
//!     weaker. So a previous floor rule must be kept exactly as it was, unless that
//!     exception names it, when any expression in its conditions is not on a short
//!     list of constructs known to be free of evaluation errors ([`FallibleConstruct`]
//!     gives the list): literals, variables, attribute paths from a variable, `!`,
//!     `&&`, `||`, `if`, the comparisons, `in`, `has`, `hasTag`, `like`, `is`, the
//!     set operations, sets and records, `Long` arithmetic on literals that does not
//!     overflow, `decimal` and `ip` on one string literal, and the `decimal` and `ip`
//!     methods. Anything else holds the rule: `Long` arithmetic on anything but
//!     literals, an attribute of an entity the rule names, `getTag`, every `datetime`
//!     and `duration` operation, and whatever the list does not name.
//!
//!   What an accepted candidate keeps: take a request valid under both schemas, and
//!   the previous floor without the rules the exceptions name. If that floor denies
//!   the request, the candidate floor denies it; if it holds it, the candidate floor
//!   denies it or holds it at least as strongly. This rests on the patterns the
//!   comparison recognises being right, and on the list being right: that Cedar
//!   raises no error for a construct on it but a type error, which strict validation
//!   excludes, on a request valid under the schema whose entities include its
//!   principal and its resource (as the Engine builds every request), where no
//!   attribute along a path from a variable is an entity (no schema that
//!   `PolicySchema` accepts declares one).
//! - **Proof 3 (`POL-055`, `POL-056`, `POL-063`, `POL-070`, `POL-123`)**: Every
//!   forbid guards every optional attribute it reads without `||` bypasses, never
//!   compares an unqualified `amount` without testing an ISO 4217 `currency` code,
//!   and pairs financial per-call thresholds with Registry velocity limits.
//!
//! "Proof" names a requirement here, not a method. Each check is a conservative
//! static analysis of the Cedar policies, some backed by probe requests evaluated
//! through [`tatarus_policy::evaluate`]. None is a formal proof, and none uses an SMT
//! solver. A check refuses what it cannot match, so a form it does not recognise
//! costs a refusal; what it accepts is only as sound as the forms it recognises and
//! the assumptions it states. Wrong ones have let a weaker floor through before
//! (T-016: Proof 2 compared a `Long` bound with a `decimal` bound in different
//! units, and read conditions as true or false where an evaluation error denies).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use cedar_policy::{
    ActionConstraint, Effect as CedarEffect, Policy, PolicySet, PrincipalConstraint,
    ResourceConstraint, SchemaFragment,
};
use serde_json::{Map, Value, json};
use tatarus_core::{
    ActionClass, ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody,
    Namespace, Reason, RuleId, SpiffeId, Subject, TaintFlags, TaintView, ToolName, TrustDomain,
    TrustTier,
};
use tatarus_policy::{
    ACTION_TOOLS_CALL, ACTION_TOOLS_LIST, ANNOTATION_SEMANTICS, ApproverCount, BundleOwner,
    BundleSource, BundleVersion, CEDAR_NAMESPACE, CallContext, CodeMode, Decision, DecisionInput,
    FindingKind, Hold, LoadError, MAX_POLICY_DEPTH, PlatformFloor, PolicyAction, PolicyRef,
    PolicySchema, PolicyStore, Principal, TeamPolicy, Tool, VerifiedApprovals, evaluate, lint,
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

/// Counterexample showing a request whose floor restriction was loosened (`POL-062`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FloorCounterexample {
    /// Floor rule in the previous bundle whose restriction was removed or weakened.
    pub weakened_rule: RuleId,
    /// Summary of the previous floor's decision on the probe request (or structural witness).
    pub previous_outcome: OutcomeSummary,
    /// Summary of the candidate floor's decision on the probe request.
    pub candidate_outcome: OutcomeSummary,
    /// Human-readable description of the probe request (`principal -> backend/tool`).
    pub probe_description: String,
}

/// How a candidate schema declares an attribute that a previous floor rule reads differently
/// from the previous schema (`POL-062`, T-016). See [`ProofError::FloorAttributeRedeclared`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AttributeRedeclaration {
    /// The attribute has another type. Both types are written in Cedar schema syntax
    /// (`decimal`, `Long`), shortened when long. Only a rule that reads the attribute's value
    /// sees this: a `has` test of it does not depend on its type.
    Retyped {
        /// The type the previous schema declares.
        previous: String,
        /// The type the candidate schema declares.
        candidate: String,
    },
    /// The candidate schema does not declare the attribute, or a record on its path.
    Removed,
    /// The attribute, or a record on its path, is required in the previous schema and optional
    /// in the candidate. A request that leaves it out was refused before any rule ran, and now
    /// reaches the floor, where a `has` test of it can be false.
    MadeOptional,
    /// A previous floor rule tests an attribute that the previous schema does not declare, so
    /// the test was false for every request, and the candidate schema declares it. The engine
    /// refuses to load a rule whose `has` tests it can follow when one names an undeclared
    /// attribute (`FindingKind::UndeclaredAttribute`), so this is a second line for any other.
    Declared,
}

impl fmt::Display for AttributeRedeclaration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Retyped {
                previous,
                candidate,
            } => write!(
                f,
                "changes the type of an attribute from `{previous}` to `{candidate}`"
            ),
            Self::Removed => f.write_str("removes an attribute"),
            Self::MadeOptional => f.write_str("makes a required attribute optional"),
            Self::Declared => f.write_str("declares an attribute the previous schema did not"),
        }
    }
}

/// The first construct, in reading order, of a previous floor rule's conditions that Proof 2
/// does not know to be free of evaluation errors (`POL-062`, T-016). See
/// [`ProofError::FloorFallibleRuleChanged`].
///
/// The check holds a rule unless every expression in its conditions is on a short list: a
/// literal, a variable, an attribute path from a variable (`context.input.qty`), `!`, `&&`,
/// `||`, `==`, `!=`, `<`, `<=`, `>`, `>=`, `in`, `contains`, `containsAll`, `containsAny`,
/// `isEmpty`, `like`, `is`, `has`, `hasTag`, `if`, a set or a record, `Long` arithmetic on
/// literals whose result does not overflow, a `decimal` or `ip` constructor applied to one string
/// literal, and the methods `lessThan`, `lessThanOrEqual`, `greaterThan`, `greaterThanOrEqual`,
/// `isIpv4`, `isIpv6`, `isLoopback`, `isMulticast` and `isInRange`. Cedar raises no error for
/// these but a type error, which strict validation excludes, on a request valid under the
/// schema, given that the request's entities include its principal and its resource, as the
/// Engine builds every request, and that no attribute along a path from a variable is an entity
/// (no schema that `PolicySchema` accepts declares one). Anything else is one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FallibleConstruct {
    /// `Long` arithmetic (`+`, `-`, `*` or negation) on anything but literals, or on literals
    /// whose result overflows. An overflow raises an error.
    LongArithmetic,
    /// An attribute read from an entity the rule names, such as
    /// `Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/reference".trust_tier`. The agent
    /// and tool entities of a request are its principal and its resource, so the read raises an
    /// error for every request whose principal and resource are other entities.
    NamedEntityAttribute {
        /// The entity, as Cedar writes it, shortened when long.
        entity: String,
    },
    /// An attribute read from a value that is neither a variable nor an attribute path from one,
    /// such as `(if c then r else s).a`: the check does not follow what such a value can be.
    ComputedValueAttribute,
    /// A `getTag` call, which raises an error when the entity has no such tag or is not one of
    /// the request's entities.
    GetTag,
    /// A `datetime` or `duration` constructor or method. `offset`, `durationSince` and `toDate`
    /// can overflow, and the check holds the whole family.
    DatetimeOrDuration {
        /// The function or method.
        function: String,
    },
    /// A `decimal` or `ip` constructor applied to anything but one string literal. Strict
    /// validation refuses one, so this is a second line.
    NonLiteralConstructorArgument {
        /// The constructor.
        function: String,
    },
    /// An operator, function or form that the check does not list: a template slot, an extension
    /// function it does not know, or an extension value written as a literal.
    Unrecognised {
        /// What the policy's JSON form calls it, shortened when long.
        name: String,
    },
}

impl fmt::Display for FallibleConstruct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LongArithmetic => f.write_str("`Long` arithmetic that can overflow"),
            Self::NamedEntityAttribute { entity } => {
                write!(f, "an attribute of the named entity `{entity}`")
            }
            Self::ComputedValueAttribute => {
                f.write_str("an attribute of a value that is not an attribute path from a variable")
            }
            Self::GetTag => f.write_str("a `getTag` call"),
            Self::DatetimeOrDuration { function } => {
                write!(f, "a datetime/duration operation (`{function}`)")
            }
            Self::NonLiteralConstructorArgument { function } => write!(
                f,
                "a `{function}` constructor whose argument is not a string literal"
            ),
            Self::Unrecognised { name } => write!(
                f,
                "`{name}`, which the check does not know to be free of evaluation errors"
            ),
        }
    }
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
        "candidate floor weakens rule `{}` without a two-signer exception ({})",
        .0.weakened_rule,
        .0.probe_description
    )]
    FloorMonotonicityViolation(Box<FloorCounterexample>),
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
    /// Proof 2 (`POL-062`, T-016): The candidate schema declares an attribute that a previous
    /// floor rule reads differently from the previous schema (another type, removed, made
    /// optional, or declared where it was not), and no two-signer exception names that rule.
    /// What a rule's literals mean depends on the declared type (a `Long` `n` is the `decimal`
    /// `n.0000`), and which requests reach the floor depends on what the schema requires, so
    /// the floor comparison cannot judge a rule across such a change. A rule that only tests
    /// the attribute with `has` is not concerned by a change of its type alone. An attribute
    /// that no previous floor rule reads may change in the same publish as the floor rules
    /// that read it.
    #[error(
        "candidate schema {change}: `{attribute}` (action `{action}`), read by previous floor rule `{rule}`; keep its declaration, or have two signers except every previous floor rule that reads it"
    )]
    FloorAttributeRedeclared {
        /// A previous floor rule that reads the attribute, in a way the change concerns, and
        /// that no exception names.
        rule: RuleId,
        /// The attribute, written from its variable (`context.input.amount_usd`).
        attribute: String,
        /// The action whose context declares it differently (`tools/call` or `tools/list`).
        action: String,
        /// What the candidate schema changes.
        change: AttributeRedeclaration,
    },
    /// Proof 2 (`POL-062`, T-016): A previous floor rule has a construct that the check does not
    /// know to be free of evaluation errors ([`FallibleConstruct`]), the candidate floor does not
    /// keep the rule exactly as it was, and no two-signer exception names it. The Engine denies
    /// a request when a rule raises an evaluation error. Cedar evaluates a rule's conditions in
    /// order and stops at the first that decides it, so a candidate that reorders or drops a
    /// condition can turn that denial into an allow, although the floor comparison, which reads
    /// each condition as true or false, finds the rule no weaker.
    #[error(
        "previous floor rule `{rule}` can raise an evaluation error ({construct}), and an evaluation error denies the request; keep the rule exactly as it was, or have two signers except it (Cedar evaluates conditions in order, so reordering or dropping one can turn that denial into an allow)"
    )]
    FloorFallibleRuleChanged {
        /// The previous floor rule.
        rule: RuleId,
        /// The first construct of its conditions, in reading order, that the check does not know
        /// to be free of evaluation errors.
        construct: FallibleConstruct,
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
            // One bundle under one schema: no attribute is declared two ways.
            if policy_subsumes(
                forbid_policy,
                forbid_json,
                permit_policy,
                permit_json,
                false,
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
    /// Optional recorded [`DecisionInput`] corpus evaluated alongside the synthetic probe set.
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
    let floor = PlatformFloor::load(&floor_source).map_err(|error| ProofError::EngineLoad {
        owner: RuleId::PLATFORM.to_owned(),
        error,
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
            // In a positive-polarity POL-063 `forbid`, `if context.input has currency then
            // context.input.currency == "EUR" else true` fails closed (`true`) when
            // `currency` is omitted, whereas in a `permit` or negative-polarity `forbid`
            // (`unless` / `when { !(...) }`) `else true` would bypass currency!
            // The `has` test must be on the record whose currency the `then` arm pins.
            let forbid_fail_closed = match currency_has_test_parent(c) {
                Some(parent) if allow_forbid_fail_closed && is_constant_true(el) => {
                    th_t.intersect(&CurrencyScope::of(parent))
                }
                _ => CurrencyScope::none(),
            };
            let when_true = ct
                .union(&th_t)
                .intersect(&cf.union(&el_t))
                .union(&forbid_fail_closed);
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

/// The record that an `<input record> has currency` test is about (`context.input has currency`
/// is the empty path).
fn currency_has_test_parent(expr: &Value) -> Option<Vec<String>> {
    let has_body = expr
        .as_object()
        .filter(|o| o.len() == 1)
        .and_then(|o| o.get("has"))
        .and_then(Value::as_object)?;
    let attr = has_body.get("attr").and_then(Value::as_str)?;
    if !matches!(attr, "currency" | "currency_code") {
        return None;
    }
    let path = has_body.get("left").and_then(attr_path)?;
    (path.len() >= 2
        && path.first().map(String::as_str) == Some("context")
        && path.get(1).map(String::as_str) == Some("input"))
    .then(|| path.get(2..).map(<[String]>::to_vec).unwrap_or_default())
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

/// Proof 2 (`POL-062`, `POL-064`, `RMP-049`): Checks that `candidate_floor_cedar` is at least as
/// restrictive as `prev_floor_cedar` unless two distinct policy signers declare each loosened
/// rule in `floor_exceptions`.
///
/// The check is conservative, not a formal proof. It refuses a candidate schema that redeclares
/// an attribute a non-excepted previous floor rule reads ([`refuse_unlicensed_redeclarations`],
/// T-016) and a candidate floor that changes a non-excepted previous rule that can raise an
/// evaluation error ([`refuse_changed_fallible_rules`], T-016), evaluates probe requests against
/// both floors (Layer A), and requires every non-excepted previous rule to be matched by a
/// candidate rule through [`floor_rule_at_least_as_strong`], or kept as it was (Layer B).
/// Whatever it cannot match, it refuses.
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
    let prev_floor = PlatformFloor::load(&prev_source).map_err(|error| ProofError::EngineLoad {
        owner: RuleId::PLATFORM.to_owned(),
        error,
    })?;

    let cand_source = BundleSource {
        annotation_semantics: ANNOTATION_SEMANTICS,
        version: BundleVersion(2),
        schema: candidate_schema,
        policies: candidate_floor_cedar,
    };
    let cand_floor = PlatformFloor::load(&cand_source).map_err(|error| ProofError::EngineLoad {
        owner: RuleId::PLATFORM.to_owned(),
        error,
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
    let prev_filtered_floor =
        PlatformFloor::load(&prev_filtered_src).map_err(|error| ProofError::EngineLoad {
            owner: RuleId::PLATFORM.to_owned(),
            error,
        })?;

    let probe_ns =
        Namespace::parse("probe").map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let probe_team_cedar = "@id(\"allow-probe\")\npermit (principal, action, resource) when { principal.namespace == \"probe\" };";

    let prev_team = TeamPolicy::load(
        probe_ns.clone(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(1),
            schema: prev_schema,
            policies: probe_team_cedar,
        },
    )
    .map_err(|error| ProofError::EngineLoad {
        owner: probe_ns.as_str().to_owned(),
        error,
    })?;
    let cand_team = TeamPolicy::load(
        probe_ns.clone(),
        &BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(2),
            schema: candidate_schema,
            policies: probe_team_cedar,
        },
    )
    .map_err(|error| ProofError::EngineLoad {
        owner: probe_ns.as_str().to_owned(),
        error,
    })?;

    let prev_store = PolicyStore::new(trust_domain.clone(), prev_filtered_floor, [prev_team])
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let cand_store = PolicyStore::new(trust_domain.clone(), cand_floor, [cand_team])
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    // T-016: a rule's literals mean what the declared type of the attribute they are compared
    // with makes them mean, and a required attribute keeps the requests that leave it out away
    // from the floor. Neither layer below can judge a rule across a change to either, so a
    // candidate schema that changes the declaration of an attribute a previous floor rule reads
    // is refused, unless two signers except every previous floor rule that reads it.
    let redeclared = refuse_unlicensed_redeclarations(
        prev_floor_cedar,
        prev_schema,
        candidate_floor_cedar,
        candidate_schema,
        &exceptions,
    )?;

    // T-016: an evaluation error denies, and whether a rule reaches one depends on the order of
    // its conditions, which neither layer below reads. A previous rule with any construct not
    // known to be free of evaluation errors is kept exactly as it was, unless two signers except
    // it.
    refuse_changed_fallible_rules(prev_floor_cedar, candidate_floor_cedar, &exceptions)?;

    // Layer A: Evaluate synthesized boundary probes + caller's recorded corpus through
    // `tatarus_policy::evaluate` (`RMP-049`).
    let mut probes = synthesize_floor_probes(
        trust_domain,
        &probe_ns,
        prev_schema,
        &prev_non_excepted_cedar,
        candidate_floor_cedar,
    )?;
    probes.extend(recorded_corpus.iter().cloned());

    for probe in &probes {
        let old_dec = evaluate(&prev_store, probe);
        let new_dec = evaluate(&cand_store, probe);
        if let Some(weakened_rule) = floor_decision_weakened(&old_dec, &new_dec) {
            return Err(ProofError::FloorMonotonicityViolation(Box::new(
                FloorCounterexample {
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

    // Layer B: a conservative syntactic check over every non-excepted rule of `prev_floor`, for
    // rules whose narrow literals the probes did not hit. It is not a proof: a previous rule
    // passes only if a candidate rule matches it by the patterns `policy_subsumes` recognises, or
    // it is kept as it was, so a pattern it does not know costs a refusal. What it accepts is
    // only as sound as those patterns (T-016: they once compared a `Long` bound with a decimal
    // one in different units).
    let prev_set = PolicySet::from_str_with_depth_limit(&prev_non_excepted_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let cand_set = PolicySet::from_str_with_depth_limit(candidate_floor_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;

    let prev_warnings = validator_warnings(&prev_non_excepted_cedar, prev_schema);
    let cand_warnings = validator_warnings(candidate_floor_cedar, candidate_schema);
    // Each candidate rule with whether it reads a redeclared path, worked out once per rule.
    let mut cand_rules: Vec<(&Policy, Value, bool)> = Vec::new();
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
            let reads_redeclared = reads_redeclared_path(&json_ast, &redeclared);
            cand_rules.push((cp, json_ast, reads_redeclared));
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
        let old_reads_redeclared = reads_redeclared_path(&old_json, &redeclared);
        let covered = cand_rules
            .iter()
            .any(|(cand_policy, cand_json, cand_reads_redeclared)| {
                floor_rule_at_least_as_strong(
                    cand_policy,
                    cand_json,
                    old_policy,
                    &old_json,
                    old_reads_redeclared || *cand_reads_redeclared,
                )
            })
            || kept_as_it_was(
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
            return Err(ProofError::FloorMonotonicityViolation(Box::new(
                FloorCounterexample {
                    weakened_rule: old_id.clone(),
                    previous_outcome: OutcomeSummary::from_decision(&old_dec),
                    candidate_outcome: OutcomeSummary::from_decision(&new_dec),
                    probe_description: format!(
                        "non-excepted floor rule `{old_id}` removed or narrowed ({backend_name}/{tool_name})"
                    ),
                },
            )));
        }
    }

    Ok(())
}

/// Computes the deterministic sorted list of platform floor `RuleId`s in `prev_floor_cedar`
/// that [`prove_floor_monotonicity`] needs excepted to accept `candidate_floor_cedar`, so a
/// two-signer rollback bundle can explicitly list every loosened rule in `floor_exceptions`
/// (`Grok-4`, `TG-AUD-016`, `NTG-SWARM-018`): every rule that is absent from or structurally
/// weakened in the candidate, that reads an attribute path the candidate schema redeclares in
/// a way its reading sees, or that can raise an evaluation error ([`FallibleConstruct`]) and is
/// not kept exactly as it was (T-016). An attribute that only the candidate floor reads needs no
/// exception.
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

    // T-016: a rule whose reading of an attribute path sees how the two schemas declare it
    // differently cannot be compared across the change, so it is listed whatever the
    // comparison would say, as the publish that made the change had to list it.
    let redeclared: Redeclarations = floor_attribute_redeclarations(
        prev_floor_cedar,
        prev_schema,
        candidate_floor_cedar,
        candidate_schema,
    )?
    .into_iter()
    .map(|redeclared| {
        let least = redeclared.least_kind_seeing_it();
        (redeclared.path, least)
    })
    .collect();

    let prev_warnings = validator_warnings(prev_floor_cedar, prev_schema);
    let cand_warnings = validator_warnings(candidate_floor_cedar, candidate_schema);
    // Each candidate rule with whether it reads a redeclared path, worked out once per rule.
    let mut cand_rules: Vec<(&Policy, Value, bool)> = Vec::new();
    let mut warned_rules: Vec<(RuleId, Value)> = Vec::new();
    let mut cand_by_id: BTreeMap<RuleId, Value> = BTreeMap::new();
    for cp in cand_set.policies() {
        let raw_id = cp
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rid = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let json_ast = cp
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        cand_by_id.insert(rid.clone(), json_ast.clone());
        if cand_warnings.contains_key(&rid) {
            warned_rules.push((rid, json_ast));
        } else {
            let reads_redeclared = reads_redeclared_path(&json_ast, &redeclared);
            cand_rules.push((cp, json_ast, reads_redeclared));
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
        let old_reads_redeclared = reads_redeclared_path(&old_json, &redeclared);
        // T-016: a rule that can raise an evaluation error stands only for itself, exactly as
        // it was (see `refuse_changed_fallible_rules`).
        let fallible_kept = first_fallible_construct(&old_json).is_none()
            || cand_by_id.get(&rid) == Some(&old_json);
        let covered = !old_reads_redeclared
            && fallible_kept
            && (cand_rules
                .iter()
                .any(|(cand_policy, cand_json, cand_reads_redeclared)| {
                    floor_rule_at_least_as_strong(
                        cand_policy,
                        cand_json,
                        pp,
                        &old_json,
                        old_reads_redeclared || *cand_reads_redeclared,
                    )
                })
                || kept_as_it_was(
                    &rid,
                    &old_json,
                    &prev_warnings,
                    &warned_rules,
                    &cand_warnings,
                ));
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
        if let (Some(PolicyRef::Rule(rule)), FindingKind::ValidationWarning(message)) =
            (finding.policy, finding.kind)
        {
            warnings.entry(rule).or_default().insert(message);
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
    new_h.approver_count() >= old_h.approver_count()
        && new_h.code_mode() >= old_h.code_mode()
        && new_h.approvers() == old_h.approvers()
}

/// Whether candidate floor rule `cand` stops at least what previous floor rule `old` stopped, and
/// holds it at least as strongly. `reads_redeclared` says whether either rule reads an attribute
/// path whose declaration changed between the two schemas (see [`policy_subsumes`]).
fn floor_rule_at_least_as_strong(
    cand: &Policy,
    cand_json: &Value,
    old: &Policy,
    old_json: &Value,
    reads_redeclared: bool,
) -> bool {
    let cand_is_hold = cand.annotation("effect") == Some("require_approval");
    let old_is_hold = old.annotation("effect") == Some("require_approval");
    match (old_is_hold, cand_is_hold) {
        (false, true) => return false, // Plain forbid downgraded to require_approval!
        (true, true) => {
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
    policy_subsumes(cand, cand_json, old, old_json, reads_redeclared)
}

/// Conservative syntactic subsumption, not a proof: `true` only when every request matched by
/// `narrow` (`old` or `permit`) is guaranteed to be matched by `broad` (`cand` or `forbid`) by
/// the patterns [`expr_implies`] recognises, stripping approval `unless {
/// context.approved_rules.contains(...) }` clauses when comparing holds. `false` means only that
/// no such guarantee was recognised. Each condition is read as true or false: a condition that
/// raises an evaluation error is not modelled (see [`refuse_changed_fallible_rules`]).
///
/// The two policies may have been validated under different schemas. A literal means what the
/// type of the attribute it is compared with makes it mean, so when either policy reads an
/// attribute path whose declaration differs between the two schemas, in a way its reading
/// sees, it is never compared: `reads_redeclared` is then `true` and the answer is `false`
/// (T-016). The caller works it out once per rule with [`reads_redeclared_path`]. Within one
/// schema, as in [`lint_bundle`], it is `false`. Proof 2 excepts every previous rule that reads
/// such a path before it compares any, so this only stands behind that.
fn policy_subsumes(
    broad: &Policy,
    broad_json: &Value,
    narrow: &Policy,
    narrow_json: &Value,
    reads_redeclared: bool,
) -> bool {
    if reads_redeclared {
        return false;
    }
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

/// An attribute path, from its variable: `context.input.amount_usd` is
/// `["context", "input", "amount_usd"]` (T-016).
type AttributePath = Vec<String>;

/// How a rule reads an attribute path (T-016).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ReadKind {
    /// Only in `has` tests: whether the attribute is present, which does not depend on its type.
    Presence,
    /// As a value, alone or within a record read whole. A path that a rule both tests with
    /// `has` and reads as a value is read as a value.
    Value,
}

/// The attribute paths a rule reads, each with how it reads it (T-016).
type PathReads = BTreeMap<AttributePath, ReadKind>;

/// The attribute paths whose declaration the candidate schema changes, each with the least
/// [`ReadKind`] whose reading sees the change: [`ReadKind::Presence`] when even a `has` test
/// does, [`ReadKind::Value`] when only the type changed (T-016).
type Redeclarations = BTreeMap<AttributePath, ReadKind>;

/// Whether a policy reads a path of `redeclared` in a way that sees its change (see
/// [`attribute_paths_read`]).
fn reads_redeclared_path(json_ast: &Value, redeclared: &Redeclarations) -> bool {
    !redeclared.is_empty()
        && attribute_paths_read(json_ast)
            .iter()
            .any(|(path, kind)| redeclared.get(path).is_some_and(|least| kind >= least))
}

/// The attribute paths that a policy's conditions read, each from its variable
/// (`context.input.amount_usd` is `["context", "input", "amount_usd"]`), and how (T-016).
///
/// A path is recorded whole, not with its prefixes: `context.input.amount_usd` does not also
/// record `context.input`, which is only a step on the way. A `has` test records the attribute it
/// tests as a [`ReadKind::Presence`] read: `context.input has amount_usd` reads
/// `context.input.amount_usd`, and `has a.b` reads `a.b`. Anything else is a
/// [`ReadKind::Value`] read, which wins over a `has` test of the same path. A record read as a
/// value, as `context.input` in `context.input == {}`, is recorded as itself, and so is an operand
/// the walk cannot name a path for, at the paths inside it: `(if c then r else s) has a` reads `r`
/// and `s` as values. A bare `principal`, `action` or `resource` is an entity reference, not an
/// attribute, and is left out; a bare `context` is the whole context and is kept.
fn attribute_paths_read(json_ast: &Value) -> PathReads {
    let mut reads = PathReads::new();
    let mut pending: Vec<&Value> = condition_bodies(json_ast).collect();
    while let Some(expr) = pending.pop() {
        if let Some(path) = attr_path(expr) {
            if path.len() > 1 || path.first().is_some_and(|root| root == "context") {
                record_read(&mut reads, path, ReadKind::Value);
            }
            continue;
        }
        if let Some(path) = has_test_path(expr) {
            record_read(&mut reads, path, ReadKind::Presence);
            continue;
        }
        match expr {
            Value::Object(map) => pending.extend(map.values()),
            Value::Array(items) => pending.extend(items),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    reads
}

/// Records that a rule reads `path` as `kind`, a value read winning over a presence test.
fn record_read(reads: &mut PathReads, path: AttributePath, kind: ReadKind) {
    let read = reads.entry(path).or_insert(kind);
    *read = (*read).max(kind);
}

/// The bodies of a policy's `when` and `unless` conditions, in its JSON form.
fn condition_bodies(json_ast: &Value) -> impl Iterator<Item = &Value> {
    json_ast
        .get("conditions")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|condition| condition.get("body"))
}

/// The attribute a `has` test reads, from its variable, when the left side is an attribute path:
/// `context.input has a.b` reads `["context", "input", "a", "b"]`.
fn has_test_path(expr: &Value) -> Option<AttributePath> {
    let has = expr
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("has")?
        .as_object()?;
    let mut path = attr_path(has.get("left")?)?;
    match has.get("attr")? {
        Value::String(attr) => path.push(attr.clone()),
        Value::Array(attrs) => {
            for attr in attrs {
                path.push(attr.as_str()?.to_owned());
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => return None,
    }
    Some(path)
}

/// The rules of a platform floor, each with its JSON form, in rule order.
fn floor_rules_json(floor_cedar: &str) -> Result<Vec<(RuleId, Value)>, ProofError> {
    let set = PolicySet::from_str_with_depth_limit(floor_cedar, MAX_POLICY_DEPTH)
        .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
    let mut rules = Vec::new();
    for policy in set.policies() {
        let raw_id = policy
            .annotation("id")
            .ok_or_else(|| ProofError::UninspectablePolicy("missing @id".to_owned()))?;
        let rule = RuleId::parse(&qualify_id(&BundleOwner::Platform, raw_id))
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        let json_ast = policy
            .to_json()
            .map_err(|e| ProofError::UninspectablePolicy(e.to_string()))?;
        rules.push((rule, json_ast));
    }
    rules.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(rules)
}

/// The rules of a platform floor, each with the attribute paths it reads and how (T-016).
fn floor_rule_attribute_paths(floor_cedar: &str) -> Result<Vec<(RuleId, PathReads)>, ProofError> {
    Ok(floor_rules_json(floor_cedar)?
        .into_iter()
        .map(|(rule, json_ast)| (rule, attribute_paths_read(&json_ast)))
        .collect())
}

/// The error for a schema whose declarations [`SchemaDeclarations`] cannot follow. The schema
/// was accepted before it got here, so this is not expected; it refuses rather than guesses.
fn unreadable_schema() -> ProofError {
    ProofError::UninspectablePolicy("policy schema declarations could not be read".to_owned())
}

/// Whether a record attribute is required: Cedar's default, unless `"required": false`.
fn is_required(attribute: &Value) -> bool {
    attribute
        .get("required")
        .and_then(Value::as_bool)
        .unwrap_or(true)
}

/// `name` without the schema's namespace, as its JSON form keys its declarations.
fn local_name(name: &str) -> &str {
    name.strip_prefix(CEDAR_NAMESPACE)
        .and_then(|rest| rest.strip_prefix("::"))
        .unwrap_or(name)
}

/// How a schema declares an attribute path for one action (T-016).
#[derive(Debug, PartialEq, Eq)]
struct PathDeclaration {
    /// Whether each attribute along the path is required, from the first after the variable.
    required: Vec<bool>,
    /// The type at the end of the path, as [`SchemaDeclarations::canonical`] writes it.
    ty: Value,
}

/// The declarations of one schema, from its Cedar JSON form, for comparing how two schemas
/// declare the attribute paths that floor rules read (T-016).
struct SchemaDeclarations {
    /// The `Tatarus` namespace of the schema's JSON form.
    namespace: Value,
}

impl SchemaDeclarations {
    fn of(schema: &PolicySchema) -> Result<Self, ProofError> {
        let (fragment, _warnings) =
            SchemaFragment::from_cedarschema_str(schema.text()).map_err(|_| unreadable_schema())?;
        let mut json = fragment.to_json_value().map_err(|_| unreadable_schema())?;
        let namespace = json
            .get_mut(CEDAR_NAMESPACE)
            .map(Value::take)
            .ok_or_else(unreadable_schema)?;
        Ok(Self { namespace })
    }

    /// How the context, principal or resource of `action` declares `path`; `None` when it does
    /// not declare it as a path of records. Only `principal` and `resource` are followed into an
    /// entity's attributes: those of the one entity type the action applies to.
    fn declared(
        &self,
        action: &str,
        path: &[String],
    ) -> Result<Option<PathDeclaration>, ProofError> {
        let Some((root, steps)) = path.split_first() else {
            return Ok(None);
        };
        let Some(applies_to) = self
            .namespace
            .get("actions")
            .and_then(|actions| actions.get(action))
            .and_then(|declaration| declaration.get("appliesTo"))
        else {
            return Ok(None);
        };
        let root_type = match root.as_str() {
            "context" => applies_to.get("context"),
            "principal" => self.entity_shape(applies_to.get("principalTypes"))?,
            "resource" => self.entity_shape(applies_to.get("resourceTypes"))?,
            _ => None,
        };
        let Some(mut current) = root_type else {
            return Ok(None);
        };
        let mut required = Vec::with_capacity(steps.len());
        for step in steps {
            let Some(attribute) = self
                .record_attributes(current)?
                .and_then(|attributes| attributes.get(step))
            else {
                return Ok(None);
            };
            required.push(is_required(attribute));
            current = attribute;
        }
        Ok(Some(PathDeclaration {
            required,
            ty: self.canonical(current, 0)?,
        }))
    }

    /// The shape of the one entity type in `types` (`principalTypes` or `resourceTypes`); `None`
    /// when it has no attributes. More than one type is not a schema `PolicySchema` accepts, and
    /// is refused, not guessed at.
    fn entity_shape(&self, types: Option<&Value>) -> Result<Option<&Value>, ProofError> {
        let Some(types) = types else {
            return Ok(None);
        };
        let [name] = types.as_array().map(Vec::as_slice).unwrap_or_default() else {
            return Err(unreadable_schema());
        };
        let name = name.as_str().ok_or_else(unreadable_schema)?;
        Ok(self
            .namespace
            .get("entityTypes")
            .and_then(|entities| entities.get(local_name(name)))
            .and_then(|entity| entity.get("shape")))
    }

    /// The attributes of `ty` if it is a record type, common types resolved.
    fn record_attributes<'a>(
        &'a self,
        ty: &'a Value,
    ) -> Result<Option<&'a Map<String, Value>>, ProofError> {
        let ty = self.resolve(ty)?;
        if ty.get("type").and_then(Value::as_str) == Some("Record") {
            Ok(ty.get("attributes").and_then(Value::as_object))
        } else {
            Ok(None)
        }
    }

    /// `ty` with every reference to a common type replaced by its definition.
    fn resolve<'a>(&'a self, ty: &'a Value) -> Result<&'a Value, ProofError> {
        let mut current = ty;
        for _ in 0..MAX_AST_DEPTH {
            match self.common_type(current) {
                Some(definition) => current = definition,
                None => return Ok(current),
            }
        }
        Err(unreadable_schema())
    }

    /// The definition of the common type `ty` names, if it names one: `{"type": "CallContext"}`
    /// or `{"type": "EntityOrCommon", "name": "Tree"}`.
    fn common_type(&self, ty: &Value) -> Option<&Value> {
        let kind = ty.get("type")?.as_str()?;
        let name = match kind {
            "EntityOrCommon" => ty.get("name")?.as_str()?,
            "Record" | "Set" | "Entity" | "Extension" | "Long" | "String" | "Boolean" => {
                return None;
            }
            common => common,
        };
        self.namespace.get("commonTypes")?.get(local_name(name))
    }

    /// `ty` in a form that two schemas write alike exactly when they declare the same type:
    /// common types resolved, other types by name, records by their attributes with each one's
    /// `required` flag, annotations left out. A form it does not know is refused.
    fn canonical(&self, ty: &Value, depth: usize) -> Result<Value, ProofError> {
        let next = depth
            .checked_add(1)
            .filter(|next| *next <= MAX_AST_DEPTH)
            .ok_or_else(unreadable_schema)?;
        let ty = self.resolve(ty)?;
        let kind = ty
            .get("type")
            .and_then(Value::as_str)
            .ok_or_else(unreadable_schema)?;
        Ok(match kind {
            "Record" => {
                let mut attributes = Map::new();
                let declared = ty.get("attributes").and_then(Value::as_object);
                for (name, attribute) in declared.into_iter().flatten() {
                    attributes.insert(
                        name.clone(),
                        json!({
                            "required": is_required(attribute),
                            "type": self.canonical(attribute, next)?,
                        }),
                    );
                }
                let open = ty
                    .get("additionalAttributes")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                json!({ "Record": attributes, "additionalAttributes": open })
            }
            "Set" => {
                let element = ty.get("element").ok_or_else(unreadable_schema)?;
                json!({ "Set": self.canonical(element, next)? })
            }
            "EntityOrCommon" | "Entity" | "Extension" => {
                let name = ty
                    .get("name")
                    .and_then(Value::as_str)
                    .ok_or_else(unreadable_schema)?;
                let name = local_name(name);
                json!({ "Named": name.strip_prefix("__cedar::").unwrap_or(name) })
            }
            "Long" | "String" => json!({ "Named": kind }),
            "Boolean" => json!({ "Named": "Bool" }),
            _ => return Err(unreadable_schema()),
        })
    }
}

/// Longest type [`render_declared_type`] writes in full.
const MAX_RENDERED_TYPE_CHARS: usize = 120;

/// Deepest type [`render_declared_type`] writes in full.
const MAX_RENDERED_TYPE_DEPTH: usize = 8;

/// A type in the form of [`SchemaDeclarations::canonical`], in Cedar schema syntax, for an error
/// message: `decimal`, `Set<Long>`, `{ a?: String }`. A long one is cut short with `...`.
fn render_declared_type(ty: &Value) -> String {
    let mut out = String::new();
    render_type_into(ty, &mut out, 0);
    if out.chars().count() > MAX_RENDERED_TYPE_CHARS {
        let mut cut: String = out.chars().take(MAX_RENDERED_TYPE_CHARS).collect();
        cut.push_str("...");
        return cut;
    }
    out
}

fn render_type_into(ty: &Value, out: &mut String, depth: usize) {
    if depth > MAX_RENDERED_TYPE_DEPTH || out.len() > MAX_RENDERED_TYPE_CHARS {
        out.push_str("...");
        return;
    }
    let next = depth.saturating_add(1);
    if let Some(name) = ty.get("Named").and_then(Value::as_str) {
        out.push_str(name);
    } else if let Some(element) = ty.get("Set") {
        out.push_str("Set<");
        render_type_into(element, out, next);
        out.push('>');
    } else if let Some(attributes) = ty.get("Record").and_then(Value::as_object) {
        out.push('{');
        for (index, (name, attribute)) in attributes.iter().enumerate() {
            out.push_str(if index == 0 { " " } else { ", " });
            push_attribute_name(name, out);
            if attribute.get("required").and_then(Value::as_bool) == Some(false) {
                out.push('?');
            }
            out.push_str(": ");
            render_type_into(attribute.get("type").unwrap_or(&Value::Null), out, next);
        }
        out.push_str(if attributes.is_empty() { "}" } else { " }" });
    } else {
        out.push('?');
    }
}

/// Whether Cedar can write `name` after a `.`: `[_a-zA-Z][_a-zA-Z0-9]*`.
fn is_cedar_identifier(name: &str) -> bool {
    let mut chars = name.chars();
    chars
        .next()
        .is_some_and(|first| first == '_' || first.is_ascii_alphabetic())
        && chars.all(|c| c == '_' || c.is_ascii_alphanumeric())
}

/// Writes an attribute name as it is written in Cedar: bare if it is an identifier, else quoted.
fn push_attribute_name(name: &str, out: &mut String) {
    if is_cedar_identifier(name) {
        out.push_str(name);
    } else {
        out.push('"');
        out.extend(name.chars().flat_map(char::escape_default));
        out.push('"');
    }
}

/// An attribute path as Cedar writes it, for an error message: `context.input.amount_usd`, or
/// `context.input["unit price"]` for a name that is not an identifier.
fn display_attribute_path(path: &[String]) -> String {
    let mut out = String::new();
    for (index, name) in path.iter().enumerate() {
        if index == 0 || is_cedar_identifier(name) {
            if index > 0 {
                out.push('.');
            }
            out.push_str(name);
        } else {
            out.push('[');
            push_attribute_name(name, &mut out);
            out.push(']');
        }
    }
    out
}

/// What a candidate schema changes, for one action, about how the previous schema declares a path
/// that a floor rule reads as `kind`; `None` when nothing that changes how such a read evaluates
/// changes (T-016).
///
/// A read of the value sees every change: another type (reported first), the path removed, an
/// attribute on it made optional, or the path declared where it was not. A `has` test sees all
/// of these but the type: whether an attribute is present does not depend on its type, and a
/// read below it is a read of its own path. Making an attribute required is no change to either:
/// a request that leaves it out is now refused before any rule runs, and every other request
/// evaluates as before.
fn redeclaration(
    previous: Option<&PathDeclaration>,
    candidate: Option<&PathDeclaration>,
    kind: ReadKind,
) -> Option<AttributeRedeclaration> {
    match (previous, candidate) {
        (Some(before), Some(after)) => {
            if kind == ReadKind::Value && before.ty != after.ty {
                Some(AttributeRedeclaration::Retyped {
                    previous: render_declared_type(&before.ty),
                    candidate: render_declared_type(&after.ty),
                })
            } else if before
                .required
                .iter()
                .zip(&after.required)
                .any(|(was, is)| *was && !*is)
            {
                Some(AttributeRedeclaration::MadeOptional)
            } else {
                None
            }
        }
        (Some(_), None) => Some(AttributeRedeclaration::Removed),
        (None, Some(_)) => Some(AttributeRedeclaration::Declared),
        (None, None) => None,
    }
}

/// An attribute path that floor rules read and that the candidate schema declares differently
/// from the previous one (T-016).
struct Redeclared {
    /// The path, from its variable.
    path: AttributePath,
    /// What a read of the path's value sees changed, with the first of `tools/call` and
    /// `tools/list` for which it does.
    value_change: (&'static str, AttributeRedeclaration),
    /// What a `has` test of the path sees changed, likewise; `None` when only its type changed.
    presence_change: Option<(&'static str, AttributeRedeclaration)>,
    /// The rules of the previous floor that read the path, each with how.
    previous_readers: BTreeMap<RuleId, ReadKind>,
}

impl Redeclared {
    /// What a read of the path as `kind` sees changed, if anything.
    fn seen_by(&self, kind: ReadKind) -> Option<&(&'static str, AttributeRedeclaration)> {
        match kind {
            ReadKind::Presence => self.presence_change.as_ref(),
            ReadKind::Value => Some(&self.value_change),
        }
    }

    /// The least kind of read that sees the change: a value read sees every change that a `has`
    /// test sees.
    fn least_kind_seeing_it(&self) -> ReadKind {
        if self.presence_change.is_some() {
            ReadKind::Presence
        } else {
            ReadKind::Value
        }
    }
}

/// Every attribute path that a rule of either floor reads and that `candidate_schema` declares
/// differently from `prev_schema` for `tools/call` or `tools/list`, in path order (T-016): see
/// [`redeclaration`] for what counts.
fn floor_attribute_redeclarations(
    prev_floor_cedar: &str,
    prev_schema: &PolicySchema,
    candidate_floor_cedar: &str,
    candidate_schema: &PolicySchema,
) -> Result<Vec<Redeclared>, ProofError> {
    if prev_schema.same_as(candidate_schema) {
        return Ok(Vec::new());
    }
    let mut readers: BTreeMap<AttributePath, BTreeMap<RuleId, ReadKind>> = BTreeMap::new();
    for (rule, reads) in floor_rule_attribute_paths(prev_floor_cedar)? {
        for (path, kind) in reads {
            readers.entry(path).or_default().insert(rule.clone(), kind);
        }
    }
    // A path that only candidate rules read needs no exception, but it is still redeclared: the
    // floor comparison does not compare a rule that reads it (see `policy_subsumes`).
    for (_, reads) in floor_rule_attribute_paths(candidate_floor_cedar)? {
        for path in reads.into_keys() {
            readers.entry(path).or_default();
        }
    }
    let previous = SchemaDeclarations::of(prev_schema)?;
    let candidate = SchemaDeclarations::of(candidate_schema)?;
    let mut redeclared = Vec::new();
    for (path, previous_readers) in readers {
        let mut value_change = None;
        let mut presence_change = None;
        for action in [ACTION_TOOLS_CALL, ACTION_TOOLS_LIST] {
            let before = previous.declared(action, &path)?;
            let after = candidate.declared(action, &path)?;
            if value_change.is_none() {
                value_change = redeclaration(before.as_ref(), after.as_ref(), ReadKind::Value)
                    .map(|change| (action, change));
            }
            if presence_change.is_none() {
                presence_change =
                    redeclaration(before.as_ref(), after.as_ref(), ReadKind::Presence)
                        .map(|change| (action, change));
            }
        }
        // A value read sees whatever a `has` test sees, so a path with no change to its value
        // has none at all.
        if let Some(value_change) = value_change {
            redeclared.push(Redeclared {
                path,
                value_change,
                presence_change,
                previous_readers,
            });
        }
    }
    Ok(redeclared)
}

/// Refuses a candidate whose schema redeclares an attribute path that a previous floor rule
/// reads, in a way its reading sees (T-016), unless the two-signer `exceptions` name that rule,
/// so the floor comparison sets it aside as it does any loosened rule. Returns every redeclared
/// path, with the least kind of read that sees its change, for [`reads_redeclared_path`].
///
/// The exception is the signed way through that already exists; nothing else is one. A path that
/// no previous floor rule reads needs none, and neither does a `has` test of a path whose type
/// alone changed. A candidate rule never does: it can stand in for a previous rule only if that
/// rule reads the same paths at least as it does ([`expr_implies`] matches a condition over a
/// path only with one over the same path), so one whose reading sees a change can stand in only
/// for excepted rules. It adds what it denies, and replaces nothing.
fn refuse_unlicensed_redeclarations(
    prev_floor_cedar: &str,
    prev_schema: &PolicySchema,
    candidate_floor_cedar: &str,
    candidate_schema: &PolicySchema,
    exceptions: &BTreeSet<RuleId>,
) -> Result<Redeclarations, ProofError> {
    let mut licensed = Redeclarations::new();
    for redeclared in floor_attribute_redeclarations(
        prev_floor_cedar,
        prev_schema,
        candidate_floor_cedar,
        candidate_schema,
    )? {
        for (rule, kind) in &redeclared.previous_readers {
            if exceptions.contains(rule) {
                continue;
            }
            if let Some((action, change)) = redeclared.seen_by(*kind) {
                return Err(ProofError::FloorAttributeRedeclared {
                    rule: rule.clone(),
                    attribute: display_attribute_path(&redeclared.path),
                    action: (*action).to_owned(),
                    change: change.clone(),
                });
            }
        }
        let least = redeclared.least_kind_seeing_it();
        licensed.insert(redeclared.path, least);
    }
    Ok(licensed)
}

/// Refuses a candidate floor that does not keep, exactly as it was, a previous floor rule that
/// can raise an evaluation error ([`first_fallible_construct`]), unless the two-signer
/// `exceptions` name it (T-016).
///
/// The Engine denies a request when a rule raises an evaluation error. Cedar evaluates a rule's
/// `when` and `unless` conditions in order and stops at the first that decides the rule, so
/// whether a request reaches the error depends on how the rule is written: a candidate that
/// reorders or drops a condition can turn that denial into an allow, while the floor comparison,
/// which reads each condition as true or false, finds the rule no weaker. A rule kept exactly as
/// it was (the same identifier and the same policy, annotations included) raises the same errors
/// on the same requests: [`refuse_unlicensed_redeclarations`] has already refused any change to
/// how the schema declares what it reads. A rule that can raise none is judged by the comparison,
/// whose reading of it as true or false is then exact.
fn refuse_changed_fallible_rules(
    prev_floor_cedar: &str,
    candidate_floor_cedar: &str,
    exceptions: &BTreeSet<RuleId>,
) -> Result<(), ProofError> {
    let candidate: BTreeMap<RuleId, Value> = floor_rules_json(candidate_floor_cedar)?
        .into_iter()
        .collect();
    for (rule, json_ast) in floor_rules_json(prev_floor_cedar)? {
        if exceptions.contains(&rule) || candidate.get(&rule) == Some(&json_ast) {
            continue;
        }
        if let Some(construct) = first_fallible_construct(&json_ast) {
            return Err(ProofError::FloorFallibleRuleChanged { rule, construct });
        }
    }
    Ok(())
}

/// The first construct, in reading order, of a policy's conditions that is not known to be free
/// of evaluation errors; `None` when every construct is (T-016). See [`FallibleConstruct`] for
/// the list of those that are, and [`fallible_node`] for how each is told.
///
/// The list is an allowlist: whatever is not on it, an operator or function a later Cedar adds
/// included, makes the rule fallible. That rests on what the list holds being right; the reasons
/// are given with each entry in [`fallible_node`].
fn first_fallible_construct(json_ast: &Value) -> Option<FallibleConstruct> {
    let mut pending: Vec<&Value> = condition_bodies(json_ast).collect();
    pending.reverse();
    let mut operands = Vec::new();
    while let Some(expr) = pending.pop() {
        if let Some(construct) = fallible_node(expr, &mut operands) {
            return Some(construct);
        }
        pending.extend(operands.drain(..).rev());
    }
    None
}

/// Whether one node of a policy's JSON form is a [`FallibleConstruct`]. When it is not, its
/// operands, which may be, are pushed onto `operands` in reading order (T-016).
///
/// A node is known to be free of evaluation errors when Cedar's evaluator raises none for it but
/// a type error, which strict validation excludes, on a request valid under the schema whose
/// entities include its principal and its resource, as the Engine builds every request:
/// - A literal, which is not looked up even when it names an entity; a variable.
/// - `!`, `&&`, `||`, `if`, `==` (never an error), `!=`, `<`, `<=`, `>`, `>=` (on `Long`, or on
///   two extension values of one type), `contains`, `containsAll`, `containsAny`, `isEmpty`,
///   `like`, `is`, a set and a record.
/// - `in`, `has` and `hasTag`, which are false for an entity that is not in the request, where
///   reading its attribute or tag would be an error.
/// - An attribute path from a variable: the principal and the resource are in the request, the
///   context is a record, strict validation reads an optional attribute only behind a `has`
///   test that holds, and no attribute along such a path is an entity (`PolicySchema` declares
///   none) that a further step could read.
/// - `Long` arithmetic on literals, whose result is worked out here and does not overflow.
/// - A `decimal` or `ip` constructor applied to one string literal: strict validation parses the
///   literal and refuses the policy when it is malformed or out of range.
/// - The `decimal` comparison methods and the `ip` predicate methods.
fn fallible_node<'a>(expr: &'a Value, operands: &mut Vec<&'a Value>) -> Option<FallibleConstruct> {
    let Some((op, body)) = expr
        .as_object()
        .filter(|node| node.len() == 1)
        .and_then(|node| node.iter().next())
    else {
        return Some(unrecognised(&expr.to_string()));
    };
    let walked = match op.as_str() {
        "Value" => return value_holds_extension(body).then(|| unrecognised("__extn")),
        "Var" => true,
        "!" | "isEmpty" => push_operands(body, &["arg"], operands),
        "==" | "!=" | "<" | "<=" | ">" | ">=" | "&&" | "||" | "in" | "contains" | "containsAll"
        | "containsAny" | "hasTag" => push_operands(body, &["left", "right"], operands),
        "has" | "like" => push_operands(body, &["left"], operands),
        "is" => {
            let left = push_operands(body, &["left"], operands);
            if let Some(within) = body.get("in") {
                operands.push(within);
            }
            left
        }
        "if-then-else" => push_operands(body, &["if", "then", "else"], operands),
        "Set" => {
            let items = body.as_array();
            operands.extend(items.into_iter().flatten());
            items.is_some()
        }
        "Record" => {
            let fields = body.as_object();
            operands.extend(fields.into_iter().flat_map(Map::values));
            fields.is_some()
        }
        "+" | "-" | "*" | "neg" => {
            return match expr.as_object().and_then(arithmetic_may_overflow) {
                Some(false) => None,
                Some(true) | None => Some(FallibleConstruct::LongArithmetic),
            };
        }
        "." => return attribute_read(expr),
        "getTag" => return Some(FallibleConstruct::GetTag),
        "decimal" | "ip" => {
            let on_a_literal = matches!(
                body.as_array().map(Vec::as_slice),
                Some([argument]) if scalar_value(Some(argument)).is_some_and(Value::is_string)
            );
            return (!on_a_literal).then(|| FallibleConstruct::NonLiteralConstructorArgument {
                function: op.clone(),
            });
        }
        "lessThan" | "lessThanOrEqual" | "greaterThan" | "greaterThanOrEqual" | "isIpv4"
        | "isIpv6" | "isLoopback" | "isMulticast" | "isInRange" => {
            let arguments = body.as_array();
            operands.extend(arguments.into_iter().flatten());
            arguments.is_some()
        }
        "datetime" | "duration" | "offset" | "durationSince" | "toDate" | "toTime" | "toDays"
        | "toHours" | "toMinutes" | "toSeconds" | "toMilliseconds" => {
            return Some(FallibleConstruct::DatetimeOrDuration {
                function: op.clone(),
            });
        }
        _ => false,
    };
    if walked { None } else { Some(unrecognised(op)) }
}

/// Pushes the operands `names` of an operator's JSON body onto `operands`, in order; `false` when
/// one is missing.
fn push_operands<'a>(body: &'a Value, names: &[&str], operands: &mut Vec<&'a Value>) -> bool {
    for name in names {
        let Some(operand) = body.get(*name) else {
            return false;
        };
        operands.push(operand);
    }
    true
}

/// What an attribute read (a `.` node) is: `None` along a path from a variable; a
/// [`FallibleConstruct::NamedEntityAttribute`] when the reads start from an entity the policy
/// names; a [`FallibleConstruct::ComputedValueAttribute`] when they start from anything else.
fn attribute_read(expr: &Value) -> Option<FallibleConstruct> {
    if attr_path(expr).is_some() {
        return None;
    }
    let mut base = expr;
    while let Some(left) = base.get(".").and_then(|dot| dot.get("left")) {
        base = left;
    }
    Some(
        match base.get("Value").and_then(|value| value.get("__entity")) {
            Some(entity) => FallibleConstruct::NamedEntityAttribute {
                entity: render_entity(entity),
            },
            None => FallibleConstruct::ComputedValueAttribute,
        },
    )
}

/// Whether a literal of a policy's JSON form holds an extension value (`__extn`), which Cedar
/// evaluates by calling the extension's constructor. A policy written in Cedar text has none.
fn value_holds_extension(value: &Value) -> bool {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Object(fields) => {
                if fields.contains_key("__extn") {
                    return true;
                }
                pending.extend(fields.values());
            }
            Value::Array(items) => pending.extend(items),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    false
}

/// A [`FallibleConstruct::Unrecognised`] for what the policy's JSON form calls `name`.
fn unrecognised(name: &str) -> FallibleConstruct {
    FallibleConstruct::Unrecognised {
        name: shortened(name.chars().flat_map(char::escape_default)),
    }
}

/// An entity of a policy's JSON form (`{"type": ..., "id": ...}`) as Cedar writes it, for an
/// error message: `Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/reference"`.
fn render_entity(entity: &Value) -> String {
    let field = |name: &str| entity.get(name).and_then(Value::as_str).unwrap_or("?");
    shortened(
        field("type")
            .chars()
            .flat_map(char::escape_default)
            .chain("::\"".chars())
            .chain(field("id").chars().flat_map(char::escape_default))
            .chain(std::iter::once('"')),
    )
}

/// `text` for an error message, cut short with `...` past [`MAX_RENDERED_TYPE_CHARS`] characters.
fn shortened(text: impl Iterator<Item = char>) -> String {
    let mut out: String = text
        .take(MAX_RENDERED_TYPE_CHARS.saturating_add(1))
        .collect();
    if out.chars().count() > MAX_RENDERED_TYPE_CHARS {
        out = out.chars().take(MAX_RENDERED_TYPE_CHARS).collect();
        out.push_str("...");
    }
    out
}

/// For a `Long` arithmetic node of a policy's JSON form (`+`, `-` or `*` with a `left` and a
/// `right` operand, or `neg` with an `arg`), whether it can overflow: `false` only when every
/// operand is a `Long` literal and the result does not. `None` for any other node.
fn arithmetic_may_overflow(node: &Map<String, Value>) -> Option<bool> {
    let (op, operands) = node.iter().next()?;
    let operands = operands.as_object()?;
    let literal = |name: &str| scalar_value(operands.get(name)).and_then(Value::as_i64);
    let checked: fn(i64, i64) -> Option<i64> = match op.as_str() {
        "+" => i64::checked_add,
        "-" => i64::checked_sub,
        "*" => i64::checked_mul,
        "neg" if operands.contains_key("arg") => {
            return Some(literal("arg").and_then(i64::checked_neg).is_none());
        }
        _ => return None,
    };
    if !operands.contains_key("left") || !operands.contains_key("right") {
        return None;
    }
    let (Some(left), Some(right)) = (literal("left"), literal("right")) else {
        return Some(true);
    };
    Some(checked(left, right).is_none())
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

/// Whether `given` implies `req`, as far as this conservative syntactic check can tell: the two
/// are the same AST, or both are `if <c> then <a> else <e>` with the same `<c>` and `<e>` and
/// `<a>` implies `<a'>`, or both bound the same attribute and [`bound_implies`] holds. Anything
/// else answers `false`, which means only that no implication was recognised.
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
    // Numeric & decimal comparison tightening: e.g., `x > 500` implies `x > 100`, and
    // `x.greaterThan(decimal("1000.0000"))` implies `x.greaterThan(decimal("100.0000"))`.
    // Both bounds are compared in ten-thousandths, whatever their type (T-016).
    if let (Some(given_bound), Some(req_bound)) = (as_numeric_bound(given), as_numeric_bound(req))
        && given_bound.path == req_bound.path
    {
        return bound_implies(&given_bound, &req_bound);
    }
    false
}

/// Ten-thousandths in one unit: a `decimal` holds its value as a count of ten-thousandths.
const TEN_THOUSANDTHS_PER_UNIT: i128 = 10_000;

/// `path <op> <literal>`, a comparison of an attribute with a numeric literal, with the literal
/// held exactly in ten-thousandths whatever its Cedar type (T-016).
#[derive(Debug, Clone, PartialEq, Eq)]
struct NumericBound {
    /// The attribute compared, from its variable.
    path: AttributePath,
    /// `>`, `>=`, `<`, `<=` or `==`, with the attribute on the left.
    op: &'static str,
    /// The literal in ten-thousandths: the `Long` `n` is `n × 10⁴`, a `decimal` is its own
    /// count. An `i128` holds either exactly.
    ten_thousandths: i128,
}

/// Reads `expr` as a [`NumericBound`]: a `Long` comparison (`>`, `>=`, `<`, `<=`, `==`) or a
/// `decimal` ordering method or equality, with the attribute on the left (T-016).
///
/// The `Long` literal is converted to ten-thousandths, exactly. The comparison used to read a
/// `Long` as if it were a count of ten-thousandths, so the cap `amount > 100000000` was taken
/// for `amount > decimal("10000.0000")`, a cap ten thousand times lower, and the floor check
/// accepted a candidate that retyped an amount and raised its cap that way.
fn as_numeric_bound(expr: &Value) -> Option<NumericBound> {
    if let Some((path, op, value)) = as_int_cmp(expr) {
        let ten_thousandths = i128::from(value).checked_mul(TEN_THOUSANDTHS_PER_UNIT)?;
        return Some(NumericBound {
            path,
            op,
            ten_thousandths,
        });
    }
    let (path, op, ten_thousandths) = as_decimal_cmp(expr)?;
    Some(NumericBound {
        path,
        op,
        ten_thousandths: i128::from(ten_thousandths),
    })
}

/// Whether every value that satisfies `given` satisfies `req`, deciding over the rationals:
/// exact for every pair of operators except two equalities, which are never taken to imply each
/// other here ([`expr_implies`] accepts them only when written alike). Over the integers some
/// more pairs hold (`x > 5` implies `x >= 6` for a `Long`); answering `false` for those is
/// conservative. Both bounds are exact counts of ten-thousandths, so no unit is mixed (T-016).
fn bound_implies(given: &NumericBound, req: &NumericBound) -> bool {
    let (g, r) = (given.ten_thousandths, req.ten_thousandths);
    match (given.op, req.op) {
        (">", ">") | (">=", ">=") | (">", ">=") => g >= r,
        (">=", ">") => g > r,
        ("<", "<") | ("<=", "<=") | ("<", "<=") => g <= r,
        ("<=", "<") => g < r,
        ("==", ">") => g > r,
        ("==", ">=") => g >= r,
        ("==", "<") => g < r,
        ("==", "<=") => g <= r,
        _ => false,
    }
}

fn as_if_then_else(expr: &Value) -> Option<(&Value, &Value, &Value)> {
    let ite = expr
        .as_object()
        .filter(|o| o.len() == 1)?
        .get("if-then-else")?
        .as_object()?;
    Some((ite.get("if")?, ite.get("then")?, ite.get("else")?))
}

/// Reads `path <op> <Long>`, the `Long` as written: see [`as_numeric_bound`] for its unit.
fn as_int_cmp(expr: &Value) -> Option<(Vec<String>, &'static str, i64)> {
    let obj = expr.as_object().filter(|o| o.len() == 1)?;
    let (op, body) = obj.iter().next()?;
    let op = match op.as_str() {
        ">" => ">",
        ">=" => ">=",
        "<" => "<",
        "<=" => "<=",
        "==" => "==",
        _ => return None,
    };
    let map = body.as_object()?;
    let path = attr_path(map.get("left")?)?;
    let val = scalar_value(map.get("right"))?.as_i64()?;
    Some((path, op, val))
}

/// Reads a `decimal` ordering method or equality with a `decimal("...")` literal, the literal
/// as its count of ten-thousandths.
fn as_decimal_cmp(expr: &Value) -> Option<(Vec<String>, &'static str, i64)> {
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
    Some((path, canon_op, val))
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

/// Reads the text of a Cedar `decimal` literal as its count of ten-thousandths, exactly as Cedar
/// does (`Decimal::from_str` in `cedar-policy-core`): an optional `-`, one or more ASCII digits,
/// a `.`, and one to four ASCII digits, in range for `i64`, whose least value
/// `-922337203685477.5808` it reads too. Text Cedar refuses, such as `1`, `1.`, `+1.0` or
/// `1.00000`, is `None`, never a guess (T-016).
fn parse_decimal_ten_thousandths(dec_str: &str) -> Option<i64> {
    let (whole_str, frac_str) = dec_str.split_once('.')?;
    let whole_digits = whole_str.strip_prefix('-').unwrap_or(whole_str);
    let all_digits =
        |digits: &str| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
    if !all_digits(whole_digits) || !all_digits(frac_str) || frac_str.len() > 4 {
        return None;
    }
    let whole = whole_str.parse::<i64>().ok()?.checked_mul(10_000)?;
    let mut frac = frac_str.parse::<i64>().ok()?;
    for _ in frac_str.len()..4 {
        frac = frac.checked_mul(10)?;
    }
    // As Cedar: the fraction takes the sign of the whole part as written, so `-0.5` is -5000.
    if whole_str.starts_with('-') {
        whole.checked_sub(frac)
    } else {
        whole.checked_add(frac)
    }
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

/// T-016: [`expr_implies`] compares numeric bounds as the quantities they denote. A `Long` `n` is
/// `n × 10⁴` ten-thousandths and a `decimal` is its count of ten-thousandths, so a bound of one
/// type is never read in the unit of the other. The oracle decides each implication over the
/// rationals in exact integer arithmetic.
#[cfg(test)]
// The oracle's i128 arithmetic works on values below 2 × 10⁴ × 2⁶³, far inside i128.
#[allow(clippy::arithmetic_side_effects)]
mod numeric_bound_tests {
    use std::str::FromStr;

    use cedar_policy::{Context, Entities, EntityUid, EvalResult, Expression, Request};
    use proptest::prelude::*;

    use super::*;

    /// The attribute every comparison reads.
    const PATH: &str = "context.input.amount";

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Kind {
        Long,
        Decimal,
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Op {
        Gt,
        Ge,
        Lt,
        Le,
        Eq,
    }

    const KINDS: [Kind; 2] = [Kind::Long, Kind::Decimal];
    const OPS: [Op; 5] = [Op::Gt, Op::Ge, Op::Lt, Op::Le, Op::Eq];

    /// Values at which a conversion or a comparison could go wrong: the ends of `i64`, zero,
    /// and one ten-thousandth either side of ±1 as a decimal.
    const EDGES: [i64; 13] = [
        i64::MIN,
        i64::MIN + 1,
        -10_001,
        -10_000,
        -9_999,
        -1,
        0,
        1,
        9_999,
        10_000,
        10_001,
        i64::MAX - 1,
        i64::MAX,
    ];

    /// `amount <op> bound`, where `raw` is the `Long` itself or the decimal's count of
    /// ten-thousandths.
    #[derive(Debug, Clone, Copy)]
    struct Bound {
        kind: Kind,
        op: Op,
        raw: i64,
    }

    impl Bound {
        /// The bound in ten-thousandths, exactly.
        fn ten_thousandths(self) -> i128 {
            match self.kind {
                Kind::Long => i128::from(self.raw) * 10_000,
                Kind::Decimal => i128::from(self.raw),
            }
        }

        /// Whether `amount <op> bound` holds at `amount = doubled / 2` ten-thousandths.
        fn holds_at_half(self, doubled: i128) -> bool {
            let bound = 2 * self.ten_thousandths();
            match self.op {
                Op::Gt => doubled > bound,
                Op::Ge => doubled >= bound,
                Op::Lt => doubled < bound,
                Op::Le => doubled <= bound,
                Op::Eq => doubled == bound,
            }
        }

        /// The comparison in Cedar: an operator on a `Long`, a method on a `decimal`.
        fn cedar(self) -> String {
            match self.kind {
                Kind::Long => {
                    let op = match self.op {
                        Op::Gt => ">",
                        Op::Ge => ">=",
                        Op::Lt => "<",
                        Op::Le => "<=",
                        Op::Eq => "==",
                    };
                    format!("{PATH} {op} {}", self.raw)
                }
                Kind::Decimal => {
                    let literal = format!("decimal(\"{}\")", decimal_text(self.raw));
                    match self.op {
                        Op::Gt => format!("{PATH}.greaterThan({literal})"),
                        Op::Ge => format!("{PATH}.greaterThanOrEqual({literal})"),
                        Op::Lt => format!("{PATH}.lessThan({literal})"),
                        Op::Le => format!("{PATH}.lessThanOrEqual({literal})"),
                        Op::Eq => format!("{PATH} == {literal}"),
                    }
                }
            }
        }
    }

    /// `tt` ten-thousandths as the text of a Cedar decimal, `i64::MIN` included.
    fn decimal_text(tt: i64) -> String {
        let sign = if tt < 0 { "-" } else { "" };
        let magnitude = tt.unsigned_abs();
        format!("{sign}{}.{:04}", magnitude / 10_000, magnitude % 10_000)
    }

    /// The JSON body of `when { condition }`, as Cedar writes it.
    fn when_body(condition: &str) -> Value {
        let text = format!("forbid (principal, action, resource) when {{ {condition} }};");
        let set = PolicySet::from_str(&text).unwrap();
        let policy = set.policies().next().unwrap();
        policy.to_json().unwrap()["conditions"][0]["body"].clone()
    }

    /// The comparison as a `when` body, alone or under the guard a forbid needs:
    /// `if context.input has amount then <comparison> else true`.
    fn body(bound: Bound, guarded: bool) -> Value {
        if guarded {
            when_body(&format!(
                "if context.input has amount then {} else true",
                bound.cedar()
            ))
        } else {
            when_body(&bound.cedar())
        }
    }

    /// Whether every amount that satisfies `given` satisfies `required`, over the rationals.
    /// Each is bounded at one point, `a` or `b`; those points and the points half a
    /// ten-thousandth either side of them meet every interval on which either comparison
    /// changes value.
    fn implied(given: Bound, required: Bound) -> bool {
        let (a, b) = (2 * given.ten_thousandths(), 2 * required.ten_thousandths());
        [a - 1, a, a + 1, b - 1, b, b + 1]
            .into_iter()
            .all(|x| !given.holds_at_half(x) || required.holds_at_half(x))
    }

    /// What [`expr_implies`] must answer: the truth, except that two equalities are implied
    /// only when they are written alike, which is all it recognises.
    fn expected(given: Bound, required: Bound) -> bool {
        if given.op == Op::Eq && required.op == Op::Eq {
            given.kind == required.kind && given.raw == required.raw
        } else {
            implied(given, required)
        }
    }

    fn check(given: Bound, required: Bound, guarded: bool) -> Result<(), String> {
        let answer = expr_implies(&body(given, guarded), &body(required, guarded));
        let truth = implied(given, required);
        if answer && !truth {
            return Err(format!(
                "`{}` was taken to imply `{}`, which it does not",
                given.cedar(),
                required.cedar()
            ));
        }
        if answer != expected(given, required) {
            return Err(format!(
                "`{}` implies `{}`: answered {answer}, expected {}",
                given.cedar(),
                required.cedar(),
                expected(given, required)
            ));
        }
        Ok(())
    }

    #[test]
    fn the_reproducer_bounds_are_not_confused() {
        // Previous floor: a decimal cap at 10,000.0000 (100,000,000 ten-thousandths).
        // Candidate: a `Long` cap at 100,000,000, ten thousand times higher.
        let previous = Bound {
            kind: Kind::Decimal,
            op: Op::Gt,
            raw: 100_000_000,
        };
        let candidate = Bound {
            kind: Kind::Long,
            op: Op::Gt,
            raw: 100_000_000,
        };
        for guarded in [false, true] {
            assert!(
                !expr_implies(&body(previous, guarded), &body(candidate, guarded)),
                "a cap at 10,000.0000 was taken to imply a cap at 100,000,000"
            );
            // The other way round it does hold: above 100,000,000 is above 10,000.0000.
            assert!(expr_implies(
                &body(candidate, guarded),
                &body(previous, guarded)
            ));
        }
        // The same quantity in either type.
        let long_cap = Bound {
            kind: Kind::Long,
            op: Op::Gt,
            raw: 10_000,
        };
        assert!(expr_implies(&body(previous, true), &body(long_cap, true)));
        assert!(expr_implies(&body(long_cap, true), &body(previous, true)));
    }

    #[test]
    fn every_pair_of_edge_bounds_is_decided_exactly() {
        let mut bounds = Vec::new();
        for kind in KINDS {
            for op in OPS {
                for raw in EDGES {
                    let bound = Bound { kind, op, raw };
                    bounds.push((bound, body(bound, false)));
                }
            }
        }
        let mut failures = Vec::new();
        for (given, given_body) in &bounds {
            for (required, required_body) in &bounds {
                let answer = expr_implies(given_body, required_body);
                if answer != expected(*given, *required) || (answer && !implied(*given, *required))
                {
                    failures.push(format!(
                        "`{}` implies `{}`: answered {answer}",
                        given.cedar(),
                        required.cedar()
                    ));
                }
            }
        }
        assert!(
            failures.is_empty(),
            "{} of {} pairs decided wrongly, e.g. {:?}",
            failures.len(),
            bounds.len() * bounds.len(),
            &failures[..failures.len().min(8)]
        );
    }

    #[test]
    fn bounds_on_different_attributes_never_imply_each_other() {
        let given = when_body("context.input.amount > 5");
        for required in [
            "context.input.other > 5",
            "context.input.amount_usd > 5",
            "context.amount > 5",
            "context.input.other.greaterThan(decimal(\"0.0005\"))",
        ] {
            assert!(!expr_implies(&given, &when_body(required)), "{required}");
        }
    }

    /// Only `>`, `>=`, `<`, `<=` and `==` with the attribute on the left, or their `decimal`
    /// methods, are bounds. Read as `amount == 5`, a previous `amount != 5` would stand for a
    /// candidate `amount >= 5`, and an amount of 4 would go from denied to allowed.
    #[test]
    fn operators_that_are_not_bounds_are_not_read_as_bounds() {
        let not_bounds = [
            "context.input.amount != 5",
            "context.input.amount != -5",
            r#"context.input.amount != decimal("5.0")"#,
            "context.input.amount in [5]",
            "[5].contains(context.input.amount)",
            "[5, 6].containsAny([context.input.amount])",
            "5 > context.input.amount",
            r#"decimal("5.0").lessThan(context.input.amount)"#,
            "context.input.amount > context.input.other",
            "context.input.amount == context.input.other",
            r#"context.input.amount.greaterThan(context.input.other)"#,
            "context.input.amount + 1 > 5",
            "context.input.amount * 1 > 5",
            "-context.input.amount > 5",
            "!(context.input.amount > 5)",
            "context.input.amount > 5 && true",
            "context.input.amount > 5 || false",
            "if context.input.amount > 5 then true else false",
            r#"context.input.amount like "5*""#,
            "context.input has amount",
            "context.input.amount is Tatarus::Tool",
        ];
        let bounds_at_five = [
            "context.input.amount == 5",
            "context.input.amount >= 5",
            "context.input.amount <= 5",
            "context.input.amount > 4",
            "context.input.amount < 6",
            r#"context.input.amount.greaterThanOrEqual(decimal("5.0"))"#,
            r#"context.input.amount == decimal("5.0")"#,
        ];
        for condition in not_bounds {
            let body = when_body(condition);
            assert_eq!(as_numeric_bound(&body), None, "{condition}");
            for bound in bounds_at_five {
                assert!(
                    !expr_implies(&body, &when_body(bound)),
                    "`{condition}` was taken to imply `{bound}`"
                );
                assert!(
                    !expr_implies(&when_body(bound), &body),
                    "`{bound}` was taken to imply `{condition}`"
                );
            }
        }
    }

    #[test]
    fn decimal_literals_are_read_as_cedar_reads_them() {
        for (text, value) in [
            ("10000.0000", Some(100_000_000)),
            ("1.5", Some(15_000)),
            ("007.25", Some(72_500)),
            ("0.0001", Some(1)),
            ("-0.0001", Some(-1)),
            ("-0.5", Some(-5_000)),
            ("0.0", Some(0)),
            ("-0.0", Some(0)),
            ("922337203685477.5807", Some(i64::MAX)),
            ("-922337203685477.5808", Some(i64::MIN)),
            // Out of range.
            ("922337203685477.5808", None),
            ("-922337203685477.5809", None),
            ("99999999999999999999.0", None),
            // Not decimals to Cedar: a point and 1 to 4 ASCII digits after it are required,
            // and only `-` may come first.
            ("1", None),
            ("1.", None),
            (".5", None),
            ("-.5", None),
            ("+1.0", None),
            ("--1.0", None),
            ("1.00000", None),
            ("1.-5", None),
            ("1.+5", None),
            ("1.0.0", None),
            (" 1.0", None),
            ("1.0 ", None),
            ("1_000.0", None),
            ("\u{661}.\u{660}", None),
            ("", None),
            ("-", None),
            (".", None),
        ] {
            assert_eq!(parse_decimal_ten_thousandths(text), value, "{text:?}");
        }
    }

    /// Cedar's own reading of `decimal("text")`, as ten-thousandths, or `None` when Cedar
    /// refuses the literal. `candidate` is the value to confirm it against.
    fn cedar_reads(text: &str, candidate: Option<i64>) -> Result<Option<i64>, String> {
        let request = Request::new(
            EntityUid::from_str(r#"Tatarus::Agent::"a""#).unwrap(),
            EntityUid::from_str(r#"Tatarus::Action::"tools/call""#).unwrap(),
            EntityUid::from_str(r#"Tatarus::Tool::"t""#).unwrap(),
            Context::empty(),
            None,
        )
        .unwrap();
        let entities = Entities::empty();
        let Ok(alone) = Expression::from_str(&format!("decimal(\"{text}\")")) else {
            return Ok(None);
        };
        if cedar_policy::eval_expression(&request, &entities, &alone).is_err() {
            return Ok(None);
        }
        let Some(candidate) = candidate else {
            return Err(format!("Cedar reads {text:?} as a decimal"));
        };
        let same = Expression::from_str(&format!(
            "decimal(\"{text}\") == decimal(\"{}\")",
            decimal_text(candidate)
        ))
        .unwrap();
        match cedar_policy::eval_expression(&request, &entities, &same) {
            Ok(EvalResult::Bool(true)) => Ok(Some(candidate)),
            other => Err(format!("Cedar reads {text:?} otherwise: {other:?}")),
        }
    }

    fn mixed_bound() -> impl Strategy<Value = (Kind, Op)> {
        (
            prop::sample::select(KINDS.to_vec()),
            prop::sample::select(OPS.to_vec()),
        )
    }

    /// Pairs of raw literals: the same literal (the reproducer's confusion), one ten thousand
    /// times the other, neighbours, edges, small values and anything.
    fn raw_pair() -> impl Strategy<Value = (i64, i64)> {
        let scaled = -(i64::MAX / 10_000)..=(i64::MAX / 10_000);
        prop_oneof![
            any::<i64>().prop_map(|v| (v, v)),
            scaled.clone().prop_map(|v| (v, v * 10_000)),
            scaled.prop_map(|v| (v * 10_000, v)),
            (any::<i64>(), -3_i64..=3).prop_map(|(v, d)| (v, v.saturating_add(d))),
            (
                prop::sample::select(EDGES.to_vec()),
                prop::sample::select(EDGES.to_vec())
            ),
            (prop::sample::select(EDGES.to_vec()), -3_i64..=3)
                .prop_map(|(v, d)| (v, v.saturating_add(d))),
            (-30_000_i64..=30_000, -30_000_i64..=30_000),
            (any::<i64>(), any::<i64>()),
        ]
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(2048))]

        /// Over mixed `Long` and decimal bounds and every operator, `expr_implies` answers
        /// "implied" only when every amount satisfying the first bound satisfies the second,
        /// and answers it whenever that is so, but for equalities written differently.
        #[test]
        fn prop_numeric_implication_is_exact(
            (given_kind, given_op) in mixed_bound(),
            (required_kind, required_op) in mixed_bound(),
            (given_raw, required_raw) in raw_pair(),
            swap in any::<bool>(),
            guarded in any::<bool>(),
        ) {
            let (given_raw, required_raw) =
                if swap { (required_raw, given_raw) } else { (given_raw, required_raw) };
            let given = Bound { kind: given_kind, op: given_op, raw: given_raw };
            let required = Bound { kind: required_kind, op: required_op, raw: required_raw };
            if let Err(failure) = check(given, required, guarded) {
                prop_assert!(false, "{}", failure);
            }
        }

        /// `parse_decimal_ten_thousandths` reads a decimal literal exactly as Cedar does, and
        /// refuses every literal Cedar refuses.
        #[test]
        fn prop_decimal_literals_match_cedar(
            text in prop_oneof![
                "-?[0-9]{0,16}(\\.[0-9]{0,6})?",
                "-?9223372036854775[0-9]{0,4}\\.[0-9]{1,4}",
                "-?92233720368547[0-9]\\.[0-9]{4}",
                "[-+.0-9 ]{0,8}",
            ],
        ) {
            let ours = parse_decimal_ten_thousandths(&text);
            match cedar_reads(&text, ours) {
                Ok(cedar) => prop_assert_eq!(ours, cedar, "{:?}", text),
                Err(failure) => prop_assert!(false, "{}", failure),
            }
        }
    }
}

/// T-016: the attribute paths floor rules read, how a schema declares them, and which changes
/// of declaration [`floor_attribute_redeclarations`] reports.
#[cfg(test)]
mod redeclaration_tests {
    use std::str::FromStr;

    use tatarus_policy::BASE_SCHEMA;

    use super::*;

    /// The base schema with this `input` record.
    fn schema(input: &str) -> PolicySchema {
        PolicySchema::parse(&BASE_SCHEMA.replace("input: {},", &format!("input: {input},")))
            .unwrap()
    }

    /// The one policy in `text`, with its JSON form.
    fn policy(text: &str) -> (Policy, Value) {
        let set = PolicySet::from_str(text).unwrap();
        let policy = set.policies().next().unwrap().clone();
        let json = policy.to_json().unwrap();
        (policy, json)
    }

    /// The JSON form of `forbid (principal, action, resource) when { condition };`.
    fn when_json(condition: &str) -> Value {
        policy(&format!(
            "forbid (principal, action, resource) when {{ {condition} }};"
        ))
        .1
    }

    /// The paths `when { condition }` reads, as Cedar writes them, each with how.
    fn paths(condition: &str) -> Vec<(String, ReadKind)> {
        attribute_paths_read(&when_json(condition))
            .iter()
            .map(|(path, kind)| (display_attribute_path(path), *kind))
            .collect()
    }

    fn path(text: &str) -> AttributePath {
        text.split('.').map(str::to_owned).collect()
    }

    #[test]
    fn a_rule_reads_whole_paths_and_the_attributes_it_tests() {
        let (presence, value) = (ReadKind::Presence, ReadKind::Value);
        let read = |path: &str, kind: ReadKind| (path.to_owned(), kind);
        assert_eq!(
            paths(r#"context.input.amount_usd.greaterThan(decimal("1.0"))"#),
            [read("context.input.amount_usd", value)]
        );
        // A `has` test reads whether the attribute it names is there.
        assert_eq!(
            paths("context.input has payee.country"),
            [read("context.input.payee.country", presence)]
        );
        assert_eq!(
            paths("!(context.input has payee)"),
            [read("context.input.payee", presence)]
        );
        // A path that is tested and read is read as a value.
        assert_eq!(
            paths("if context.input has a then context.input.a > 1 else true"),
            [read("context.input.a", value)]
        );
        // A guard on a record and a read below it are two paths, read two ways; a read of the
        // record itself reads it as a value.
        assert_eq!(
            paths(
                r#"if context.input has payee then context.input.payee.country == "KP" else true"#
            ),
            [
                read("context.input.payee", presence),
                read("context.input.payee.country", value)
            ]
        );
        assert_eq!(
            paths(
                r#"if context.input has payee then context.input.payee == {country: "KP"} else true"#
            ),
            [read("context.input.payee", value)]
        );
        // An entity reference is not an attribute.
        assert_eq!(
            paths(r#"principal.trust_tier > 1 && principal in Tatarus::Agent::"x""#),
            [read("principal.trust_tier", value)]
        );
        // A record read as a value is read whole.
        assert_eq!(paths("context.input == {}"), [read("context.input", value)]);
        assert_eq!(
            paths(r#"context.input["unit price"] > 1"#),
            [read(r#"context.input["unit price"]"#, value)]
        );
        // A `has` on something that is not a path reads every path inside it, whole.
        assert_eq!(
            paths("(if principal.trust_tier > 1 then context.input else context.arg_zones) has a"),
            [
                read("context.arg_zones", value),
                read("context.input", value),
                read("principal.trust_tier", value)
            ]
        );
        // `unless` conditions are read like `when` conditions.
        let (_, unless) = policy(
            "forbid (principal, action, resource) when { context.tree.untrusted_content } unless { context.input has a };",
        );
        assert_eq!(
            attribute_paths_read(&unless),
            PathReads::from([
                (path("context.input.a"), presence),
                (path("context.tree.untrusted_content"), value)
            ])
        );
    }

    #[test]
    fn declarations_follow_records_common_types_and_the_entity_shapes() {
        let declarations = SchemaDeclarations::of(&schema(
            "{ amount_usd?: decimal, payee: { country: String } }",
        ))
        .unwrap();
        let declared = |text: &str| {
            declarations
                .declared(ACTION_TOOLS_CALL, &path(text))
                .unwrap()
        };
        let named = |name: &str| json!({ "Named": name });
        let declaration = |required: &[bool], ty: Value| {
            Some(PathDeclaration {
                required: required.to_vec(),
                ty,
            })
        };
        assert_eq!(
            declared("context.input.amount_usd"),
            declaration(&[true, false], named("decimal"))
        );
        assert_eq!(
            declared("context.input.payee.country"),
            declaration(&[true, true, true], named("String"))
        );
        // Through the common type `Tree`.
        assert_eq!(
            declared("context.tree.untrusted_content"),
            declaration(&[true, true], named("Bool"))
        );
        assert_eq!(
            declared("principal.trust_tier"),
            declaration(&[true], named("Long"))
        );
        assert_eq!(
            declared("resource.classes"),
            declaration(&[true], json!({ "Set": named("String") }))
        );
        for undeclared in [
            "context.input.missing",
            "context.input.amount_usd.cents",
            "action.anything",
        ] {
            assert_eq!(declared(undeclared), None, "{undeclared}");
        }
    }

    #[test]
    fn what_counts_as_a_redeclaration() {
        let declaration = |required: &[bool], name: &str| {
            Some(PathDeclaration {
                required: required.to_vec(),
                ty: json!({ "Named": name }),
            })
        };
        let retyped = Some(AttributeRedeclaration::Retyped {
            previous: "decimal".to_owned(),
            candidate: "Long".to_owned(),
        });
        let made_optional = Some(AttributeRedeclaration::MadeOptional);
        let removed = Some(AttributeRedeclaration::Removed);
        let declared = Some(AttributeRedeclaration::Declared);
        // (previous, candidate, what a value read sees, what a `has` test sees)
        let cases = [
            // A `has` test does not depend on the type.
            (
                declaration(&[true, true], "decimal"),
                declaration(&[true, true], "Long"),
                retyped.clone(),
                None,
            ),
            // A retype is reported before a change of optionality.
            (
                declaration(&[true, true], "decimal"),
                declaration(&[true, false], "Long"),
                retyped,
                made_optional.clone(),
            ),
            (
                declaration(&[true, true], "decimal"),
                declaration(&[true, false], "decimal"),
                made_optional.clone(),
                made_optional.clone(),
            ),
            (
                declaration(&[true, true], "decimal"),
                declaration(&[false, true], "decimal"),
                made_optional.clone(),
                made_optional,
            ),
            // Optional to required only adds requests that are refused before any rule runs.
            (
                declaration(&[true, false], "decimal"),
                declaration(&[true, true], "decimal"),
                None,
                None,
            ),
            (
                declaration(&[true, false], "decimal"),
                declaration(&[true, false], "decimal"),
                None,
                None,
            ),
            (
                declaration(&[true, false], "decimal"),
                None,
                removed.clone(),
                removed,
            ),
            (
                None,
                declaration(&[true, false], "decimal"),
                declared.clone(),
                declared,
            ),
            (None, None, None, None),
        ];
        for (previous, candidate, value, presence) in cases {
            let label = format!("{previous:?} -> {candidate:?}");
            assert_eq!(
                redeclaration(previous.as_ref(), candidate.as_ref(), ReadKind::Value),
                value,
                "value read, {label}"
            );
            assert_eq!(
                redeclaration(previous.as_ref(), candidate.as_ref(), ReadKind::Presence),
                presence,
                "`has` test, {label}"
            );
        }
    }

    /// A change of type alone concerns the rules that read the value, not those that only test
    /// whether the attribute is there; any other change concerns both.
    #[test]
    fn a_change_of_type_alone_concerns_only_the_rules_that_read_the_value() {
        let guard = r#"@id("guard") forbid (principal, action, resource) when { if context.input has payee then context.input.payee.country == "KP" else true };"#;
        let whole = r#"@id("whole") forbid (principal, action, resource) when { if context.input has payee then context.input.payee == {country: "KP"} else true };"#;
        let floor = format!("{guard}\n{whole}");
        let previous = schema("{ payee?: { country: String } }");
        let exceptions = |ids: &[&str]| -> BTreeSet<RuleId> {
            ids.iter().map(|id| RuleId::parse(id).unwrap()).collect()
        };

        // A field no rule reads is added to `payee`: its type changes, its presence does not.
        let wider = schema("{ payee?: { country: String, city?: String } }");
        let redeclared = floor_attribute_redeclarations(&floor, &previous, guard, &wider).unwrap();
        let [payee] = redeclared.as_slice() else {
            panic!("{} paths redeclared", redeclared.len());
        };
        assert_eq!(display_attribute_path(&payee.path), "context.input.payee");
        assert!(matches!(
            payee.value_change,
            ("tools/call", AttributeRedeclaration::Retyped { .. })
        ));
        assert_eq!(payee.presence_change, None);
        assert_eq!(payee.least_kind_seeing_it(), ReadKind::Value);
        assert_eq!(
            payee.previous_readers,
            BTreeMap::from([
                (
                    RuleId::parse("platform::guard").unwrap(),
                    ReadKind::Presence
                ),
                (RuleId::parse("platform::whole").unwrap(), ReadKind::Value),
            ])
        );
        match refuse_unlicensed_redeclarations(&floor, &previous, guard, &wider, &exceptions(&[])) {
            Err(ProofError::FloorAttributeRedeclared { rule, change, .. }) => {
                assert_eq!(rule.as_str(), "platform::whole");
                assert!(matches!(change, AttributeRedeclaration::Retyped { .. }));
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            refuse_unlicensed_redeclarations(
                &floor,
                &previous,
                guard,
                &wider,
                &exceptions(&["platform::whole"])
            )
            .unwrap(),
            Redeclarations::from([(path("context.input.payee"), ReadKind::Value)])
        );

        // Where `payee` was required, making it optional concerns the `has` test as much as the
        // value read; the other way round concerns neither.
        let required = schema("{ payee: { country: String } }");
        match refuse_unlicensed_redeclarations(
            &floor,
            &required,
            guard,
            &previous,
            &exceptions(&["platform::whole"]),
        ) {
            Err(ProofError::FloorAttributeRedeclared { rule, change, .. }) => {
                assert_eq!(rule.as_str(), "platform::guard");
                assert_eq!(change, AttributeRedeclaration::MadeOptional);
            }
            other => panic!("{other:?}"),
        }
        // Both paths change for a `has` test too, so a candidate rule that only tests `payee`
        // is not compared either.
        assert_eq!(
            refuse_unlicensed_redeclarations(
                &floor,
                &required,
                guard,
                &previous,
                &exceptions(&["platform::guard", "platform::whole"]),
            )
            .unwrap(),
            Redeclarations::from([
                (path("context.input.payee"), ReadKind::Presence),
                (path("context.input.payee.country"), ReadKind::Presence),
            ])
        );
        assert!(
            refuse_unlicensed_redeclarations(&floor, &previous, guard, &required, &exceptions(&[]))
                .unwrap()
                .is_empty()
        );
    }

    /// A rule that reads a redeclared path, in a way that sees its change, is never compared,
    /// not even with itself.
    #[test]
    fn a_rule_that_reads_a_redeclared_path_is_never_compared() {
        let (cap, cap_json) = policy(
            r#"@id("cap") forbid (principal, action, resource) when { if context.input has amount_usd then context.input.amount_usd > 5 else true };"#,
        );
        assert!(policy_subsumes(&cap, &cap_json, &cap, &cap_json, false));
        assert!(floor_rule_at_least_as_strong(
            &cap, &cap_json, &cap, &cap_json, false
        ));
        for least in [ReadKind::Presence, ReadKind::Value] {
            let redeclared = Redeclarations::from([(path("context.input.amount_usd"), least)]);
            let reads_redeclared = reads_redeclared_path(&cap_json, &redeclared);
            assert!(reads_redeclared, "{least:?}");
            assert!(!policy_subsumes(
                &cap,
                &cap_json,
                &cap,
                &cap_json,
                reads_redeclared
            ));
            assert!(!floor_rule_at_least_as_strong(
                &cap,
                &cap_json,
                &cap,
                &cap_json,
                reads_redeclared
            ));
        }
        // A `has` test does not see a change of type alone.
        let guard = when_json("!(context.input has amount_usd)");
        let amount = |least| Redeclarations::from([(path("context.input.amount_usd"), least)]);
        assert!(!reads_redeclared_path(&guard, &amount(ReadKind::Value)));
        assert!(reads_redeclared_path(&guard, &amount(ReadKind::Presence)));
        // Other paths, and none, are not read.
        let other = Redeclarations::from([(path("context.input.other"), ReadKind::Presence)]);
        assert!(!reads_redeclared_path(&cap_json, &other));
        assert!(!reads_redeclared_path(&cap_json, &Redeclarations::new()));
    }

    /// A path that no previous floor rule reads needs no exception (T-016), and it is still
    /// redeclared, so the floor comparison does not compare a candidate rule that reads it.
    #[test]
    fn a_path_only_candidate_rules_read_is_licensed_and_still_redeclared() {
        let untrusted = r#"@id("untrusted") forbid (principal, action, resource) when { context.tree.untrusted_content };"#;
        let decimal_cap = r#"@id("cap") forbid (principal, action, resource) when { if context.input has amount then context.input.amount.greaterThan(decimal("5.0")) else true };"#;
        let long_cap = r#"@id("cap") forbid (principal, action, resource) when { if context.input has amount then context.input.amount > 5 else true };"#;
        let (decimal, long) = (schema("{ amount?: decimal }"), schema("{ amount?: Long }"));
        let candidate = format!("{untrusted}\n{long_cap}");
        assert_eq!(
            refuse_unlicensed_redeclarations(
                untrusted,
                &decimal,
                &candidate,
                &long,
                &BTreeSet::new()
            )
            .unwrap(),
            Redeclarations::from([(path("context.input.amount"), ReadKind::Value)])
        );
        // Read by a previous rule, the same change needs that rule excepted.
        let previous = format!("{untrusted}\n{decimal_cap}");
        match refuse_unlicensed_redeclarations(
            &previous,
            &decimal,
            &candidate,
            &long,
            &BTreeSet::new(),
        ) {
            Err(ProofError::FloorAttributeRedeclared { rule, .. }) => {
                assert_eq!(rule.as_str(), "platform::cap");
            }
            other => panic!("{other:?}"),
        }
    }

    /// The construct `when { condition }` is held for, if any.
    fn fallible(condition: &str) -> Option<FallibleConstruct> {
        first_fallible_construct(&when_json(condition))
    }

    /// The construct a policy whose one condition is the JSON expression `body` is held for.
    fn fallible_json(body: Value) -> Option<FallibleConstruct> {
        first_fallible_construct(&json!({ "conditions": [{ "kind": "when", "body": body }] }))
    }

    fn named(entity: &str) -> Option<FallibleConstruct> {
        Some(FallibleConstruct::NamedEntityAttribute {
            entity: entity.to_owned(),
        })
    }

    fn datetime(function: &str) -> Option<FallibleConstruct> {
        Some(FallibleConstruct::DatetimeOrDuration {
            function: function.to_owned(),
        })
    }

    fn unknown(name: &str) -> Option<FallibleConstruct> {
        Some(FallibleConstruct::Unrecognised {
            name: name.to_owned(),
        })
    }

    #[test]
    fn rules_whose_long_arithmetic_can_overflow_are_found() {
        for (condition, can_overflow) in [
            ("context.input.qty * 10000 > 100000000", true),
            ("context.input.qty + 1 > 5", true),
            ("context.input.qty - 1 > 5", true),
            ("5 - context.input.qty > 5", true),
            ("-context.input.qty > 5", true),
            ("context.input.qty * context.input.qty > 5", true),
            ("principal.trust_tier + 1 > 5", true),
            (
                "if context.input has qty then context.input.qty * 2 > 5 else true",
                true,
            ),
            ("[context.input.qty + 1].contains(5)", true),
            // An operand that is itself arithmetic is not taken for a literal.
            ("(1 + 2) * 3 > 0", true),
            // Literals alone are worked out here.
            ("1 + 2 > 0", false),
            ("3037000499 * 3037000499 > 0", false),
            ("3037000500 * 3037000500 > 0", true),
            ("9223372036854775807 + 1 > 0", true),
            ("-9223372036854775808 - 1 < 0", true),
            ("-9223372036854775807 - 1 < 0", false),
            ("-(5) < 0", false),
            ("-(-9223372036854775808) > 0", true),
            // No arithmetic.
            ("context.input.qty > 5", false),
            ("context.input.qty == -5", false),
            ("context.tree.untrusted_content", false),
            (
                r#"context.input.amount_usd.greaterThan(decimal("-1.0"))"#,
                false,
            ),
            // Record attributes named like operators.
            (r#"{"+": 1} == {"neg": 2}"#, false),
            (r#"{"+": 1, "neg": 2} == {"*": 3}"#, false),
        ] {
            assert_eq!(
                fallible(condition),
                can_overflow.then_some(FallibleConstruct::LongArithmetic),
                "{condition}"
            );
        }
        let (_, unless) = policy(
            "forbid (principal, action, resource) when { context.tree.untrusted_content } unless { context.input.qty * 2 <= 5 };",
        );
        assert_eq!(
            first_fallible_construct(&unless),
            Some(FallibleConstruct::LongArithmetic)
        );
    }

    #[test]
    fn the_constructs_on_the_list_do_not_hold_a_rule() {
        for condition in [
            "context.tree.untrusted_content",
            "principal.trust_tier < 3 && resource.high_impact || !context.boundary",
            "context.hops_left >= 1 && context.hops_left <= 4 && context.hops_left != 2",
            r#"if context.input has qty then context.input.qty > 5 else principal.namespace == "finance""#,
            "context.input has payee.country",
            "!(context.input has qty)",
            // An entity the rule names may be compared, tested and looked through: none of these
            // reads it.
            r#"principal == Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/reference""#,
            r#"principal in Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/reference""#,
            r#"principal in [Tatarus::Agent::"a", Tatarus::Agent::"b"]"#,
            r#"Tatarus::Agent::"a" has trust_tier"#,
            r#"Tatarus::Agent::"a".hasTag("tier")"#,
            r#"principal.hasTag("tier")"#,
            "principal is Tatarus::Agent",
            r#"principal is Tatarus::Agent in Tatarus::Agent::"a""#,
            r#"resource.classes.contains("financial_transaction")"#,
            r#"resource.classes.containsAll(["a", "b"]) || resource.classes.containsAny(["c"])"#,
            "resource.classes.isEmpty()",
            r#"principal.namespace like "fin*""#,
            r#"context.approved_rules.contains("platform::refunds")"#,
            "{a: context.hops_left, b: [1, 2]} == {a: 1, b: [2, 1]}",
            r#"context.input.amount_usd.greaterThan(decimal("500.0000"))"#,
            r#"context.input.amount_usd.greaterThanOrEqual(decimal("500.0000"))"#,
            r#"context.input.amount_usd.lessThan(decimal("500.0000"))"#,
            r#"context.input.amount_usd.lessThanOrEqual(decimal("500.0000"))"#,
            r#"context.input.amount_usd == decimal("500.0000")"#,
            r#"ip("10.0.0.1").isIpv4() && ip("::1").isIpv6() && ip("127.0.0.1").isLoopback()"#,
            r#"ip("224.0.0.1").isMulticast() && ip("10.0.0.1").isInRange(ip("10.0.0.0/8"))"#,
            "1 + 2 > 0",
        ] {
            assert_eq!(fallible(condition), None, "{condition}");
        }
    }

    #[test]
    fn every_other_construct_holds_the_rule() {
        let reference = r#"Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/reference""#;
        for (condition, construct) in [
            (
                format!("principal.trust_tier < {reference}.trust_tier"),
                named(reference),
            ),
            (
                r#"Tatarus::Tool::"payments-mcp/void_refund".high_impact"#.to_owned(),
                named(r#"Tatarus::Tool::"payments-mcp/void_refund""#),
            ),
            // However deep the reads go.
            (
                r#"Tatarus::Agent::"a".team.lead.trust_tier > 1"#.to_owned(),
                named(r#"Tatarus::Agent::"a""#),
            ),
            // A value the walk does not follow.
            (
                format!(
                    "(if context.tree.sensitive_data then {reference} else principal).trust_tier > 3"
                ),
                Some(FallibleConstruct::ComputedValueAttribute),
            ),
            (
                "{a: 1}.a == 1".to_owned(),
                Some(FallibleConstruct::ComputedValueAttribute),
            ),
            (
                r#"principal.getTag("tier") == "gold""#.to_owned(),
                Some(FallibleConstruct::GetTag),
            ),
            (
                r#"datetime("2024-01-01") < datetime("2025-01-01")"#.to_owned(),
                datetime("datetime"),
            ),
            (
                r#"duration("1h") < duration("2h")"#.to_owned(),
                datetime("duration"),
            ),
            // A method is met before its operands.
            (
                r#"datetime("2024-01-01").offset(duration("9223372036854775807ms")) > datetime("2024-01-01")"#
                    .to_owned(),
                datetime("offset"),
            ),
            (
                r#"datetime("2025-01-01").durationSince(datetime("2024-01-01")) > duration("1d")"#
                    .to_owned(),
                datetime("durationSince"),
            ),
            (
                r#"datetime("2024-01-01").toDate() == datetime("2024-01-01")"#.to_owned(),
                datetime("toDate"),
            ),
            (
                r#"datetime("2024-01-01").toTime() == duration("0ms")"#.to_owned(),
                datetime("toTime"),
            ),
            (
                r#"duration("1d").toDays() + duration("1h").toHours() > 0"#.to_owned(),
                Some(FallibleConstruct::LongArithmetic),
            ),
            (
                r#"duration("1d").toDays() > 0"#.to_owned(),
                datetime("toDays"),
            ),
            (
                r#"duration("1d").toHours() > 0"#.to_owned(),
                datetime("toHours"),
            ),
            (
                r#"duration("1d").toMinutes() > 0"#.to_owned(),
                datetime("toMinutes"),
            ),
            (
                r#"duration("1d").toSeconds() > 0"#.to_owned(),
                datetime("toSeconds"),
            ),
            (
                r#"duration("1d").toMilliseconds() > 0"#.to_owned(),
                datetime("toMilliseconds"),
            ),
            (
                "decimal(principal.namespace).lessThan(decimal(\"1.0\"))".to_owned(),
                Some(FallibleConstruct::NonLiteralConstructorArgument {
                    function: "decimal".to_owned(),
                }),
            ),
            (
                "ip(principal.namespace).isLoopback()".to_owned(),
                Some(FallibleConstruct::NonLiteralConstructorArgument {
                    function: "ip".to_owned(),
                }),
            ),
            (
                "context.hops_left * 2 > 4".to_owned(),
                Some(FallibleConstruct::LongArithmetic),
            ),
        ] {
            assert_eq!(fallible(&condition), construct, "{condition}");
        }
    }

    #[test]
    fn a_held_construct_is_found_in_every_operand_of_a_listed_one() {
        // `$` reads an attribute of a named entity. Placed in each operand of each construct on
        // the list, it holds the rule.
        let e = r#"Tatarus::Agent::"a".x"#;
        for template in [
            "!$",
            "$.isEmpty()",
            "$ == 1",
            "1 == $",
            "$ != 1",
            "1 != $",
            "$ < 1",
            "1 < $",
            "$ <= 1",
            "1 <= $",
            "$ > 1",
            "1 > $",
            "$ >= 1",
            "1 >= $",
            "$ && true",
            "true && $",
            "$ || false",
            "false || $",
            "$ in principal",
            "principal in $",
            "$.contains(1)",
            "[1].contains($)",
            "$.containsAll([1])",
            "[1].containsAll($)",
            "$.containsAny([1])",
            "[1].containsAny($)",
            "$.hasTag(\"t\")",
            "principal.hasTag($)",
            "$ has y",
            "$ has y.z",
            "$ like \"a*\"",
            "$ is Tatarus::Agent",
            "principal is Tatarus::Agent in $",
            "if $ then true else false",
            "if true then $ else false",
            "if true then false else $",
            "[$].contains(1)",
            "{a: $} == {a: 1}",
            "$.lessThan(decimal(\"1.0\"))",
            "decimal(\"1.0\").lessThan($)",
            "$.lessThanOrEqual(decimal(\"1.0\"))",
            "$.greaterThan(decimal(\"1.0\"))",
            "decimal(\"1.0\").greaterThanOrEqual($)",
            "$.isIpv4()",
            "$.isIpv6()",
            "$.isLoopback()",
            "$.isMulticast()",
            "ip(\"10.0.0.1\").isInRange($)",
        ] {
            let condition = template.replace('$', &format!("({e})"));
            assert_eq!(
                fallible(&condition),
                named(r#"Tatarus::Agent::"a""#),
                "{condition}"
            );
        }
    }

    #[test]
    fn the_construct_reported_is_the_first_in_reading_order() {
        let entity = r#"Tatarus::Agent::"a".namespace"#;
        let tag = r#"principal.getTag("t")"#;
        assert_eq!(
            fallible(&format!("{tag} == {entity}")),
            Some(FallibleConstruct::GetTag)
        );
        assert_eq!(
            fallible(&format!("{entity} == {tag}")),
            named(r#"Tatarus::Agent::"a""#)
        );
        assert_eq!(
            fallible(&format!(
                "if context.boundary then {tag} == \"x\" else {entity} == \"y\""
            )),
            Some(FallibleConstruct::GetTag)
        );
        let (_, json) = policy(&format!(
            "forbid (principal, action, resource) when {{ {entity} == \"y\" }} unless {{ {tag} == \"x\" }};"
        ));
        assert_eq!(
            first_fallible_construct(&json),
            named(r#"Tatarus::Agent::"a""#)
        );
        let (_, json) = policy(&format!(
            "forbid (principal, action, resource) unless {{ {tag} == \"x\" }} when {{ {entity} == \"y\" }};"
        ));
        assert_eq!(
            first_fallible_construct(&json),
            Some(FallibleConstruct::GetTag)
        );
    }

    #[test]
    fn forms_that_cedar_text_does_not_write_are_held() {
        let one = json!({ "Value": 1 });
        // An extension function the list does not name, and the one partial evaluation uses.
        assert_eq!(
            fallible_json(json!({ "toUpper": [{ "Value": "a" }] })),
            unknown("toUpper")
        );
        assert_eq!(
            fallible_json(json!({ "unknown": [{ "Value": "a" }] })),
            unknown("unknown")
        );
        assert_eq!(
            fallible_json(json!({ "==": { "left": { "Slot": "?principal" }, "right": one } })),
            unknown("Slot")
        );
        // An extension value written as a literal, alone or inside a set.
        let extension = json!({ "__extn": { "fn": "decimal", "arg": "1.0" } });
        assert_eq!(
            fallible_json(json!({ "==": { "left": { "Value": extension }, "right": one } })),
            unknown("__extn")
        );
        assert_eq!(
            fallible_json(json!({ "Value": [1, [extension]] })),
            unknown("__extn")
        );
        // A node with an operand missing, or with two keys, and an error node. An arithmetic node
        // the check cannot read is held as arithmetic.
        assert_eq!(fallible_json(json!({ "!": {} })), unknown("!"));
        for arithmetic in [
            json!({ "+": { "left": one } }),
            json!({ "-": { "right": one } }),
            json!({ "*": [one, one] }),
            json!({ "neg": {} }),
            json!({ "neg": { "left": one } }),
        ] {
            assert_eq!(
                fallible_json(arithmetic.clone()),
                Some(FallibleConstruct::LongArithmetic),
                "{arithmetic}"
            );
        }
        assert_eq!(
            fallible_json(json!({ "==": { "left": one } })),
            unknown("==")
        );
        assert_eq!(
            fallible_json(json!({ "Set": { "a": one } })),
            unknown("Set")
        );
        assert_eq!(
            fallible_json(json!({ "isInRange": { "a": one } })),
            unknown("isInRange")
        );
        assert_eq!(
            fallible_json(json!({ "decimal": [{ "Value": "1.0" }, { "Value": "2.0" }] })),
            Some(FallibleConstruct::NonLiteralConstructorArgument {
                function: "decimal".to_owned()
            })
        );
        assert!(matches!(
            fallible_json(json!({ "Var": "context", "Value": true })),
            Some(FallibleConstruct::Unrecognised { .. })
        ));
        assert_eq!(fallible_json(json!({ "Error": "x" })), unknown("Error"));
        // A long or odd name is written shortened and escaped.
        let long = "x".repeat(500);
        let mut call = Map::new();
        call.insert(long, json!([]));
        let Some(FallibleConstruct::Unrecognised { name }) = fallible_json(Value::Object(call))
        else {
            panic!("an unknown function is held");
        };
        assert_eq!(name.chars().count(), MAX_RENDERED_TYPE_CHARS + 3);
        assert!(name.ends_with("..."));
        assert_eq!(fallible_json(json!({ "a\n\"b": [] })), unknown("a\\n\\\"b"));
    }

    #[test]
    fn the_rule_forms_the_rule_compiler_writes_are_not_held() {
        let compiled = tatarus_policy::compile_rules(
            &BundleOwner::Platform,
            r#"[
                {"id": "a", "effect": "forbid", "action_class": "financial_transaction",
                 "match": {"tool": "issue_refund", "backend": "erp"},
                 "when": {"arguments.amount_usd": {"gt": 500}, "arguments.fee": {"gte": 1.5},
                          "arguments.qty": {"lt": 3}, "arguments.rate": {"lte": 0.25},
                          "arguments.total": {"eq": 7}, "arguments.note": {"eq": "x"},
                          "arguments.dry_run": {"eq": true}, "tree.untrusted_content": {"eq": true}}},
                {"id": "b", "effect": "require_approval", "action_class": "financial_transaction",
                 "when": {"arguments.amount_usd": {"gt": 500}},
                 "approvers": {"group": "finance-leads", "rota": "finance-oncall"}}
            ]"#,
        )
        .unwrap();
        let set = PolicySet::from_str(&compiled).unwrap();
        assert_eq!(set.policies().count(), 2);
        for policy in set.policies() {
            assert_eq!(
                first_fallible_construct(&policy.to_json().unwrap()),
                None,
                "{policy}"
            );
        }
    }

    #[test]
    fn no_attribute_along_a_path_from_a_variable_is_an_entity() {
        // The list reads an attribute along a path from a variable as free of errors because the
        // request's principal and resource are in its entities, the context is a record, and no
        // attribute on such a path is an entity whose own attributes a further step would read
        // from an entity the request may not have. Pinned for the base schema and for arguments
        // of every type `PolicySchema` accepts, in both actions.
        for schema in [
            schema("{}"),
            schema(
                "{ a?: Long, b?: String, c?: Bool, d?: decimal, e?: Set<{ f?: decimal }>, g?: { h?: Set<Long> } }",
            ),
        ] {
            let declarations = SchemaDeclarations::of(&schema).unwrap();
            for action in [ACTION_TOOLS_CALL, ACTION_TOOLS_LIST] {
                for root in ["principal", "resource", "context"] {
                    let declared = declarations
                        .declared(action, &[root.to_owned()])
                        .unwrap()
                        .unwrap();
                    let mut pending = vec![&declared.ty];
                    while let Some(ty) = pending.pop() {
                        if let Some(name) = ty.get("Named").and_then(Value::as_str) {
                            assert!(
                                ["Long", "String", "Bool", "decimal"].contains(&name),
                                "{action} {root}: {name}"
                            );
                        }
                        pending.extend(ty.get("Set"));
                        if let Some(attributes) = ty.get("Record").and_then(Value::as_object) {
                            pending.extend(attributes.values().filter_map(|a| a.get("type")));
                        }
                    }
                }
            }
        }
        // And a schema that declares one is refused.
        for input in [
            "{ who?: Agent }",
            "{ who?: Tatarus::Tool }",
            "{ who?: Set<Agent> }",
            "{ r?: { who?: Agent } }",
        ] {
            assert!(
                matches!(
                    PolicySchema::parse(
                        &BASE_SCHEMA.replace("input: {},", &format!("input: {input},"))
                    ),
                    Err(tatarus_policy::SchemaError::ExceedsBase(_))
                ),
                "{input}"
            );
        }
        let with_owner = BASE_SCHEMA.replace(
            "    agentic: Bool,",
            "    agentic: Bool,\n    owner: Agent,",
        );
        assert_ne!(with_owner, BASE_SCHEMA);
        assert!(PolicySchema::parse(&with_owner).is_err());
    }

    #[test]
    fn one_type_written_in_any_json_form_compares_alike() {
        let declarations = SchemaDeclarations {
            namespace: json!({
                "commonTypes": {
                    "Amount": { "type": "Extension", "name": "decimal" },
                    "Loop": { "type": "Loop" },
                },
            }),
        };
        let canonical = |ty: Value| declarations.canonical(&ty, 0);
        let same = |a: Value, b: Value| canonical(a).unwrap() == canonical(b).unwrap();
        assert!(same(
            json!({ "type": "EntityOrCommon", "name": "decimal" }),
            json!({ "type": "Amount" })
        ));
        assert!(same(
            json!({ "type": "Boolean" }),
            json!({ "type": "EntityOrCommon", "name": "Bool" })
        ));
        assert!(same(
            json!({ "type": "Long" }),
            json!({ "type": "EntityOrCommon", "name": "__cedar::Long" })
        ));
        assert!(!same(
            json!({ "type": "Long" }),
            json!({ "type": "EntityOrCommon", "name": "decimal" })
        ));
        // Annotations do not count; a required flag and an open record do.
        let record = |attribute: Value, open: bool| json!({ "type": "Record", "attributes": { "a": attribute }, "additionalAttributes": open });
        assert!(same(
            record(
                json!({ "type": "Long", "annotations": { "doc": "cap" } }),
                false
            ),
            record(json!({ "type": "Long" }), false)
        ));
        assert!(!same(
            record(json!({ "type": "Long", "required": false }), false),
            record(json!({ "type": "Long" }), false)
        ));
        assert!(!same(
            record(json!({ "type": "Long" }), true),
            record(json!({ "type": "Long" }), false)
        ));
        // A common type that never resolves, and a form that is no type, are refused.
        assert!(canonical(json!({ "type": "Loop" })).is_err());
        assert!(canonical(json!({ "type": "Unknown" })).is_err());
    }

    #[test]
    fn types_and_paths_are_written_for_people() {
        let declarations = SchemaDeclarations::of(&schema(
            "{ amount_usd?: decimal, tags: Set<String>, payee: { country: String } }",
        ))
        .unwrap();
        let input = declarations
            .declared(ACTION_TOOLS_CALL, &path("context.input"))
            .unwrap()
            .unwrap();
        assert_eq!(
            render_declared_type(&input.ty),
            "{ amount_usd?: decimal, payee: { country: String }, tags: Set<String> }"
        );
        let wide = json!({ "Record": (0..40)
            .map(|i| (format!("argument_{i}"), json!({ "required": true, "type": { "Named": "Long" } })))
            .collect::<Map<String, Value>>() });
        let rendered = render_declared_type(&wide);
        assert!(rendered.ends_with("..."), "{rendered}");
        assert!(rendered.chars().count() <= MAX_RENDERED_TYPE_CHARS + 3);
        assert_eq!(
            display_attribute_path(&path("context.input.amount_usd")),
            "context.input.amount_usd"
        );
        assert_eq!(
            display_attribute_path(&[
                "context".to_owned(),
                "input".to_owned(),
                "unit \"price\"".to_owned(),
            ]),
            r#"context.input["unit \"price\""]"#
        );
    }
}
