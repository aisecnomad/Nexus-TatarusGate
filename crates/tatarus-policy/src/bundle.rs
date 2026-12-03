//! Policy bundles: the platform floor plus one team's policy, as the Engine
//! loads them (spec: *Authorization and policy*; PAP "Engine verifies
//! signatures, refuses rollback, keeps last good, reports version").
//!
//! Signature verification of the bundle (two distinct signers for platform
//! bundles) happens before [`PolicyBundle::load`] and is not in this crate.

use std::collections::{BTreeSet, HashMap};
use std::str::FromStr;

use cedar_policy::{Effect, Policy, PolicyId, PolicySet};

use crate::decision::{ApproverSpec, RuleId};
use crate::lint::{self, LintError, LintWarning};

/// The only annotation-semantics version this Engine implements. A bundle
/// naming any other version is refused: annotations change what a rule
/// *means* (`@effect("require_approval")`), so an Engine must never guess.
pub const ANNOTATION_SEMANTICS_V1: &str = "tatarus/annotations/v1";

/// Namespace every floor rule id must use.
pub const FLOOR_NAMESPACE: &str = "floor";

/// The inputs of a bundle, after its signatures were verified.
#[derive(Debug, Clone, Default)]
pub struct BundleSource {
    /// Monotonic bundle version. Rollback is a re-sign under a higher version.
    pub version: u64,
    /// Must equal [`ANNOTATION_SEMANTICS_V1`].
    pub annotation_semantics: String,
    /// The team namespace; every team rule id must start with `<ns>::`.
    pub team_namespace: String,
    /// Platform floor, Cedar text. `forbid` policies only.
    pub floor: String,
    /// Team policy, Cedar text (hand-written and/or compiled from JSON rules).
    pub team: String,
    /// Context paths (dotted, relative to the context root, for example
    /// `input.amount_usd`) whose numbers are Cedar decimals.
    pub decimal_paths: Vec<String>,
}

/// Why a bundle was refused. The previous bundle keeps serving.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BundleError {
    /// Unknown `annotationSemantics` version.
    #[error("unsupported annotation semantics version")]
    UnsupportedSemantics,
    /// Cedar text did not parse (covers "an operator that does not parse").
    #[error("policy text does not parse")]
    Parse,
    /// Templates are not accepted in bundles.
    #[error("policy templates are not accepted")]
    Template,
    /// A policy has no `@id`, or an invalid or duplicate one.
    #[error("missing, invalid or duplicate @id: {0}")]
    BadId(String),
    /// A floor policy is a `permit`. The floor can only forbid.
    #[error("floor policy {0} is a permit; the floor is forbid-only")]
    FloorPermit(String),
    /// A rule id sits outside its set's namespace.
    #[error("rule {0} is outside its namespace")]
    Namespace(String),
    /// An `@effect` value other than `require_approval`, or on a permit.
    #[error("rule {0} has an unknown or misplaced @effect")]
    BadEffect(String),
    /// An approval rule without valid `@approvers` / `@min_approvers`.
    #[error("rule {0} has missing or invalid approvers")]
    BadApprovers(String),
    /// A structural lint failed.
    #[error("rule {rule} failed lint: {error:?}")]
    Lint {
        /// The rule.
        rule: String,
        /// The failure.
        error: LintError,
    },
    /// A decimal path is malformed.
    #[error("invalid decimal path")]
    BadDecimalPath,
    /// Version not above the installed bundle's.
    #[error("bundle version {offered} is not newer than installed {installed}")]
    Rollback {
        /// Offered version.
        offered: u64,
        /// Installed version.
        installed: u64,
    },
}

/// What kind of rule a policy is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuleKind {
    /// A team `permit`.
    Permit,
    /// A plain `forbid`: a match is a final denial.
    Forbid,
    /// A `forbid` with `@effect("require_approval")`.
    Hold {
        /// Who signs.
        approvers: ApproverSpec,
        /// How many distinct approvers.
        min_approvers: u8,
    },
}

#[derive(Debug, Clone)]
pub(crate) struct RuleMeta {
    pub(crate) id: RuleId,
    pub(crate) kind: RuleKind,
}

/// A loaded, linted bundle.
#[derive(Debug)]
pub struct PolicyBundle {
    version: u64,
    team_namespace: String,
    pub(crate) floor: PolicySet,
    pub(crate) team: PolicySet,
    pub(crate) rules: HashMap<String, RuleMeta>,
    pub(crate) decimal_paths: BTreeSet<String>,
    warnings: Vec<(RuleId, LintWarning)>,
}

impl PolicyBundle {
    /// Parses, classifies and lints a bundle.
    ///
    /// # Errors
    /// [`BundleError`]; nothing partial is ever returned.
    pub fn load(source: &BundleSource) -> Result<Self, BundleError> {
        if source.annotation_semantics != ANNOTATION_SEMANTICS_V1 {
            return Err(BundleError::UnsupportedSemantics);
        }
        let team_ns = source.team_namespace.as_str();
        if team_ns.is_empty()
            || team_ns == FLOOR_NAMESPACE
            || RuleId::new(format!("{team_ns}::x")).is_err()
        {
            return Err(BundleError::Namespace(team_ns.to_owned()));
        }
        let mut decimal_paths = BTreeSet::new();
        for path in &source.decimal_paths {
            let ok = !path.is_empty() && path.split('.').all(crate::rules::is_identifier);
            if !ok {
                return Err(BundleError::BadDecimalPath);
            }
            decimal_paths.insert(path.clone());
        }

        let mut rules = HashMap::new();
        let mut warnings = Vec::new();
        let floor = load_set(
            &source.floor,
            FLOOR_NAMESPACE,
            true,
            &mut rules,
            &mut warnings,
        )?;
        let team = load_set(&source.team, team_ns, false, &mut rules, &mut warnings)?;
        Ok(Self {
            version: source.version,
            team_namespace: team_ns.to_owned(),
            floor,
            team,
            rules,
            decimal_paths,
            warnings,
        })
    }

    /// The bundle version (reported in receipts as the policy version).
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The team namespace.
    #[must_use]
    pub fn team_namespace(&self) -> &str {
        &self.team_namespace
    }

    /// Lint warnings (never-matching rules) for the publish report.
    #[must_use]
    pub fn warnings(&self) -> &[(RuleId, LintWarning)] {
        &self.warnings
    }

    pub(crate) fn meta(&self, id: &PolicyId) -> Option<&RuleMeta> {
        self.rules.get(id.to_string().as_str())
    }
}

fn load_set(
    text: &str,
    namespace: &str,
    is_floor: bool,
    rules: &mut HashMap<String, RuleMeta>,
    warnings: &mut Vec<(RuleId, LintWarning)>,
) -> Result<PolicySet, BundleError> {
    let parsed = PolicySet::from_str(text).map_err(|_| BundleError::Parse)?;
    if parsed.templates().next().is_some() {
        return Err(BundleError::Template);
    }
    let mut out = PolicySet::new();
    for policy in parsed.policies() {
        if !policy.is_static() {
            return Err(BundleError::Template);
        }
        let raw_id = policy
            .annotation("id")
            .ok_or_else(|| BundleError::BadId(String::new()))?;
        let id = RuleId::new(raw_id).map_err(|_| BundleError::BadId(raw_id.to_owned()))?;
        if id.namespace() != namespace {
            return Err(BundleError::Namespace(id.to_string()));
        }
        if rules.contains_key(id.as_str()) {
            return Err(BundleError::BadId(id.to_string()));
        }
        let kind = classify(policy, &id, is_floor)?;
        let est = policy.to_json().map_err(|_| BundleError::Lint {
            rule: id.to_string(),
            error: LintError::Unreadable,
        })?;
        let (errors, lint_warnings) =
            lint::lint_policy(&est, id.as_str(), matches!(kind, RuleKind::Hold { .. }));
        if let Some(error) = errors.into_iter().next() {
            return Err(BundleError::Lint {
                rule: id.to_string(),
                error,
            });
        }
        warnings.extend(lint_warnings.into_iter().map(|w| (id.clone(), w)));
        let renamed: Policy = policy.new_id(PolicyId::new(id.as_str()));
        out.add(renamed)
            .map_err(|_| BundleError::BadId(id.to_string()))?;
        rules.insert(id.to_string(), RuleMeta { id, kind });
    }
    Ok(out)
}

fn classify(policy: &Policy, id: &RuleId, is_floor: bool) -> Result<RuleKind, BundleError> {
    let effect_annotation = policy.annotation("effect");
    match (policy.effect(), effect_annotation) {
        (Effect::Permit, _) if is_floor => Err(BundleError::FloorPermit(id.to_string())),
        (Effect::Permit, None) => Ok(RuleKind::Permit),
        (Effect::Permit, Some(_)) => Err(BundleError::BadEffect(id.to_string())),
        (Effect::Forbid, None) => {
            if policy.annotation("approvers").is_some() {
                return Err(BundleError::BadApprovers(id.to_string()));
            }
            Ok(RuleKind::Forbid)
        }
        (Effect::Forbid, Some("require_approval")) => {
            let approvers = policy
                .annotation("approvers")
                .and_then(ApproverSpec::parse)
                .ok_or_else(|| BundleError::BadApprovers(id.to_string()))?;
            let min_approvers = match policy.annotation("min_approvers") {
                None => 1,
                Some(text) => text
                    .parse::<u8>()
                    .ok()
                    .filter(|n| (1..=3).contains(n))
                    .ok_or_else(|| BundleError::BadApprovers(id.to_string()))?,
            };
            Ok(RuleKind::Hold {
                approvers,
                min_approvers,
            })
        }
        (Effect::Forbid, Some(_)) => Err(BundleError::BadEffect(id.to_string())),
    }
}

/// Holds the serving bundle and refuses rollback (spec: PAP, "Engine ...
/// refuses rollback, keeps last good, reports version").
#[derive(Debug, Default)]
pub struct BundleStore {
    current: Option<std::sync::Arc<PolicyBundle>>,
}

impl BundleStore {
    /// An empty store. With no bundle every route denies (default deny).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Installs `bundle` if its version is strictly higher than the serving
    /// one. On refusal the serving bundle is unchanged.
    ///
    /// # Errors
    /// [`BundleError::Rollback`].
    pub fn install(&mut self, bundle: PolicyBundle) -> Result<(), BundleError> {
        if let Some(current) = &self.current {
            if bundle.version <= current.version {
                return Err(BundleError::Rollback {
                    offered: bundle.version,
                    installed: current.version,
                });
            }
        }
        self.current = Some(std::sync::Arc::new(bundle));
        Ok(())
    }

    /// The serving bundle.
    #[must_use]
    pub fn current(&self) -> Option<std::sync::Arc<PolicyBundle>> {
        self.current.clone()
    }
}
