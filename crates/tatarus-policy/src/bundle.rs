//! Loading and linting policy bundles.
//!
//! A bundle is Cedar policy text plus the facts needed to read it: the
//! annotation semantics version, a version number and the schema it is
//! validated against. This module turns that text into a [`PlatformFloor`] or
//! a [`TeamPolicy`], and refuses every bundle in which a rule could behave
//! differently from what its author and its reviewers read. That includes
//! text that reads as one thing and means another: a character outside
//! printable ASCII, which can be invisible or look like another letter, and a
//! string or identifier that Cedar warns can mislead a reader. A rule that
//! needs another character writes it as a `\u{...}` escape.
//!
//! [`lint`] and the two `load` functions run the same analysis. A bundle
//! loads exactly when lint reports no finding of [`Severity::Error`], so the
//! publish-time checker and the running Engine cannot disagree about what is
//! acceptable (Architecture specification, "How a rule asks for approval":
//! "One library evaluates").
//!
//! Signatures on bundles are verified elsewhere. The text handed to this
//! module is content whose signers have already been checked.

use std::collections::{BTreeMap, HashMap};
use std::fmt;

use cedar_policy::{
    ActionConstraint, Effect as CedarEffect, Policy, PolicyId, PolicySet, PrincipalConstraint,
    ResourceConstraint, ValidationMode, ValidationWarning,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tatarus_core::limits::MIB;
use tatarus_core::{GroupName, Namespace, RuleId};

use crate::approval::{ApproverCount, Approvers, CodeMode, HoldSpec};
use crate::guard::{Conditions, Fault};
use crate::schema::PolicySchema;
use crate::text::{first_outside_printable_ascii, sanitize};

/// The version of the annotation semantics this library implements: how
/// `@effect("require_approval")` and the approval annotations are read.
///
/// Architecture specification, "How a rule asks for approval": "Every bundle
/// names its annotationSemantics version, and an Engine refuses a bundle
/// whose version it does not implement."
pub const ANNOTATION_SEMANTICS: u32 = 1;

/// The largest policy text accepted in one bundle, in bytes. The architecture
/// specification gives no figure; this bounds the work of parsing.
pub const MAX_BUNDLE_BYTES: usize = 4 * MIB;

/// The most policies accepted in one bundle. Every policy of an applicable
/// bundle is evaluated on every request, so the count bounds decision time.
pub const MAX_POLICIES: usize = 4_096;

/// The deepest expression nesting accepted in a policy. Cedar parses,
/// validates and evaluates recursively, once per level of nesting, so the
/// limit bounds stack use on the decision path.
pub const MAX_POLICY_DEPTH: usize = 128;

/// The annotation value that turns a forbid into an approval rule.
const EFFECT_REQUIRE_APPROVAL: &str = "require_approval";

/// The context attribute that carries verified approvals.
const APPROVED_RULES: &str = "approved_rules";

/// The identifier of the permit that this library adds to every forbid
/// evaluation. It contains spaces, so it can never equal a rule identifier.
pub(crate) const CATCH_ALL_ID: &str = "tatarus internal catch-all";

/// The annotations that state what an approval rule asks for.
const APPROVAL_ANNOTATIONS: [&str; 4] = ["approvers", "approver_count", "code_mode", "rota"];

/// The version number of a bundle. A newer bundle has a higher number, and a
/// rollback is published under a higher number than the bundle it replaces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct BundleVersion(pub u64);

impl fmt::Display for BundleVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Who owns a bundle, which is also the owner segment of its rule
/// identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BundleOwner {
    /// The platform floor. Its rules are named `platform::<name>`.
    Platform,
    /// One team. Its rules are named `<namespace>::<name>`.
    Team(Namespace),
}

impl BundleOwner {
    /// The owner segment of the bundle's rule identifiers.
    #[must_use]
    pub fn segment(&self) -> &str {
        match self {
            Self::Platform => RuleId::PLATFORM,
            Self::Team(namespace) => namespace.as_str(),
        }
    }
}

impl fmt::Display for BundleOwner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.segment())
    }
}

/// The content of a bundle before it is loaded.
#[derive(Debug, Clone, Copy)]
pub struct BundleSource<'a> {
    /// The annotation semantics version the bundle was written for.
    pub annotation_semantics: u32,
    /// The bundle's version number.
    pub version: BundleVersion,
    /// The schema the bundle's policies are validated against.
    pub schema: &'a PolicySchema,
    /// The policies, as Cedar text.
    pub policies: &'a str,
}

/// How serious a finding is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Severity {
    /// Worth a reviewer's attention. The bundle still loads.
    Warning,
    /// The bundle is refused.
    Error,
}

/// The policy a finding is about.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PolicyRef {
    /// A policy with a usable `@id`, by its qualified rule identifier.
    Rule(RuleId),
    /// A policy without a usable `@id`, by its position in the text, counted
    /// from 1.
    Position(usize),
}

impl fmt::Display for PolicyRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Rule(rule) => write!(f, "{rule}"),
            Self::Position(position) => write!(f, "policy #{position}"),
        }
    }
}

/// What is wrong with a bundle or with one of its policies.
///
/// Texts never repeat an annotation value or a rule name that failed its
/// check. Where a parser or validator message is included, it has been
/// bounded and reduced to printable ASCII.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingKind {
    /// A team bundle names the namespace reserved for the platform floor.
    #[error("a team bundle cannot belong to the reserved namespace `platform`")]
    ReservedNamespace,
    /// The bundle was written for annotation semantics this library does not
    /// implement.
    #[error(
        "annotation semantics version {found} is not implemented; this library implements version 1"
    )]
    UnsupportedAnnotationSemantics {
        /// The version the bundle names.
        found: u32,
    },
    /// The policy text is larger than [`MAX_BUNDLE_BYTES`].
    #[error("policy text is {bytes} bytes; the limit is {max}")]
    TooLarge {
        /// The size that was found.
        bytes: usize,
        /// The largest size accepted.
        max: usize,
    },
    /// The text holds a character that is not printable ASCII, a tab or a
    /// line break. Such a character can be invisible (a zero-width space, a
    /// word joiner, a byte order mark), can reorder the text a reviewer reads
    /// (a bidirectional override), can look like a letter of another script,
    /// or can move the cursor on a terminal. A forbid with one inside the name
    /// of a tool loads and never matches it, so any permit wins. Write another
    /// character as a `\u{...}` escape. The finding names the first one, by
    /// code point and position, and never prints it.
    #[error(
        "policy text has U+{codepoint:04X} at line {line}, column {column}; only printable ASCII, tab and line breaks are accepted, so write another character as a \\u{{...}} escape"
    )]
    OutsidePrintableAscii {
        /// The code point of the character.
        codepoint: u32,
        /// Its line, counted from 1.
        line: usize,
        /// Its column in characters, counted from 1.
        column: usize,
    },
    /// The text is not Cedar, or an expression is nested deeper than
    /// [`MAX_POLICY_DEPTH`].
    #[error("policy text does not parse: {0}")]
    DoesNotParse(String),
    /// The bundle holds more than [`MAX_POLICIES`] policies.
    #[error("bundle holds {count} policies; the limit is {max}")]
    TooManyPolicies {
        /// The number that was found.
        count: usize,
        /// The largest number accepted.
        max: usize,
    },
    /// The bundle contains a policy template. Templates are not part of the
    /// annotation semantics this library implements.
    #[error("policy templates are not supported")]
    TemplateNotSupported,
    /// A policy has no `@id` annotation, or an empty one.
    #[error("policy has no @id annotation")]
    MissingId,
    /// The `@id` value is not a rule name of the form `[a-z0-9][a-z0-9._-]*`.
    #[error("@id is not a valid rule name")]
    InvalidId,
    /// The `@id` value is qualified with an owner other than the bundle's.
    #[error("@id is qualified with an owner that is not the owner of this bundle")]
    ForeignOwner,
    /// Two policies of the bundle have the same rule identifier.
    #[error("another policy in this bundle has the same @id")]
    DuplicateId,
    /// The platform floor contains a permit. The floor can only forbid or
    /// hold: if it could permit, a floor change could grant access that no
    /// team reviewed.
    #[error("the platform floor contains a permit; the floor may only forbid")]
    PermitInFloor,
    /// The `@effect` annotation has a value other than `require_approval`.
    #[error("@effect has a value this library does not implement")]
    UnknownEffect,
    /// A permit carries `@effect`. Only a forbid can hold a call.
    #[error("@effect on a permit; only a forbid can hold a call for approval")]
    EffectOnPermit,
    /// An approval annotation sits on a policy that is not an approval rule.
    #[error("@{annotation} on a policy that is not an approval rule")]
    ApprovalAnnotationMisplaced {
        /// The annotation that was found.
        annotation: &'static str,
    },
    /// An approval rule has no `@approvers` annotation.
    #[error("approval rule has no @approvers annotation")]
    MissingApprovers,
    /// `@approvers` is neither `self` nor `group:<name>` with a valid name.
    #[error("@approvers must be \"self\" or \"group:<name>\"")]
    InvalidApprovers,
    /// `@approver_count` is neither `1` nor `2`.
    #[error("@approver_count must be \"1\" or \"2\"")]
    InvalidApproverCount,
    /// `@code_mode` is neither `entry` nor `compare`.
    #[error("@code_mode must be \"entry\" or \"compare\"")]
    InvalidCodeMode,
    /// `@rota` is not a valid rota name.
    #[error("@rota is not a valid rota name")]
    InvalidRota,
    /// An approval rule names a group and no rota.
    #[error("approval rule names a group and no @rota")]
    GroupWithoutRota,
    /// An approval rule names a rota and no group.
    #[error("@rota on an approval rule whose approver is the user in sub")]
    RotaWithoutGroup,
    /// An approval rule asks for two approvers and names the user in `sub`,
    /// who is one person.
    #[error("@approver_count(\"2\") needs a group; the user in sub is one person")]
    TwoApproversNeedAGroup,
    /// An approval rule lacks the clause that makes a verified approval lift
    /// it: `unless { context.approved_rules.contains("<its own rule id>") }`.
    #[error(
        "approval rule lacks its own `unless {{ context.approved_rules.contains(...) }}` clause"
    )]
    MissingApprovalClause,
    /// A policy reads `approved_rules` anywhere other than the one clause an
    /// approval rule must carry.
    #[error("policy reads approved_rules outside the approval clause of its own rule")]
    ApprovedRulesReference,
    /// A policy uses `context` as a whole value instead of reading one of its
    /// attributes. Comparing or storing the whole record would read
    /// `approved_rules` without naming it.
    #[error("policy uses `context` as a whole value; read its attributes instead")]
    WholeContextUse,
    /// A team permit constrains neither principal, action nor resource and
    /// has no condition this crate can show restricts it.
    ///
    /// "Unconstrained" includes a scope that the schema allows anyway
    /// (`principal is Tatarus::Agent`, `resource is Tatarus::Tool`, an action
    /// list or disjunction covering both actions). A `when` or `unless`
    /// restricts the permit only when the guard can show it does not hold for
    /// every request (a comparison, membership, boolean attribute or method
    /// call on the request, or a boolean combination of those). A folded
    /// tautology does not, and neither does a shape the analysis does not
    /// recognise: an unmodelled always-true condition must not scope a
    /// permit. An `unless` alone does not scope one.
    #[error(
        "permit is unscoped: principal, action and resource are unconstrained and no condition restricts it"
    )]
    UnscopedPermit,
    /// A forbid or approval rule can fail to match a request that leaves out
    /// an attribute it tests with `has`, although the same request with the
    /// attribute matches, so a caller can slip past it by leaving the
    /// attribute out. Strict validation accepts `has x && read x` because the
    /// read is guarded; this check refuses it. Write the read as
    /// `if x has a then <condition on x.a> else true`, as the architecture
    /// specification prescribes. Two checks decide, and either one refuses the
    /// rule.
    ///
    /// **The rule is certainly inert.** For every way in which the attributes
    /// that the rule tests with `has` can be present or missing, except the one
    /// in which none is missing, the rule is refused if some `when` condition
    /// is certainly false or some `unless` condition certainly true. All the
    /// ways are covered, not only the one in which everything is missing:
    /// `(has a && a > 5) || !(has b)` matches when both are missing and does
    /// not match a request that leaves out `a` and keeps `b`. The evaluation
    /// understands `!`, `&&`, `||`, `if`, `has`, `==` and `!=` and
    /// comparisons of literals. Whatever else it meets is "unknown", and
    /// unknown never refuses.
    ///
    /// **The rule is not written in a form that rules the gap out.** A `has`
    /// test is accepted only as the condition of an `if` whose `else` is the
    /// literal `true` (`false` in an `unless` clause), however that `if` is
    /// combined with other conditions by `&&`, `||` and `!`. Leaving an
    /// attribute out of a request can then never turn a `when` clause from true
    /// to false or an `unless` clause from false to true, whatever else the
    /// request holds. This is a check on shape, so it also refuses rules that
    /// are not certainly inert: `(has a && a > 5) || context.boundary` and
    /// `if has a then a > 5 else context.boundary` do not stop a request that
    /// leaves out `a` unless `boundary` is true. An earlier version of this
    /// check let both load, and its unit test recorded that as a limit.
    ///
    /// What the checks leave, and what they cost:
    ///
    /// - A rule that fails open only through a comparison the first check
    ///   cannot see through, and holds no `has` test, is not refused. Example:
    ///   a rule that is `when { x }` for a Boolean `x` that the request builder
    ///   happens never to set to true.
    /// - Some correct rules are refused, because showing that they are correct
    ///   takes a solver. Example: `(has a && a > 5) || !(has a)`, which means
    ///   what `if has a then a > 5 else true` means. Write the `if` form.
    /// - A rule that is inert when a *required* attribute (one without `?` in
    ///   the schema) is tested with `has` is refused too, although that
    ///   attribute can never be missing. The schema is not consulted.
    /// - A rule that is deliberately inert on a missing value cannot be
    ///   written, because every read of an optional attribute passes a `has`
    ///   test. This is the intended consequence.
    /// - The check is about one rule. A missing value that another rule
    ///   catches does not excuse this one.
    /// - A `has` test whose subject is not a variable or a chain of attribute
    ///   reads is [`NotInspectable`](FindingKind::NotInspectable), and so is
    ///   a rule that tests more than ten distinct attributes.
    /// - Permits are not checked here. A permit that does not match when a
    ///   value is missing grants nothing, which is the safe side. A permit
    ///   that *does* match then, by a limit that is written as `unless { has
    ///   x && x > 100 }`, is refused as
    ///   [`PermitUnlessFailsOpen`](FindingKind::PermitUnlessFailsOpen). Write
    ///   the limit as `when { if has x then x <= 100 else false }`.
    /// - A comparison of a whole record that has an optional attribute reads
    ///   which attributes are there without a `has` test. It is refused in
    ///   every policy as
    ///   [`WholeValueWithOptionalAttribute`](FindingKind::WholeValueWithOptionalAttribute),
    ///   which is what lets these two checks follow `has` tests alone.
    #[error(
        "restricting rule can fail to match when an attribute it tests with `has` is missing; write `if x has a then ... else true`"
    )]
    FailsOpenOnMissingValue,
    /// A permit's `unless` clause reads an optional attribute with `has` and
    /// loses its restriction when the attribute is missing: a request that
    /// leaves the attribute out is not held back by the clause, so the permit
    /// is wider than its author intended.  Write the limit as a `when` clause
    /// whose `else` is `false`:
    /// `when { if has x then x <= 100 else false }`.
    #[error(
        "permit's unless clause loses its restriction when an attribute it tests with `has` is missing; write the limit as a `when` clause with `else false`"
    )]
    PermitUnlessFailsOpen,
    /// A `has` test names an attribute that the schema does not declare, so the
    /// test is false for every request. The validator accepts it, and a rule
    /// written the fail-closed way, `if context.input has amout_usd then ...
    /// else true`, then matches every call: a forbid that denies all of them, or
    /// a hold that asks an approver about each one. A misspelt key in a JSON
    /// rule compiles to exactly that. The text is the path of the first name
    /// that is not declared, as written from the variable.
    #[error(
        "`has` tests `{0}`, which the schema does not declare, so the test is false for every request; check the spelling"
    )]
    UndeclaredAttribute(String),
    /// A policy uses as a whole value a record that the schema declares with
    /// an optional attribute, or a record or a set that holds one at any depth:
    /// it compares the value (`==`, `!=`), tests a set with it (`contains`,
    /// `containsAll`, `containsAny`) or passes it on in any other way than by
    /// reading one of its attributes.
    ///
    /// Cedar compares records by their attributes, so two records that differ
    /// only in an optional attribute that one of them leaves out are different
    /// values. A request chooses which optional attributes it carries. A
    /// forbid `when { context.input.from == context.input.to }` over
    /// `{ account: String, currency?: String }` therefore stops matching when
    /// the request leaves `currency` out of one of the two, and a permit
    /// `when { context.input.from != context.input.to }` starts to. No `has`
    /// test is involved, so strict validation accepts the rule and the checks
    /// behind [`FailsOpenOnMissingValue`](FindingKind::FailsOpenOnMissingValue)
    /// do not see it. Compare the attributes instead, each optional one behind
    /// its guard: `context.input.from.account == context.input.to.account`.
    ///
    /// The check applies to every policy, whatever its effect, and wherever
    /// the value stands in a condition. It asks only how the value is used,
    /// so it also refuses a comparison that happens to be safe. `isEmpty` on
    /// a set is accepted, because it reads no attribute. The text is the path
    /// of the value, as written from the variable.
    #[error(
        "policy uses `{0}` as a whole value, and a request may leave out an attribute inside it, so the comparison changes when the attribute is left out; compare its attributes instead"
    )]
    WholeValueWithOptionalAttribute(String),
    /// The policy could not be converted to the form in which its structure
    /// is inspected.
    #[error("policy structure cannot be inspected: {0}")]
    NotInspectable(String),
    /// Strict validation against the schema failed.
    #[error("strict validation failed: {0}")]
    Validation(String),
    /// A step that cannot fail for a correct build failed.
    #[error("internal error: {0}")]
    Internal(&'static str),
    /// `@code_mode("compare")` on a rule with two approvers. The rule is
    /// loaded with entry mode.
    #[error("@code_mode(\"compare\") is raised to entry mode because the rule needs two approvers")]
    CodeModeRaisedToEntry,
    /// An annotation this library does not know. It has no effect.
    #[error("unknown annotation @{0}; it has no effect")]
    UnknownAnnotation(String),
    /// The validator raised a warning, such as a policy that can never match.
    #[error("validator warning: {0}")]
    ValidationWarning(String),
    /// A floor rule that can never apply: the validator says the policy is
    /// impossible.  For a team rule this is a warning for a reviewer's
    /// attention; for the floor it is an error, because the floor is the
    /// safety net and a rule that never applies is a hole no team can fill.
    #[error("floor rule can never apply: {0}")]
    FloorRuleNeverApplies(String),
    /// Cedar warns that a string or an identifier can mislead a reader: it
    /// holds bidirectional controls, mixes scripts, or looks like another
    /// identifier. Written as escapes the text is plain ASCII, and the
    /// string that results still reads differently from the text.
    #[error("text that can mislead a reader: {0}")]
    MisleadingText(String),
}

impl FindingKind {
    /// How serious this kind of finding is.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        match self {
            Self::ReservedNamespace
            | Self::UnsupportedAnnotationSemantics { .. }
            | Self::TooLarge { .. }
            | Self::OutsidePrintableAscii { .. }
            | Self::DoesNotParse(_)
            | Self::TooManyPolicies { .. }
            | Self::TemplateNotSupported
            | Self::MissingId
            | Self::InvalidId
            | Self::ForeignOwner
            | Self::DuplicateId
            | Self::PermitInFloor
            | Self::UnknownEffect
            | Self::EffectOnPermit
            | Self::ApprovalAnnotationMisplaced { .. }
            | Self::MissingApprovers
            | Self::InvalidApprovers
            | Self::InvalidApproverCount
            | Self::InvalidCodeMode
            | Self::InvalidRota
            | Self::GroupWithoutRota
            | Self::RotaWithoutGroup
            | Self::TwoApproversNeedAGroup
            | Self::MissingApprovalClause
            | Self::ApprovedRulesReference
            | Self::WholeContextUse
            | Self::UnscopedPermit
            | Self::FailsOpenOnMissingValue
            | Self::PermitUnlessFailsOpen
            | Self::UndeclaredAttribute(_)
            | Self::WholeValueWithOptionalAttribute(_)
            | Self::NotInspectable(_)
            | Self::Validation(_)
            | Self::FloorRuleNeverApplies(_)
            | Self::MisleadingText(_)
            | Self::Internal(_) => Severity::Error,
            Self::CodeModeRaisedToEntry
            | Self::UnknownAnnotation(_)
            | Self::ValidationWarning(_) => Severity::Warning,
        }
    }
}

/// One thing lint found in a bundle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    /// The policy the finding is about, or `None` for the bundle as a whole.
    pub policy: Option<PolicyRef>,
    /// What was found.
    pub kind: FindingKind,
}

impl Finding {
    /// How serious the finding is.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.kind.severity()
    }

    fn bundle(kind: FindingKind) -> Self {
        Self { policy: None, kind }
    }
}

impl fmt::Display for Finding {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.policy {
            Some(policy) => write!(f, "{policy}: {}", self.kind),
            None => write!(f, "{}", self.kind),
        }
    }
}

/// A bundle was refused. Holds every finding of [`Severity::Error`], and at
/// least one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoadError {
    findings: Vec<Finding>,
}

impl LoadError {
    /// The findings that caused the refusal.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }
}

impl fmt::Display for LoadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "policy bundle refused with {} error(s)",
            self.findings.len()
        )?;
        match self.findings.first() {
            Some(first) => write!(f, "; the first is: {first}"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for LoadError {}

/// What a loaded rule does when its policy is satisfied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum RuleKind {
    /// A permit.
    Permit,
    /// A forbid without `@effect`: a deny that nothing lifts.
    Forbid,
    /// A forbid with `@effect("require_approval")`.
    Hold(HoldSpec),
}

/// One policy that passed analysis.
#[derive(Debug, Clone)]
pub(crate) struct LoadedRule {
    pub(crate) id: RuleId,
    pub(crate) kind: RuleKind,
    /// The policy, already renamed to its qualified rule identifier.
    pub(crate) policy: Policy,
}

/// A loaded bundle, split the way the evaluator needs it.
pub(crate) struct Bundle {
    owner: BundleOwner,
    version: BundleVersion,
    schema: PolicySchema,
    /// Every forbid, plus the catch-all permit.
    forbids: PolicySet,
    /// Every permit.
    permits: PolicySet,
    rules: HashMap<PolicyId, (RuleId, RuleKind)>,
}

impl Bundle {
    /// Builds the evaluation form of a bundle from analysed rules.
    ///
    /// Forbids and permits go into separate policy sets because Cedar reports
    /// only the policies that determined its answer: with both in one set, a
    /// satisfied forbid hides which permits matched. The forbid set also
    /// receives one unconditional permit. With it, "no forbid is satisfied"
    /// is a positive answer (allow, by that permit) instead of the absence of
    /// one, and the evaluator can check that every response has one of two
    /// exact shapes.
    pub(crate) fn assemble(
        owner: BundleOwner,
        version: BundleVersion,
        schema: PolicySchema,
        rules: Vec<LoadedRule>,
    ) -> Result<Self, FindingKind> {
        let mut forbids = PolicySet::new();
        let mut permits = PolicySet::new();
        let mut index = HashMap::with_capacity(rules.len());

        let catch_all = Policy::parse(
            Some(PolicyId::new(CATCH_ALL_ID)),
            "permit (principal, action, resource);",
        )
        .map_err(|_| FindingKind::Internal("catch-all permit does not parse"))?;
        forbids
            .add(catch_all)
            .map_err(|_| FindingKind::Internal("catch-all permit could not be added"))?;

        for rule in rules {
            let policy_id = rule.policy.id().clone();
            let set = match rule.kind {
                RuleKind::Permit => &mut permits,
                RuleKind::Forbid | RuleKind::Hold(_) => &mut forbids,
            };
            set.add(rule.policy)
                .map_err(|_| FindingKind::Internal("policy could not be added to its set"))?;
            if index.insert(policy_id, (rule.id, rule.kind)).is_some() {
                return Err(FindingKind::Internal(
                    "two rules share one policy identifier",
                ));
            }
        }

        Ok(Self {
            owner,
            version,
            schema,
            forbids,
            permits,
            rules: index,
        })
    }

    pub(crate) fn owner(&self) -> &BundleOwner {
        &self.owner
    }

    pub(crate) fn version(&self) -> BundleVersion {
        self.version
    }

    pub(crate) fn schema(&self) -> &PolicySchema {
        &self.schema
    }

    pub(crate) fn forbids(&self) -> &PolicySet {
        &self.forbids
    }

    pub(crate) fn permits(&self) -> &PolicySet {
        &self.permits
    }

    pub(crate) fn rule(&self, id: &PolicyId) -> Option<&(RuleId, RuleKind)> {
        self.rules.get(id)
    }

    /// Whether the bundle has an approval rule of this identifier whose
    /// approver is the user in `sub`.
    pub(crate) fn is_self_approval(&self, rule: &RuleId) -> bool {
        self.rules.values().any(|(id, kind)| {
            id == rule
                && matches!(kind, RuleKind::Hold(spec) if spec.approvers == Approvers::SelfUser)
        })
    }

    fn rule_ids(&self) -> impl Iterator<Item = &RuleId> {
        self.rules.values().map(|(id, _)| id)
    }
}

impl fmt::Debug for Bundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bundle")
            .field("owner", &self.owner)
            .field("version", &self.version)
            .field("rules", &self.rules.len())
            .finish_non_exhaustive()
    }
}

/// The platform floor: forbids and approval rules that no team can weaken.
///
/// A value of this type has passed every load check, and contains no permit.
#[derive(Debug)]
pub struct PlatformFloor(pub(crate) Bundle);

impl PlatformFloor {
    /// Loads the platform floor.
    ///
    /// # Errors
    /// Returns [`LoadError`] with every finding of [`Severity::Error`] that
    /// [`lint`] reports for the bundle.
    pub fn load(source: &BundleSource<'_>) -> Result<Self, LoadError> {
        load(BundleOwner::Platform, source).map(Self)
    }

    /// Loads the platform floor, tolerating dead rules that can never match.
    ///
    /// Used by the proof path: when re-publishing a floor that already
    /// contained a dead rule, the proof must still load the candidate so it
    /// can check monotonicity.
    pub fn load_tolerating_dead_rules(
        source: &BundleSource<'_>,
    ) -> Result<(Self, Vec<Finding>), LoadError> {
        let analysis = analyze(&BundleOwner::Platform, source);
        let mut tolerated = Vec::new();
        let errors: Vec<Finding> = analysis
            .findings
            .into_iter()
            .filter(|f| {
                if f.severity() == Severity::Error {
                    if matches!(&f.kind, FindingKind::FloorRuleNeverApplies(_)) {
                        tolerated.push(f.clone());
                        false
                    } else {
                        true
                    }
                } else {
                    false
                }
            })
            .collect();
        if !errors.is_empty() {
            return Err(LoadError { findings: errors });
        }
        let Some(rules) = analysis.rules else {
            return Err(LoadError {
                findings: vec![Finding::bundle(FindingKind::Internal(
                    "analysis ended without rules and without an error",
                ))],
            });
        };
        Bundle::assemble(
            BundleOwner::Platform,
            source.version,
            source.schema.clone(),
            rules,
        )
        .map(|b| (Self(b), tolerated))
        .map_err(|kind| LoadError {
            findings: vec![Finding::bundle(kind)],
        })
    }

    /// The bundle's version number.
    #[must_use]
    pub fn version(&self) -> BundleVersion {
        self.0.version()
    }

    /// The identifiers of the floor's rules, in no particular order.
    pub fn rule_ids(&self) -> impl Iterator<Item = &RuleId> {
        self.0.rule_ids()
    }
}

/// The policy of one team: the permits and forbids of one namespace.
///
/// A value of this type has passed every load check, and its namespace is not
/// reserved.
#[derive(Debug)]
pub struct TeamPolicy {
    namespace: Namespace,
    pub(crate) bundle: Bundle,
}

impl TeamPolicy {
    /// Loads the policy of the team that owns `namespace`.
    ///
    /// # Errors
    /// Returns [`LoadError`] with every finding of [`Severity::Error`] that
    /// [`lint`] reports for the bundle.
    pub fn load(namespace: Namespace, source: &BundleSource<'_>) -> Result<Self, LoadError> {
        let bundle = load(BundleOwner::Team(namespace.clone()), source)?;
        Ok(Self { namespace, bundle })
    }

    /// The namespace that owns the bundle.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
    }

    /// The bundle's version number.
    #[must_use]
    pub fn version(&self) -> BundleVersion {
        self.bundle.version()
    }

    /// The identifiers of the team's rules, in no particular order.
    pub fn rule_ids(&self) -> impl Iterator<Item = &RuleId> {
        self.bundle.rule_ids()
    }
}

/// Builds a bundle from policy text without any load check, with each rule's
/// kind as the test states it. Tests of the evaluator use this to show that
/// it denies on its own even when a policy got past the loader.
#[cfg(test)]
pub(crate) fn unchecked_bundle(
    owner: BundleOwner,
    schema: &PolicySchema,
    rules: &[(&str, RuleKind, &str)],
) -> Bundle {
    let rules = rules
        .iter()
        .map(|(name, kind, text)| {
            let id = RuleId::parse(&format!("{}::{name}", owner.segment())).unwrap();
            LoadedRule {
                policy: Policy::parse(Some(PolicyId::new(id.as_str())), *text).unwrap(),
                id,
                kind: kind.clone(),
            }
        })
        .collect();
    Bundle::assemble(owner, BundleVersion(1), schema.clone(), rules).unwrap()
}

#[cfg(test)]
impl TeamPolicy {
    pub(crate) fn unchecked(
        namespace: &str,
        schema: &PolicySchema,
        rules: &[(&str, RuleKind, &str)],
    ) -> Self {
        let namespace = Namespace::parse(namespace).unwrap();
        let bundle = unchecked_bundle(BundleOwner::Team(namespace.clone()), schema, rules);
        Self { namespace, bundle }
    }
}

#[cfg(test)]
impl PlatformFloor {
    pub(crate) fn unchecked(schema: &PolicySchema, rules: &[(&str, RuleKind, &str)]) -> Self {
        Self(unchecked_bundle(BundleOwner::Platform, schema, rules))
    }
}

/// Reports everything that is wrong or doubtful in a bundle.
///
/// The bundle loads exactly when no finding has [`Severity::Error`]. Findings
/// are in the order of the policies in the text, with findings about the
/// whole bundle first.
#[must_use]
pub fn lint(owner: &BundleOwner, source: &BundleSource<'_>) -> Vec<Finding> {
    analyze(owner, source).findings
}

fn load(owner: BundleOwner, source: &BundleSource<'_>) -> Result<Bundle, LoadError> {
    let analysis = analyze(&owner, source);
    let errors: Vec<Finding> = analysis
        .findings
        .into_iter()
        .filter(|finding| finding.severity() == Severity::Error)
        .collect();
    if !errors.is_empty() {
        return Err(LoadError { findings: errors });
    }
    // An analysis that produced no rule list always carries an error, so this
    // arm is not reachable. It refuses the bundle all the same: a bundle that
    // was not fully analysed must never load.
    let Some(rules) = analysis.rules else {
        return Err(LoadError {
            findings: vec![Finding::bundle(FindingKind::Internal(
                "analysis ended without rules and without an error",
            ))],
        });
    };
    Bundle::assemble(owner, source.version, source.schema.clone(), rules).map_err(|kind| {
        LoadError {
            findings: vec![Finding::bundle(kind)],
        }
    })
}

struct Analysis {
    findings: Vec<Finding>,
    /// The rules of the bundle. `None` when analysis stopped early.
    rules: Option<Vec<LoadedRule>>,
}

impl Analysis {
    fn stopped(kind: FindingKind) -> Self {
        Self {
            findings: vec![Finding::bundle(kind)],
            rules: None,
        }
    }
}

fn analyze(owner: &BundleOwner, source: &BundleSource<'_>) -> Analysis {
    // `platform` is the owner segment of every floor rule. A team of that
    // name could write rules whose identifiers pass for the floor's.
    if let BundleOwner::Team(namespace) = owner
        && namespace.is_reserved()
    {
        return Analysis::stopped(FindingKind::ReservedNamespace);
    }
    // Nothing below is meaningful for another semantics version: the same
    // annotation could mean something else there.
    if source.annotation_semantics != ANNOTATION_SEMANTICS {
        return Analysis::stopped(FindingKind::UnsupportedAnnotationSemantics {
            found: source.annotation_semantics,
        });
    }
    if source.policies.len() > MAX_BUNDLE_BYTES {
        return Analysis::stopped(FindingKind::TooLarge {
            bytes: source.policies.len(),
            max: MAX_BUNDLE_BYTES,
        });
    }
    // Before the text is parsed, and whatever it would parse to: see
    // `first_outside_printable_ascii`.
    if let Some(offence) = first_outside_printable_ascii(source.policies) {
        return Analysis::stopped(FindingKind::OutsidePrintableAscii {
            codepoint: u32::from(offence.character),
            line: offence.line,
            column: offence.column,
        });
    }
    let parsed = match PolicySet::from_str_with_depth_limit(source.policies, MAX_POLICY_DEPTH) {
        Ok(parsed) => parsed,
        Err(errors) => {
            return Analysis::stopped(FindingKind::DoesNotParse(sanitize(&errors.to_string())));
        }
    };
    let count = parsed.num_of_policies();
    if count > MAX_POLICIES {
        return Analysis::stopped(FindingKind::TooManyPolicies {
            count,
            max: MAX_POLICIES,
        });
    }

    let mut findings = Vec::new();
    if parsed.num_of_templates() != 0 {
        findings.push(Finding::bundle(FindingKind::TemplateNotSupported));
    }

    // Cedar numbers policies in source order (`policy0`, `policy1`, ...) but
    // iterates them in no fixed order. Sorting by that number makes findings
    // deterministic and lets them name a policy by its position.
    let mut policies: Vec<(usize, &Policy)> = parsed
        .policies()
        .map(|policy| (source_position(policy.id()), policy))
        .collect();
    policies.sort_by_key(|(position, _)| *position);

    // First pass: identifiers. Duplicates are found before anything else so
    // that every policy sharing an identifier is reported, not only the
    // second one.
    let mut ids: Vec<Result<RuleId, FindingKind>> = Vec::with_capacity(policies.len());
    let mut seen: BTreeMap<RuleId, usize> = BTreeMap::new();
    for (_, policy) in &policies {
        let id = rule_id(owner, policy);
        if let Ok(id) = &id {
            let uses = seen.entry(id.clone()).or_insert(0);
            *uses = uses.saturating_add(1);
        }
        ids.push(id);
    }

    let mut validation_set = PolicySet::new();
    let mut refs: HashMap<PolicyId, PolicyRef> = HashMap::with_capacity(policies.len());
    let mut rules = Vec::with_capacity(policies.len());

    for ((position, policy), id) in policies.iter().zip(ids) {
        let position_ref = PolicyRef::Position(position.saturating_add(1));
        let mut kinds = Vec::new();

        let unique_id = match id {
            Ok(id) if seen.get(&id).copied() == Some(1) => Some(id),
            Ok(_) => {
                kinds.push(FindingKind::DuplicateId);
                None
            }
            Err(kind) => {
                kinds.push(kind);
                None
            }
        };
        let policy_ref = unique_id.clone().map_or(position_ref, PolicyRef::Rule);

        for (key, _) in policy.annotations() {
            if key != "id" && key != "effect" && !APPROVAL_ANNOTATIONS.contains(&key) {
                kinds.push(FindingKind::UnknownAnnotation(sanitize(key)));
            }
        }

        let kind = classify(policy, &mut kinds);
        if matches!(owner, BundleOwner::Platform) && policy.effect() == CedarEffect::Permit {
            kinds.push(FindingKind::PermitInFloor);
        }
        inspect_structure(
            owner,
            source.schema,
            policy,
            unique_id.as_ref(),
            kind.as_ref(),
            &mut kinds,
        );

        // Every policy is validated, including one whose identifier is
        // unusable, so that lint reports all problems in one run. The label
        // contains a space or a `#`, so it cannot collide with a rule
        // identifier.
        let label = PolicyId::new(policy_ref.to_string());
        let renamed = policy.new_id(label.clone());
        if validation_set.add(renamed.clone()).is_err() {
            kinds.push(FindingKind::Internal(
                "policy could not be added for validation",
            ));
        }
        refs.insert(label, policy_ref.clone());

        if let (Some(id), Some(kind)) = (unique_id, kind) {
            rules.push(LoadedRule {
                id,
                kind,
                policy: renamed,
            });
        }
        findings.extend(kinds.into_iter().map(|kind| Finding {
            policy: Some(policy_ref.clone()),
            kind,
        }));
    }

    // Strict mode is what refuses a policy that reads an optional attribute
    // without a guard: evaluated on a request that lacks the attribute, such
    // a forbid would raise an error, and Cedar skips a policy that errors.
    let result = source
        .schema
        .validator()
        .validate(&validation_set, ValidationMode::Strict);
    for error in result.validation_errors() {
        findings.push(Finding {
            policy: refs.get(error.policy_id()).cloned(),
            kind: FindingKind::Validation(sanitize(&error.to_string())),
        });
    }
    for warning in result.validation_warnings() {
        let message = sanitize(&warning.to_string());
        findings.push(Finding {
            policy: refs.get(warning.policy_id()).cloned(),
            kind: if says_a_rule_never_applies(warning) {
                if matches!(owner, BundleOwner::Platform) {
                    FindingKind::FloorRuleNeverApplies(message)
                } else {
                    FindingKind::ValidationWarning(message)
                }
            } else {
                FindingKind::MisleadingText(message)
            },
        });
    }

    Analysis {
        findings,
        rules: Some(rules),
    }
}

/// Whether a validator warning only says that a rule can never apply, which
/// is a warning for a reviewer. Every other warning is about text that can
/// mislead a reader (bidirectional controls, mixed scripts, confusable
/// identifiers), and so is one that a later Cedar release adds: Cedar marks its
/// warnings as not exhaustive, and a kind that nobody has judged yet refuses
/// the bundle rather than let it load.
fn says_a_rule_never_applies(warning: &ValidationWarning) -> bool {
    matches!(
        warning,
        ValidationWarning::ImpossiblePolicy(_) | ValidationWarning::InvalidActionApplication(_)
    )
}

/// The position of a policy in the text it was parsed from, counted from 0.
fn source_position(id: &PolicyId) -> usize {
    let text: &str = id.as_ref();
    text.strip_prefix("policy")
        .and_then(|number| number.parse().ok())
        .unwrap_or(usize::MAX)
}

/// Reads `@id` and qualifies it with the bundle's owner.
///
/// Hand-written Cedar carries the bare rule name. Text compiled from JSON
/// rules carries the qualified identifier, and that form is accepted only
/// when its owner is the owner of this bundle: a team cannot name a rule
/// `platform::...` or claim another team's rule.
fn rule_id(owner: &BundleOwner, policy: &Policy) -> Result<RuleId, FindingKind> {
    let raw = match policy.annotation("id") {
        Some(raw) if !raw.is_empty() => raw,
        Some(_) | None => return Err(FindingKind::MissingId),
    };
    if raw.contains("::") {
        let id = RuleId::parse(raw).map_err(|_| FindingKind::InvalidId)?;
        if id.owner() != owner.segment() {
            return Err(FindingKind::ForeignOwner);
        }
        return Ok(id);
    }
    RuleId::parse(&format!("{}::{raw}", owner.segment())).map_err(|_| FindingKind::InvalidId)
}

/// Reads the effect and the approval annotations of one policy.
///
/// Returns `None` when the annotations do not say unambiguously what the
/// policy does. Every such case also pushes an error.
fn classify(policy: &Policy, kinds: &mut Vec<FindingKind>) -> Option<RuleKind> {
    let effect_annotation = policy.annotation("effect");
    let is_hold = match (policy.effect(), effect_annotation) {
        (CedarEffect::Forbid, Some(EFFECT_REQUIRE_APPROVAL)) => true,
        (CedarEffect::Forbid, Some(_)) => {
            kinds.push(FindingKind::UnknownEffect);
            return None;
        }
        (CedarEffect::Permit, Some(_)) => {
            kinds.push(FindingKind::EffectOnPermit);
            return None;
        }
        (CedarEffect::Forbid | CedarEffect::Permit, None) => false,
    };

    if !is_hold {
        // An approval annotation on a policy that holds nothing is a rule
        // whose author believes it asks for approval. Loading it as a plain
        // permit or forbid would silently change what it means.
        let mut misplaced = false;
        for annotation in APPROVAL_ANNOTATIONS {
            if policy.annotation(annotation).is_some() {
                kinds.push(FindingKind::ApprovalAnnotationMisplaced { annotation });
                misplaced = true;
            }
        }
        if misplaced {
            return None;
        }
        return Some(match policy.effect() {
            CedarEffect::Permit => RuleKind::Permit,
            CedarEffect::Forbid => RuleKind::Forbid,
        });
    }

    hold_spec(policy, kinds).map(RuleKind::Hold)
}

fn hold_spec(policy: &Policy, kinds: &mut Vec<FindingKind>) -> Option<HoldSpec> {
    let before = kinds.len();

    let group = match policy.annotation("approvers") {
        None => {
            kinds.push(FindingKind::MissingApprovers);
            None
        }
        Some("self") => None,
        Some(other) => {
            let group = other
                .strip_prefix("group:")
                .and_then(|name| GroupName::parse(name).ok());
            if group.is_none() {
                kinds.push(FindingKind::InvalidApprovers);
            }
            group
        }
    };
    let names_self = policy.annotation("approvers") == Some("self");

    let approver_count = match policy.annotation("approver_count") {
        None | Some("1") => ApproverCount::One,
        Some("2") => ApproverCount::Two,
        Some(_) => {
            kinds.push(FindingKind::InvalidApproverCount);
            ApproverCount::One
        }
    };

    let stated_mode = match policy.annotation("code_mode") {
        None => None,
        Some("compare") => Some(CodeMode::Compare),
        Some("entry") => Some(CodeMode::Entry),
        Some(_) => {
            kinds.push(FindingKind::InvalidCodeMode);
            None
        }
    };

    let rota = match policy.annotation("rota") {
        None => None,
        Some(name) => {
            let rota = GroupName::parse(name).ok();
            if rota.is_none() {
                kinds.push(FindingKind::InvalidRota);
            }
            rota
        }
    };
    let names_rota = policy.annotation("rota").is_some();

    if names_self && names_rota {
        kinds.push(FindingKind::RotaWithoutGroup);
    }
    if names_self && approver_count == ApproverCount::Two {
        kinds.push(FindingKind::TwoApproversNeedAGroup);
    }
    if group.is_some() && !names_rota {
        kinds.push(FindingKind::GroupWithoutRota);
    }
    if kinds.len() != before {
        return None;
    }

    let approvers = match (names_self, group, rota) {
        (true, None, None) => Approvers::SelfUser,
        (false, Some(group), Some(rota)) => Approvers::Group { group, rota },
        // Every other combination pushed an error above.
        (true | false, _, _) => return None,
    };

    // Architecture specification, "Why the signature can be trusted": entry
    // mode is required for every call that needs a second approver.
    let code_mode = match (approver_count, stated_mode) {
        (ApproverCount::Two, Some(CodeMode::Compare)) => {
            kinds.push(FindingKind::CodeModeRaisedToEntry);
            CodeMode::Entry
        }
        (ApproverCount::Two, Some(CodeMode::Entry) | None) => CodeMode::Entry,
        (ApproverCount::One, Some(mode)) => mode,
        (ApproverCount::One, None) => CodeMode::Compare,
    };

    Some(HoldSpec {
        approvers,
        approver_count,
        code_mode,
    })
}

/// What the conditions of one policy contain.
#[derive(Debug, Default, PartialEq, Eq)]
struct ConditionFacts {
    /// Attribute reads and `has` tests that name `approved_rules`.
    approved_rules_reads: usize,
    /// Uses of `context` that are not the direct subject of an attribute read
    /// or a `has` test.
    whole_context_uses: usize,
    /// Whether the policy has a `when` clause.
    has_when: bool,
    /// How many conditions are exactly the approval clause that was asked
    /// about.
    approval_clauses: usize,
}

/// The one clause that may read `approved_rules`, in Cedar's JSON policy
/// form: `unless { context.approved_rules.contains("<rule id>") }`.
fn approval_clause(rule: &RuleId) -> Value {
    json!({
        "kind": "unless",
        "body": {
            "contains": {
                "left": { ".": { "left": { "Var": "context" }, "attr": APPROVED_RULES } },
                "right": { "Value": rule.as_str() },
            }
        }
    })
}

/// Whether this policy can run on a `tools/list` request. An action scope of
/// `tools/call` alone cannot. Anything else, including an unconstrained
/// action, can, and is checked against `ListContext` as well.
fn may_apply_to_tools_list(json: &Value) -> bool {
    let Some(action) = json.get("action") else {
        return true;
    };
    match action.get("op").and_then(Value::as_str) {
        Some("==") => {
            action
                .get("entity")
                .and_then(|entity| entity.get("id"))
                .and_then(Value::as_str)
                != Some(crate::schema::ACTION_TOOLS_CALL)
        }
        Some("in") => {
            let ids = action
                .get("entities")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .chain(action.get("entity"));
            ids.filter_map(|entity| entity.get("id").and_then(Value::as_str))
                .any(|id| id == crate::schema::ACTION_TOOLS_LIST)
                || action.get("entities").is_none() && action.get("entity").is_none()
        }
        Some("All") | Some("all") | None => true,
        Some(_) => true,
    }
}

/// Checks the rules that depend on a policy's structure and not on its
/// annotations alone.
///
/// The structure is read from Cedar's JSON policy form, never from the policy
/// text: a search of the text is defeated by a comment, by a string literal
/// that looks like the clause, and by `context["approved_rules"]`.
fn inspect_structure(
    owner: &BundleOwner,
    schema: &PolicySchema,
    policy: &Policy,
    id: Option<&RuleId>,
    kind: Option<&RuleKind>,
    kinds: &mut Vec<FindingKind>,
) {
    let json = match policy.to_json() {
        Ok(json) => json,
        Err(error) => {
            kinds.push(FindingKind::NotInspectable(sanitize(&error.to_string())));
            return;
        }
    };
    let is_hold = matches!(kind, Some(RuleKind::Hold(_)));
    let expected_clause = match (is_hold, id) {
        (true, Some(id)) => Some(approval_clause(id)),
        (true | false, _) => None,
    };
    let Some(facts) = condition_facts(&json, expected_clause.as_ref()) else {
        kinds.push(FindingKind::NotInspectable(
            "the JSON form has no list of conditions".to_owned(),
        ));
        return;
    };

    // An approval is given for one rule. If any other policy could read
    // `approved_rules`, an approval of rule A could change what rule B does:
    // lift it, or make a permit match. The only read allowed is the one
    // clause of the rule the approval belongs to.
    let allowed_reads = match (is_hold, id) {
        (true, Some(_)) => {
            if facts.approval_clauses == 0 {
                kinds.push(FindingKind::MissingApprovalClause);
            }
            facts.approval_clauses.min(1)
        }
        // An approval rule without a usable identifier already has an error.
        // Its clause cannot be checked, and no read is accepted.
        (true, None) | (false, _) => 0,
    };
    if facts.approved_rules_reads > allowed_reads {
        kinds.push(FindingKind::ApprovedRulesReference);
    }
    if facts.whole_context_uses > 0 {
        kinds.push(FindingKind::WholeContextUse);
    }

    let conditions = match Conditions::of(&json) {
        Ok(conditions) => conditions,
        Err(fault) => {
            kinds.push(not_analysable(fault));
            return;
        }
    };

    // The validator accepts a `has` test of a name that the schema does not
    // declare: the test is false, and a read behind it is never reached. In a
    // rule written the fail-closed way that makes the condition true for every
    // request, so a misspelt name turns a limit into a rule that always
    // applies. A rule whose tests the analysis cannot follow is reported below
    // for the rules that need it, as before.
    if let Ok(paths) = conditions.tested_paths() {
        // Paths come in sorted order, so a path comes after its own prefixes:
        // only the first undeclared name of a chain is reported.
        let mut reported: Option<Vec<String>> = None;
        for path in paths {
            let covered = reported
                .as_ref()
                .is_some_and(|prefix| path.starts_with(prefix));
            if !covered && !schema.declares(&path) {
                kinds.push(FindingKind::UndeclaredAttribute(sanitize(&path.join("."))));
                reported = Some(path);
            }
        }
    }

    // Records are compared by their attributes, so a comparison of a whole
    // record that has an optional attribute reads which attributes a request
    // carries, and no `has` test says so. The checks below follow `has` tests
    // and take every other condition as one that a missing attribute does not
    // change. This is what makes that true.
    for path in
        conditions.whole_values_with_an_optional_attribute(schema, may_apply_to_tools_list(&json))
    {
        kinds.push(FindingKind::WholeValueWithOptionalAttribute(sanitize(
            &path.join("."),
        )));
    }

    // A forbid that does not match when an optional attribute is missing
    // lets a request through by leaving the attribute out. Strict validation
    // forces a guard on the read, and `has x && read x` is a guard, so it
    // passes validation and still fails open. This is the check that the
    // validator cannot make.
    if policy.effect() == CedarEffect::Forbid {
        match conditions.fails_open_on_a_missing_value() {
            Ok(true) => kinds.push(FindingKind::FailsOpenOnMissingValue),
            Ok(false) => {}
            Err(fault) => kinds.push(not_analysable(fault)),
        }
    }

    // A permit's `unless` clause restricts it.  If leaving an optional
    // attribute out makes the clause false, the restriction is lifted and
    // the permit is wider than intended.
    if policy.effect() == CedarEffect::Permit {
        match conditions.permit_unless_can_be_bypassed() {
            Ok(true) => kinds.push(FindingKind::PermitUnlessFailsOpen),
            Ok(false) => {}
            Err(fault) => kinds.push(not_analysable(fault)),
        }
    }

    // A permit whose head admits every request permits every call unless a
    // condition demonstrably refuses some of them. A condition the guard
    // cannot classify does not count (TG-AUD-005): enumerating tautologies
    // leaves the next unmodelled always-true shape as a permit-all.
    if matches!(owner, BundleOwner::Team(_)) && policy.effect() == CedarEffect::Permit {
        let covers_everything = covers_whole_scope(policy, schema);
        if covers_everything {
            match conditions.team_permit_conditions_restrict(Some(schema)) {
                Ok(true) => {}
                Ok(false) => kinds.push(FindingKind::UnscopedPermit),
                Err(fault) => kinds.push(not_analysable(fault)),
            }
        }
    }
}

fn not_analysable(fault: Fault) -> FindingKind {
    FindingKind::NotInspectable(
        match fault {
            Fault::TooDeep => "a condition is nested too deeply to analyse",
            Fault::UntrackedHas => {
                "a `has` test applies to something other than a variable or an attribute path"
            }
            Fault::Shape => "the conditions do not have the shape Cedar produces",
            Fault::TooManyTests => {
                "a rule tests more attributes with `has` than the analysis covers; split the rule"
            }
        }
        .to_owned(),
    )
}

/// Whether the scope of a policy admits every request this library builds:
/// each of principal, action and resource is unconstrained, or constrained to
/// what the schema allows anyway (`principal is Tatarus::Agent`, the action
/// in both of the schema's actions, `resource is Tatarus::Tool`).
fn covers_whole_scope(policy: &Policy, schema: &PolicySchema) -> bool {
    let principal = match policy.principal_constraint() {
        PrincipalConstraint::Any => true,
        PrincipalConstraint::Is(name) => &name == schema.agent_type(),
        PrincipalConstraint::In(_) | PrincipalConstraint::Eq(_) | PrincipalConstraint::IsIn(..) => {
            false
        }
    };
    let action = match policy.action_constraint() {
        ActionConstraint::Any => true,
        ActionConstraint::In(actions) => {
            actions.contains(schema.tools_call()) && actions.contains(schema.tools_list())
        }
        ActionConstraint::Eq(_) => false,
    };
    let resource = match policy.resource_constraint() {
        ResourceConstraint::Any => true,
        ResourceConstraint::Is(name) => &name == schema.tool_type(),
        ResourceConstraint::In(_) | ResourceConstraint::Eq(_) | ResourceConstraint::IsIn(..) => {
            false
        }
    };
    principal && action && resource
}

fn condition_facts(policy_json: &Value, expected_clause: Option<&Value>) -> Option<ConditionFacts> {
    let conditions = policy_json.get("conditions")?.as_array()?;
    let mut facts = ConditionFacts::default();
    for condition in conditions {
        if condition.get("kind").and_then(Value::as_str) == Some("when") {
            facts.has_when = true;
        }
        if expected_clause == Some(condition) {
            facts.approval_clauses = facts.approval_clauses.saturating_add(1);
        }
        if let Some(body) = condition.get("body") {
            scan_expression(body, &mut facts);
        }
    }
    Some(facts)
}

/// Walks one expression in Cedar's JSON policy form.
///
/// The walk does not interpret node types. It visits every JSON value, so a
/// node type this library has never seen is still searched. Two shapes are
/// recognised:
///
/// - an attribute read `{".": {"left": .., "attr": name}}` or a test
///   `{"has": {"left": .., "attr": name or [names]}}` that names
///   `approved_rules`, whatever it is applied to;
/// - the variable `{"Var": "context"}` anywhere except as the direct `left`
///   of such a node.
///
/// A record literal whose keys happen to be `.` or `has` can make the walk
/// count a read that is not one. That errs towards refusing the bundle.
fn scan_expression(body: &Value, facts: &mut ConditionFacts) {
    // The stack is explicit so that nesting depth costs heap, not call stack.
    let mut pending: Vec<(&Value, bool)> = vec![(body, false)];
    while let Some((value, is_attribute_subject)) = pending.pop() {
        match value {
            Value::Object(members) => {
                if members.get("Var").and_then(Value::as_str) == Some("context") {
                    if !is_attribute_subject {
                        facts.whole_context_uses = facts.whole_context_uses.saturating_add(1);
                    }
                    continue;
                }
                for (key, child) in members {
                    match child {
                        Value::Object(node) if key == "." || key == "has" => {
                            if names_approved_rules(node.get("attr")) {
                                facts.approved_rules_reads =
                                    facts.approved_rules_reads.saturating_add(1);
                            }
                            for (field, operand) in node {
                                pending.push((operand, field == "left"));
                            }
                        }
                        Value::Object(_)
                        | Value::Array(_)
                        | Value::Null
                        | Value::Bool(_)
                        | Value::Number(_)
                        | Value::String(_) => pending.push((child, false)),
                    }
                }
            }
            Value::Array(items) => pending.extend(items.iter().map(|item| (item, false))),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
}

fn names_approved_rules(attr: Option<&Value>) -> bool {
    match attr {
        Some(Value::String(name)) => name == APPROVED_RULES,
        // The extended form `x has a.b.c` lists the path.
        Some(Value::Array(path)) => path
            .iter()
            .any(|name| name.as_str() == Some(APPROVED_RULES)),
        Some(Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_)) | None => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::schema::{BASE_SCHEMA, base_schema};

    fn rich_schema() -> PolicySchema {
        PolicySchema::parse(
            &BASE_SCHEMA
                .replace(
                    "input: {},",
                    "input: { amount_usd?: decimal, note?: String, dry_run?: Bool, approved_rules?: Set<String> },",
                )
                .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },"),
        )
        .unwrap()
    }

    fn source<'a>(schema: &'a PolicySchema, policies: &'a str) -> BundleSource<'a> {
        BundleSource {
            annotation_semantics: ANNOTATION_SEMANTICS,
            version: BundleVersion(7),
            schema,
            policies,
        }
    }

    fn team() -> BundleOwner {
        BundleOwner::Team(Namespace::parse("finance").unwrap())
    }

    fn lint_team(policies: &str) -> Vec<FindingKind> {
        let schema = rich_schema();
        lint(&team(), &source(&schema, policies))
            .into_iter()
            .map(|finding| finding.kind)
            .collect()
    }

    fn lint_floor(policies: &str) -> Vec<FindingKind> {
        let schema = rich_schema();
        lint(&BundleOwner::Platform, &source(&schema, policies))
            .into_iter()
            .map(|finding| finding.kind)
            .collect()
    }

    fn errors(kinds: &[FindingKind]) -> Vec<&FindingKind> {
        kinds
            .iter()
            .filter(|kind| kind.severity() == Severity::Error)
            .collect()
    }

    fn load_team(policies: &str) -> Result<TeamPolicy, LoadError> {
        let schema = rich_schema();
        TeamPolicy::load(
            Namespace::parse("finance").unwrap(),
            &source(&schema, policies),
        )
    }

    const SCOPED_PERMIT: &str = r#"
        @id("allow-calls")
        permit (principal, action == Tatarus::Action::"tools/call", resource);
    "#;

    const APPROVAL_RULE: &str = r#"
        @id("refunds-over-500")
        @effect("require_approval")
        @approvers("group:finance-leads")
        @rota("finance-oncall")
        forbid (principal, action == Tatarus::Action::"tools/call", resource)
        when {
          if context.input has amount_usd
          then context.input.amount_usd.greaterThan(decimal("500.0000"))
          else true
        }
        unless { context.approved_rules.contains("finance::refunds-over-500") };
    "#;

    #[test]
    fn a_clean_team_bundle_loads_and_lints_clean() {
        let text = format!("{SCOPED_PERMIT}{APPROVAL_RULE}");
        assert_eq!(lint_team(&text), []);
        let team = load_team(&text).unwrap();
        assert_eq!(team.namespace().as_str(), "finance");
        assert_eq!(team.version(), BundleVersion(7));
        let mut ids: Vec<&str> = team.rule_ids().map(RuleId::as_str).collect();
        ids.sort_unstable();
        assert_eq!(ids, ["finance::allow-calls", "finance::refunds-over-500"]);
    }

    #[test]
    fn an_empty_bundle_loads() {
        assert!(load_team("").is_ok());
        let schema = base_schema().unwrap();
        assert!(PlatformFloor::load(&source(&schema, "")).is_ok());
    }

    #[test]
    fn another_annotation_semantics_version_is_refused() {
        let schema = rich_schema();
        for version in [0, 2, u32::MAX] {
            let mut bundle = source(&schema, SCOPED_PERMIT);
            bundle.annotation_semantics = version;
            let err = TeamPolicy::load(Namespace::parse("finance").unwrap(), &bundle).unwrap_err();
            assert_eq!(
                err.findings()[0].kind,
                FindingKind::UnsupportedAnnotationSemantics { found: version }
            );
        }
    }

    #[test]
    fn a_team_in_the_reserved_namespace_is_refused() {
        let schema = rich_schema();
        let err = TeamPolicy::load(
            Namespace::parse("platform").unwrap(),
            &source(&schema, SCOPED_PERMIT),
        )
        .unwrap_err();
        assert_eq!(err.findings()[0].kind, FindingKind::ReservedNamespace);
    }

    #[test]
    fn a_permit_in_the_floor_is_refused() {
        let kinds = lint_floor(SCOPED_PERMIT);
        assert_eq!(errors(&kinds), [&FindingKind::PermitInFloor]);
        let schema = rich_schema();
        assert!(PlatformFloor::load(&source(&schema, SCOPED_PERMIT)).is_err());
    }

    #[test]
    fn a_floor_of_forbids_and_approval_rules_loads() {
        let text = r#"
            @id("no-exfiltration")
            forbid (principal, action, resource)
            when { context.tree.untrusted_content && context.tree.sensitive_data };

            @id("destructive-needs-approval")
            @effect("require_approval")
            @approvers("self")
            @code_mode("entry")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when { resource.effect == "destructive" }
            unless { context.approved_rules.contains("platform::destructive-needs-approval") };
        "#;
        assert_eq!(lint_floor(text), []);
        let schema = rich_schema();
        let floor = PlatformFloor::load(&source(&schema, text)).unwrap();
        assert!(floor.rule_ids().all(RuleId::is_platform));
        assert_eq!(floor.rule_ids().count(), 2);
    }

    #[test]
    fn a_missing_or_empty_id_is_refused() {
        for text in [
            r#"permit (principal, action == Tatarus::Action::"tools/call", resource);"#,
            r#"@id("") permit (principal, action == Tatarus::Action::"tools/call", resource);"#,
            r#"@id permit (principal, action == Tatarus::Action::"tools/call", resource);"#,
        ] {
            assert_eq!(
                errors(&lint_team(text)),
                [&FindingKind::MissingId],
                "{text}"
            );
            assert!(load_team(text).is_err());
        }
    }

    #[test]
    fn a_finding_names_a_policy_without_id_by_its_position() {
        let schema = rich_schema();
        let text = format!(
            "{SCOPED_PERMIT}\nforbid (principal, action, resource) when {{ context.boundary }};"
        );
        let findings = lint(&team(), &source(&schema, &text));
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].policy, Some(PolicyRef::Position(2)));
        assert_eq!(
            findings[0].to_string(),
            "policy #2: policy has no @id annotation"
        );
    }

    #[test]
    fn an_id_that_is_not_a_rule_name_is_refused() {
        for bad in ["Refunds", "has space", "x/y", "-x", "a::b::c", "::x"] {
            let text = format!(
                r#"@id("{bad}") permit (principal, action == Tatarus::Action::"tools/call", resource);"#
            );
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::InvalidId],
                "{bad}"
            );
        }
    }

    #[test]
    fn a_qualified_id_is_accepted_only_for_the_bundles_own_owner() {
        let own = r#"@id("finance::allow") permit (principal, action == Tatarus::Action::"tools/call", resource);"#;
        let team = load_team(own).unwrap();
        assert_eq!(team.rule_ids().next().unwrap().as_str(), "finance::allow");

        for foreign in ["platform::allow", "hr::allow"] {
            let text = format!(
                r#"@id("{foreign}") permit (principal, action == Tatarus::Action::"tools/call", resource);"#
            );
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::ForeignOwner],
                "{foreign}"
            );
        }
        // The same holds for the floor.
        let text =
            r#"@id("finance::x") forbid (principal, action, resource) when { context.boundary };"#;
        assert_eq!(errors(&lint_floor(text)), [&FindingKind::ForeignOwner]);
    }

    #[test]
    fn duplicate_ids_are_refused_in_both_spellings() {
        let text = r#"
            @id("x") permit (principal, action == Tatarus::Action::"tools/call", resource);
            @id("finance::x") forbid (principal, action, resource) when { context.boundary };
        "#;
        let kinds = lint_team(text);
        assert_eq!(
            errors(&kinds),
            [&FindingKind::DuplicateId, &FindingKind::DuplicateId]
        );
        assert!(load_team(text).is_err());
    }

    #[test]
    fn an_unknown_effect_is_refused() {
        for effect in ["deny", "forbid", "require-approval", "REQUIRE_APPROVAL", ""] {
            let text = format!(
                r#"@id("x") @effect("{effect}") forbid (principal, action, resource) when {{ context.boundary }};"#
            );
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::UnknownEffect],
                "{effect:?}"
            );
        }
    }

    #[test]
    fn an_effect_on_a_permit_is_refused() {
        let text = r#"
            @id("x") @effect("require_approval") @approvers("self")
            permit (principal, action == Tatarus::Action::"tools/call", resource)
            unless { context.approved_rules.contains("finance::x") };
        "#;
        let kinds = lint_team(text);
        assert!(kinds.contains(&FindingKind::EffectOnPermit), "{kinds:?}");
        // The clause does not make the read acceptable on a permit.
        assert!(
            kinds.contains(&FindingKind::ApprovedRulesReference),
            "{kinds:?}"
        );
        assert!(load_team(text).is_err());
    }

    #[test]
    fn approval_annotations_without_effect_are_refused() {
        for (annotation, value) in [
            ("approvers", "self"),
            ("approver_count", "2"),
            ("code_mode", "entry"),
            ("rota", "finance-oncall"),
        ] {
            let forbid = format!(
                r#"@id("x") @{annotation}("{value}") forbid (principal, action, resource) when {{ context.boundary }};"#
            );
            assert_eq!(
                errors(&lint_team(&forbid)),
                [&FindingKind::ApprovalAnnotationMisplaced { annotation }]
            );
            let permit = format!(
                r#"@id("x") @{annotation}("{value}") permit (principal, action == Tatarus::Action::"tools/call", resource);"#
            );
            assert_eq!(
                errors(&lint_team(&permit)),
                [&FindingKind::ApprovalAnnotationMisplaced { annotation }]
            );
        }
    }

    fn approval_rule_with(annotations: &str) -> String {
        format!(
            r#"@id("x") @effect("require_approval") {annotations}
               forbid (principal, action, resource) when {{ context.boundary }}
               unless {{ context.approved_rules.contains("finance::x") }};"#
        )
    }

    #[test]
    fn approval_annotation_values_are_checked() {
        let cases: [(&str, FindingKind); 11] = [
            ("", FindingKind::MissingApprovers),
            (r#"@approvers("everyone")"#, FindingKind::InvalidApprovers),
            (r#"@approvers("group:")"#, FindingKind::InvalidApprovers),
            (
                r#"@approvers("group:Finance Leads")"#,
                FindingKind::InvalidApprovers,
            ),
            (
                r#"@approvers("self") @approver_count("3")"#,
                FindingKind::InvalidApproverCount,
            ),
            (
                r#"@approvers("self") @approver_count("two")"#,
                FindingKind::InvalidApproverCount,
            ),
            (
                r#"@approvers("self") @code_mode("type")"#,
                FindingKind::InvalidCodeMode,
            ),
            (
                r#"@approvers("group:finance-leads") @rota("On Call")"#,
                FindingKind::InvalidRota,
            ),
            (
                r#"@approvers("group:finance-leads")"#,
                FindingKind::GroupWithoutRota,
            ),
            (
                r#"@approvers("self") @rota("finance-oncall")"#,
                FindingKind::RotaWithoutGroup,
            ),
            (
                r#"@approvers("self") @approver_count("2")"#,
                FindingKind::TwoApproversNeedAGroup,
            ),
        ];
        for (annotations, expected) in cases {
            let text = approval_rule_with(annotations);
            let kinds = lint_team(&text);
            assert!(kinds.contains(&expected), "{annotations}: {kinds:?}");
            assert!(load_team(&text).is_err(), "{annotations}");
        }
    }

    fn only_hold(team: &TeamPolicy) -> HoldSpec {
        let holds: Vec<HoldSpec> = team
            .bundle
            .rules
            .values()
            .filter_map(|(_, kind)| match kind {
                RuleKind::Hold(spec) => Some(spec.clone()),
                RuleKind::Permit | RuleKind::Forbid => None,
            })
            .collect();
        assert_eq!(holds.len(), 1);
        holds.into_iter().next().unwrap()
    }

    #[test]
    fn approval_defaults_are_one_approver_and_compare_mode() {
        let team = load_team(&approval_rule_with(r#"@approvers("self")"#)).unwrap();
        assert_eq!(
            only_hold(&team),
            HoldSpec {
                approvers: Approvers::SelfUser,
                approver_count: ApproverCount::One,
                code_mode: CodeMode::Compare,
            }
        );
        let team = load_team(&approval_rule_with(
            r#"@approvers("group:finance-leads") @rota("finance-oncall") @code_mode("entry")"#,
        ))
        .unwrap();
        let spec = only_hold(&team);
        assert_eq!(spec.code_mode, CodeMode::Entry);
        assert_eq!(spec.approver_count, ApproverCount::One);
        assert_eq!(
            spec.approvers,
            Approvers::Group {
                group: GroupName::parse("finance-leads").unwrap(),
                rota: GroupName::parse("finance-oncall").unwrap(),
            }
        );
    }

    #[test]
    fn two_approvers_force_entry_mode() {
        let group =
            r#"@approvers("group:finance-leads") @rota("finance-oncall") @approver_count("2")"#;
        let team = load_team(&approval_rule_with(group)).unwrap();
        assert_eq!(only_hold(&team).code_mode, CodeMode::Entry);

        // An explicit compare mode is overridden, and lint says so.
        let text = approval_rule_with(&format!(r#"{group} @code_mode("compare")"#));
        assert_eq!(lint_team(&text), [FindingKind::CodeModeRaisedToEntry]);
        let team = load_team(&text).unwrap();
        assert_eq!(only_hold(&team).code_mode, CodeMode::Entry);
    }

    #[test]
    fn an_approval_rule_without_its_unless_clause_is_refused() {
        let no_clause = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource) when { context.boundary };
        "#;
        assert_eq!(
            errors(&lint_team(no_clause)),
            [&FindingKind::MissingApprovalClause]
        );
        assert!(load_team(no_clause).is_err());
    }

    #[test]
    fn an_approval_clause_for_another_rule_is_refused() {
        // Unqualified, another team's rule, the floor's rule, and another
        // rule of the same team: each would let one approval lift two rules.
        for other in ["x", "hr::x", "platform::x", "finance::y"] {
            let text = format!(
                r#"@id("x") @effect("require_approval") @approvers("self")
                   forbid (principal, action, resource) when {{ context.boundary }}
                   unless {{ context.approved_rules.contains("{other}") }};"#
            );
            let kinds = lint_team(&text);
            assert_eq!(
                errors(&kinds),
                [
                    &FindingKind::MissingApprovalClause,
                    &FindingKind::ApprovedRulesReference
                ],
                "{other}"
            );
        }
    }

    #[test]
    fn the_approval_clause_is_recognised_by_structure_not_by_text() {
        // The text of the clause inside a string literal is not the clause.
        let in_string = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource)
            when { context.mode == "unless { context.approved_rules.contains(\"finance::x\") }" };
        "#;
        assert_eq!(
            errors(&lint_team(in_string)),
            [&FindingKind::MissingApprovalClause]
        );

        // The same read written in a `when` clause is not the clause either:
        // there it would make the approval satisfy the rule, not lift it.
        let in_when = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource)
            when { context.approved_rules.contains("finance::x") };
        "#;
        assert_eq!(
            errors(&lint_team(in_when)),
            [
                &FindingKind::MissingApprovalClause,
                &FindingKind::ApprovedRulesReference
            ]
        );

        // A clause that is weaker than the standard one is not the clause.
        let widened = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource) when { context.boundary }
            unless { context.approved_rules.contains("finance::x") || context.high_assurance };
        "#;
        assert_eq!(
            errors(&lint_team(widened)),
            [
                &FindingKind::MissingApprovalClause,
                &FindingKind::ApprovedRulesReference
            ]
        );

        // The index spelling is the same structure and is accepted.
        let index = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource) when { context.boundary }
            unless { context["approved_rules"].contains("finance::x") };
        "#;
        assert_eq!(lint_team(index), []);
    }

    #[test]
    fn any_other_read_of_approved_rules_is_refused() {
        let reads = [
            // A permit that an approval of some rule would switch on.
            r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource)
               when { context.approved_rules.contains("finance::x") };"#,
            // A plain forbid that an approval would lift.
            r#"@id("f") forbid (principal, action, resource)
               unless { context.approved_rules.contains("finance::f") };"#,
            r#"@id("f") forbid (principal, action, resource)
               when { context["approved_rules"].contains("a") };"#,
            r#"@id("f") forbid (principal, action, resource)
               when { context.approved_rules.containsAny(["a", "b"]) };"#,
            r#"@id("f") forbid (principal, action, resource)
               when { context.approved_rules.isEmpty() };"#,
            r#"@id("f") forbid (principal, action, resource)
               when { context has approved_rules };"#,
            r#"@id("f") forbid (principal, action, resource)
               when { context has "approved_rules" };"#,
            r#"@id("f") forbid (principal, action, resource)
               when { ["a"].containsAll(context.approved_rules) };"#,
        ];
        for text in reads {
            let kinds = lint_team(text);
            assert!(
                kinds.contains(&FindingKind::ApprovedRulesReference),
                "{text}: {kinds:?}"
            );
            assert!(load_team(text).is_err(), "{text}");
        }

        // A second read inside an approval rule, beside its own clause.
        let second = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource)
            when { !context.approved_rules.contains("finance::y") }
            unless { context.approved_rules.contains("finance::x") };
        "#;
        assert_eq!(
            errors(&lint_team(second)),
            [&FindingKind::ApprovedRulesReference]
        );

        // The clause written twice is a second read.
        let twice = r#"
            @id("x") @effect("require_approval") @approvers("self")
            forbid (principal, action, resource) when { context.boundary }
            unless { context.approved_rules.contains("finance::x") }
            unless { context.approved_rules.contains("finance::x") };
        "#;
        assert_eq!(
            errors(&lint_team(twice)),
            [&FindingKind::ApprovedRulesReference]
        );
    }

    #[test]
    fn reads_that_hide_the_context_are_refused() {
        let cases = [
            // The record is copied, then read.
            (
                r#"@id("f") forbid (principal, action, resource)
                   when { {a: context}.a.approved_rules.contains("x") };"#,
                vec![
                    FindingKind::ApprovedRulesReference,
                    FindingKind::WholeContextUse,
                ],
            ),
            (
                r#"@id("f") forbid (principal, action, resource)
                   when { (if context.boundary then context else context).approved_rules.contains("x") };"#,
                vec![
                    FindingKind::ApprovedRulesReference,
                    FindingKind::WholeContextUse,
                ],
            ),
            // The whole record is compared, which reads every attribute.
            (
                r#"@id("f") forbid (principal, action, resource)
                   when { [context].contains(context) };"#,
                vec![FindingKind::WholeContextUse],
            ),
            (
                r#"@id("f") forbid (principal, action, resource)
                   when { context == context };"#,
                vec![FindingKind::WholeContextUse],
            ),
        ];
        for (text, expected) in cases {
            let kinds = lint_team(text);
            for kind in &expected {
                assert!(kinds.contains(kind), "{text}: {kinds:?}");
            }
            assert!(load_team(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_tool_argument_named_approved_rules_cannot_be_read() {
        // The walk matches the attribute name wherever it is read. That
        // refuses this harmless policy, which is the accepted cost of not
        // having to prove what an expression evaluates to.
        let text = r#"
            @id("f") forbid (principal, action, resource)
            when { context.input has approved_rules };
        "#;
        assert!(lint_team(text).contains(&FindingKind::ApprovedRulesReference));
    }

    #[test]
    fn ordinary_context_reads_are_not_flagged() {
        let text = r#"
            @id("f") forbid (principal, action, resource)
            when {
              context.tree.untrusted_content &&
              context.scope.contains("approved_rules") &&
              context.mode == "approved_rules" &&
              (if context.input has note then context.input.note == "context" else true)
            };
        "#;
        assert_eq!(lint_team(text), []);
    }

    #[test]
    fn an_unscoped_team_permit_is_refused() {
        let unscoped = r#"@id("all") permit (principal, action, resource);"#;
        assert_eq!(errors(&lint_team(unscoped)), [&FindingKind::UnscopedPermit]);
        assert!(load_team(unscoped).is_err());
        // An `unless` clause alone does not scope a permit.
        let unless_only =
            r#"@id("all") permit (principal, action, resource) unless { context.boundary };"#;
        assert_eq!(
            errors(&lint_team(unless_only)),
            [&FindingKind::UnscopedPermit]
        );

        for scoped in [
            r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource);"#,
            r#"@id("p") permit (principal == Tatarus::Agent::"spiffe://prod.example/ns/finance/sa/bot", action, resource);"#,
            r#"@id("p") permit (principal, action, resource == Tatarus::Tool::"erp/issue_refund");"#,
            r#"@id("p") permit (principal, action, resource) when { resource.namespace == "finance" };"#,
        ] {
            assert_eq!(
                errors(&lint_team(scoped)),
                Vec::<&FindingKind>::new(),
                "{scoped}"
            );
        }
    }

    #[test]
    fn a_permit_made_unscoped_by_a_constant_condition_is_refused() {
        // `when { true }` is a `when` clause, and it restricts nothing.
        for condition in [
            "when { true }",
            "when { !false }",
            "when { true && true }",
            "when { 1 == 1 }",
            "when { if true then true else false }",
            "when { true } when { true }",
            "unless { false }",
            "when { true } unless { false }",
        ] {
            let text = format!(r#"@id("all") permit (principal, action, resource) {condition};"#);
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::UnscopedPermit],
                "{condition}"
            );
            assert!(load_team(&text).is_err(), "{condition}");
        }

        // A scope that the schema allows anyway is no scope.
        for scope in [
            "principal is Tatarus::Agent, action, resource",
            "principal, action, resource is Tatarus::Tool",
            r#"principal, action in [Tatarus::Action::"tools/call", Tatarus::Action::"tools/list"], resource"#,
            r#"principal is Tatarus::Agent, action in [Tatarus::Action::"tools/list", Tatarus::Action::"tools/call"], resource is Tatarus::Tool"#,
        ] {
            let text = format!(r#"@id("all") permit ({scope}) when {{ true }};"#);
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::UnscopedPermit],
                "{scope}"
            );
            let without = format!(r#"@id("all") permit ({scope});"#);
            assert_eq!(
                errors(&lint_team(&without)),
                [&FindingKind::UnscopedPermit],
                "{scope}"
            );
        }

        // The controls: each of these constrains something.
        for scoped in [
            r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource) when { true };"#,
            r#"@id("p") permit (principal, action in [Tatarus::Action::"tools/call"], resource) when { true };"#,
            r#"@id("p") permit (principal, action, resource) when { action in [Tatarus::Action::"tools/call"] };"#,
            r#"@id("p") permit (principal, action, resource) when { principal is Tatarus::Agent && context.boundary };"#,
            r#"@id("p") permit (principal, action, resource) when { resource.backend == "erp" };"#,
            r#"@id("p") permit (principal, action, resource) when { true } when { context.boundary };"#,
            r#"@id("p") permit (principal, action, resource) when { true } unless { context.boundary };"#,
        ] {
            assert_eq!(
                errors(&lint_team(scoped)),
                Vec::<&FindingKind>::new(),
                "{scoped}"
            );
        }

        // Schema-guaranteed predicates in `when`/`unless` do not restrict the
        // permit and must still be refused as `UnscopedPermit`.
        for bypass in [
            r#"@id("all") permit (principal, action, resource) when { principal is Tatarus::Agent };"#,
            r#"@id("all") permit (principal, action, resource) when { resource is Tatarus::Tool };"#,
            r#"@id("all") permit (principal, action, resource) when { principal is Tatarus::Agent && resource is Tatarus::Tool };"#,
            r#"@id("all") permit (principal, action, resource) when { action in [Tatarus::Action::"tools/call", Tatarus::Action::"tools/list"] };"#,
            r#"@id("all") permit (principal, action, resource) unless { !(principal is Tatarus::Agent) };"#,
            r#"@id("all") permit (principal, action, resource) when { principal == principal };"#,
            r#"@id("all") permit (principal, action, resource) unless { resource != resource };"#,
        ] {
            assert_eq!(
                errors(&lint_team(bypass)),
                [&FindingKind::UnscopedPermit],
                "{bypass}"
            );
        }
    }

    #[test]
    fn known_limit_a_condition_that_is_true_for_every_request_but_is_not_a_constant_is_refused() {
        // Grok-6, TG-AUD-005, AG-AUD-028: Domain-bounded comparisons, excluded-middle
        // disjunctions, exhaustive action disjunctions, schema-required `has` checks,
        // reflexive pure paths, wildcard `like "*"`, and `containsAll([])` are all
        // detected and refused as `UnscopedPermit`.
        for condition in [
            "context.hops_left >= 0",
            "0 <= context.hops_left",
            "principal.trust_tier >= 0",
            "principal.trust_tier <= 3",
            "principal.autonomy_level >= 1",
            r#"context.mode == "gateway" || context.mode != "gateway""#,
            "context.sub_is_user || !context.sub_is_user",
            r#"action == Tatarus::Action::"tools/call" || action == Tatarus::Action::"tools/list""#,
            "principal has namespace",
            "context has tree.untrusted_content",
            "principal.namespace == principal.namespace",
            r#"decimal("1.0000") == decimal("1.0000")"#,
            "principal in principal",
            r#"principal.namespace like "*""#,
        ] {
            let text = format!(
                r#"@id("all") permit (principal, action, resource) when {{ {condition} }};"#
            );
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::UnscopedPermit],
                "{condition}"
            );
            assert!(load_team(&text).is_err(), "{condition}");
        }

        // Cedar also rejects empty set literals `[]` during schema validation;
        // verify our guard still flags `UnscopedPermit` in addition to Cedar's check.
        let empty_set_text = r#"@id("all") permit (principal, action, resource) when { context.scope.containsAll([]) };"#;
        assert!(
            errors(&lint_team(empty_set_text)).contains(&&FindingKind::UnscopedPermit),
            "containsAll([]) must still emit UnscopedPermit"
        );
        assert!(load_team(empty_set_text).is_err());

        // Literal decimal comparisons are true for every request and are not
        // a shape the constant folder reduces. They must not scope a head that
        // admits every principal, action and resource.
        for condition in [
            r#"decimal("1.0000") < decimal("2.0000")"#,
            r#"decimal("1.0000") <= decimal("9.0000")"#,
        ] {
            let text = format!(
                r#"@id("all") permit (principal, action, resource) when {{ {condition} }};"#
            );
            assert!(
                errors(&lint_team(&text)).contains(&&FindingKind::UnscopedPermit),
                "{condition}"
            );
        }
    }

    const FORBID_HEAD: &str =
        r#"forbid (principal, action == Tatarus::Action::"tools/call", resource)"#;

    #[test]
    fn a_forbid_that_reads_behind_has_and_stops_there_fails_open_and_is_refused() {
        // Strict validation accepts each of these: the read is guarded. Each
        // forbid does not match a request that leaves `note` out, so that
        // request is not stopped. Cedar would skip nothing and raise nothing:
        // the rule is simply false.
        for condition in [
            r#"when { context.input has note && context.input.note == "x" }"#,
            r#"when { if context.input has note then context.input.note == "x" else false }"#,
            r#"unless { if context.input has note then context.input.note == "x" else true }"#,
            r#"when { (context.input has note && context.input.note == "x") || (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("1.0000"))) }"#,
            r#"when { context.input has note } when { true }"#,
        ] {
            let text = format!(r#"@id("f") {FORBID_HEAD} {condition};"#);
            let findings = lint_team(&text);
            assert_eq!(
                errors(&findings),
                [&FindingKind::FailsOpenOnMissingValue],
                "{condition}: {findings:?}"
            );
            assert!(load_team(&text).is_err(), "{condition}");
            // The platform floor is held to the same rule.
            assert!(
                lint_floor(&text).contains(&FindingKind::FailsOpenOnMissingValue),
                "{condition}"
            );
        }
    }

    #[test]
    fn an_approval_rule_that_fails_open_on_a_missing_value_is_refused() {
        let text = r#"
            @id("refunds-over-500")
            @effect("require_approval")
            @approvers("group:finance-leads")
            @rota("finance-oncall")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
              context.input has amount_usd &&
              context.input.amount_usd.greaterThan(decimal("500.0000"))
            }
            unless { context.approved_rules.contains("finance::refunds-over-500") };
        "#;
        assert_eq!(
            errors(&lint_team(text)),
            [&FindingKind::FailsOpenOnMissingValue]
        );
        assert!(load_team(text).is_err());
        // The guarded form of the same rule is the one in `APPROVAL_RULE`.
        assert!(load_team(APPROVAL_RULE).is_ok());
    }

    #[test]
    fn a_forbid_that_matches_when_the_value_is_missing_loads() {
        for condition in [
            r#"when { if context.input has note then context.input.note == "x" else true }"#,
            r#"unless { context.input has note && context.input.note == "x" }"#,
            r#"when { (if context.input has note then context.input.note == "x" else true) || context.boundary }"#,
            "when { context.boundary }",
        ] {
            let text = format!(r#"@id("f") {FORBID_HEAD} {condition};"#);
            assert_eq!(
                errors(&lint_team(&text)),
                Vec::<&FindingKind>::new(),
                "{condition}"
            );
            assert!(load_team(&text).is_ok(), "{condition}");
        }
    }

    #[test]
    fn a_forbid_that_fails_open_for_some_missing_attributes_and_not_for_all_is_refused() {
        // Each rule matches when every attribute it tests is missing, and
        // does not match when only some of them are: a request that leaves out
        // `amount_usd` and keeps `note` (or leaves out two of three) is not
        // stopped. A check that assumed everything missing at once accepted
        // all of these.
        for condition in [
            r#"when { (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))) || !(context.input has note) }"#,
            r#"when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else !(context.input has note) }"#,
            r#"when { (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))) || (context.input has note && context.input.note == "x") || !(context.input has dry_run) }"#,
            r#"unless { (if context.input has amount_usd then context.input.amount_usd.lessThanOrEqual(decimal("500.0000")) else true) && context.input has note }"#,
        ] {
            let text = format!(r#"@id("f") {FORBID_HEAD} {condition};"#);
            let findings = lint_team(&text);
            assert_eq!(
                errors(&findings),
                [&FindingKind::FailsOpenOnMissingValue],
                "{condition}: {findings:?}"
            );
            assert!(load_team(&text).is_err(), "{condition}");
        }
    }

    #[test]
    fn a_forbid_that_matches_whenever_any_tested_attribute_is_missing_loads() {
        for condition in [
            r#"when { (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true) && (if context.input has note then context.input.note == "x" else true) }"#,
            r#"when { if context.input has amount_usd then (if context.input has note then context.input.note == "x" else true) else true }"#,
            r#"when { !(context.input has amount_usd) || !(context.input has note) }"#,
        ] {
            let text = format!(r#"@id("f") {FORBID_HEAD} {condition};"#);
            assert_eq!(
                errors(&lint_team(&text)),
                Vec::<&FindingKind>::new(),
                "{condition}"
            );
            assert!(load_team(&text).is_ok(), "{condition}");
        }
    }

    #[test]
    fn a_forbid_that_can_match_less_when_an_argument_is_left_out_is_refused() {
        // None of these is certainly inert, so the first check lets them pass:
        // each matches some request that carries the argument and does not
        // match the same request without it, whenever `context.boundary` (or
        // the second `has`) is false. The second check refuses them by shape.
        // The first two are the shapes in the post-merge review of PR 59.
        for condition in [
            r#"when { (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))) || context.boundary }"#,
            r#"when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else context.boundary }"#,
            // The `else` is a condition and not the literal `true`: with
            // `amount_usd` gone, the answer is the answer of the test of `note`.
            r#"when { if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else (if context.input has note then context.input.note == "x" else true) }"#,
            // A guarded `if` is there, and beside it another condition that
            // loses its truth when `note` is left out.
            r#"when { (if context.input has amount_usd then context.input.amount_usd.greaterThan(decimal("500.0000")) else true) && ((context.input has note && context.input.note == "x") || context.boundary) }"#,
            // `unless` mirrors `when`: the clause has to stay false, so the
            // `else` has to be `false`, and a condition there is not enough.
            r#"unless { if context.input has amount_usd then context.input.amount_usd.lessThanOrEqual(decimal("500.0000")) else context.boundary }"#,
            // An `unless` clause that becomes true when `note` is left out.
            r#"unless { !(context.input has note) && context.boundary }"#,
            // A correct rule, which this check does not show to be correct.
            r#"when { (context.input has note && context.input.note == "x") || !(context.input has note) }"#,
        ] {
            let text = format!(r#"@id("f") {FORBID_HEAD} {condition};"#);
            let findings = lint_team(&text);
            assert_eq!(
                errors(&findings),
                [&FindingKind::FailsOpenOnMissingValue],
                "{condition}: {findings:?}"
            );
            assert!(load_team(&text).is_err(), "{condition}");
        }
    }

    #[test]
    fn a_rule_that_tests_more_attributes_than_the_analysis_covers_is_refused() {
        // The analysis covers every combination of present and missing for
        // the attributes a rule tests, so the number is bounded. A rule over
        // the bound is not one the analysis could finish reading.
        let tests = |count: usize| -> String {
            (0..count)
                .map(|n| format!("context.input has k{n}"))
                .collect::<Vec<_>>()
                .join(" && ")
        };
        let not_inspectable = |count: usize| {
            let text = format!(r#"@id("f") {FORBID_HEAD} unless {{ {} }};"#, tests(count));
            lint_team(&text)
                .iter()
                .any(|finding| matches!(finding, FindingKind::NotInspectable(_)))
        };
        assert!(!not_inspectable(10));
        assert!(not_inspectable(11));
        assert!(not_inspectable(60));
    }

    #[test]
    fn a_permit_that_does_not_match_when_the_value_is_missing_loads() {
        // A permit that is skipped grants nothing, which is the safe side.
        let text = r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource)
            when { context.input has note && context.input.note == "x" };"#;
        assert_eq!(errors(&lint_team(text)), Vec::<&FindingKind>::new());
        assert!(load_team(text).is_ok());
    }

    #[test]
    fn a_permit_limited_by_an_unless_clause_that_reads_has_is_refused() {
        // P2 fix: a permit's `unless { has x && x > 100 }` grants a request
        // that leaves `x` out, because the `has` test is false and the clause
        // is not satisfied, lifting the restriction.
        for condition in [
            r#"unless { context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000")) }"#,
            r#"unless { context.input has note && context.input.note == "x" }"#,
            r#"unless { context.input has note }"#,
            r#"unless { if context.input has note then context.input.note == "x" else context.boundary }"#,
        ] {
            let text = format!(
                r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource) {condition};"#
            );
            let findings = lint_team(&text);
            assert!(
                findings.contains(&FindingKind::PermitUnlessFailsOpen),
                "{condition}: {findings:?}"
            );
            assert!(load_team(&text).is_err(), "{condition}");
        }
    }

    #[test]
    fn a_permit_limited_by_an_unless_clause_in_the_safe_form_loads() {
        // The safe form writes the limit as `when { if has x then ... else false }`.
        for (label, text) in [
            (
                "when-if-else-false",
                r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource)
                when { if context.input has amount_usd then context.input.amount_usd.lessThanOrEqual(decimal("500.0000")) else false };"#,
            ),
            (
                "unless-no-has",
                r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource)
                unless { context.boundary };"#,
            ),
            (
                "unless-if-has-else-true",
                r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource)
                unless { if context.input has note then context.input.note == "x" else true };"#,
            ),
            (
                "unless-negated-if-has-else-false",
                r#"@id("p") permit (principal, action == Tatarus::Action::"tools/call", resource)
                unless { !(if context.input has note then context.input.note != "x" else false) };"#,
            ),
        ] {
            assert_eq!(
                errors(&lint_team(text)),
                Vec::<&FindingKind>::new(),
                "{label}"
            );
            assert!(load_team(text).is_ok(), "{label}");
        }
    }

    #[test]
    fn a_has_test_on_something_that_is_not_a_path_is_refused_as_not_inspectable() {
        let text = format!(
            r#"@id("f") {FORBID_HEAD} when {{ (if context.boundary then context.input else context.input) has note }};"#
        );
        let kinds = lint_team(&text);
        assert!(
            kinds
                .iter()
                .any(|kind| matches!(kind, FindingKind::NotInspectable(_))),
            "{kinds:?}"
        );
        assert!(load_team(&text).is_err());
    }

    #[test]
    fn unknown_annotations_are_warnings_and_do_not_block_loading() {
        let text = r#"
            @id("p") @owner("alice") @reviewed
            permit (principal, action == Tatarus::Action::"tools/call", resource);
        "#;
        let kinds = lint_team(text);
        assert_eq!(
            kinds,
            [
                FindingKind::UnknownAnnotation("owner".to_owned()),
                FindingKind::UnknownAnnotation("reviewed".to_owned()),
            ]
        );
        assert!(
            kinds
                .iter()
                .all(|kind| kind.severity() == Severity::Warning)
        );
        assert!(load_team(text).is_ok());
    }

    #[test]
    fn a_rule_that_can_never_match_is_a_warning() {
        let text = r#"@id("never") forbid (principal, action, resource) when { false };"#;
        let kinds = lint_team(text);
        assert!(
            matches!(kinds.as_slice(), [FindingKind::ValidationWarning(message)] if message.contains("impossible")),
            "{kinds:?}"
        );
        assert!(load_team(text).is_ok());
    }

    #[test]
    fn a_floor_rule_that_can_never_match_is_refused() {
        // P7 fix: the floor is the safety net, and a rule that never applies
        // is a hole no team can fill.  For teams this remains a warning.
        let text = r#"@id("never") forbid (principal, action, resource) when { false };"#;
        let kinds = lint_floor(text);
        assert!(
            matches!(kinds.as_slice(), [FindingKind::FloorRuleNeverApplies(message)] if message.contains("impossible")),
            "{kinds:?}"
        );
        assert!(!errors(&kinds).is_empty());
        let schema = rich_schema();
        assert!(PlatformFloor::load(&source(&schema, text)).is_err());

        // For a team, the same rule is still only a warning.
        let team_kinds = lint_team(text);
        assert!(
            matches!(team_kinds.as_slice(), [FindingKind::ValidationWarning(message)] if message.contains("impossible")),
            "{team_kinds:?}"
        );
        assert!(errors(&team_kinds).is_empty());
    }

    #[test]
    fn templates_are_refused() {
        let text = r#"@id("t") permit (principal == ?principal, action, resource);"#;
        let kinds = lint_team(text);
        assert!(
            kinds.contains(&FindingKind::TemplateNotSupported),
            "{kinds:?}"
        );
        assert!(load_team(text).is_err());
    }

    #[test]
    fn oversized_and_overdeep_bundles_are_refused() {
        let schema = rich_schema();
        let big = " ".repeat(MAX_BUNDLE_BYTES + 1);
        let kinds: Vec<FindingKind> = lint(&team(), &source(&schema, &big))
            .into_iter()
            .map(|finding| finding.kind)
            .collect();
        assert_eq!(
            kinds,
            [FindingKind::TooLarge {
                bytes: MAX_BUNDLE_BYTES + 1,
                max: MAX_BUNDLE_BYTES
            }]
        );

        let deep = format!(
            r#"@id("deep") forbid (principal, action, resource) when {{ {}context.boundary{} }};"#,
            "(".repeat(MAX_POLICY_DEPTH * 4),
            ")".repeat(MAX_POLICY_DEPTH * 4)
        );
        let kinds = lint_team(&deep);
        assert!(
            matches!(kinds.as_slice(), [FindingKind::DoesNotParse(_)]),
            "{kinds:?}"
        );
    }

    #[test]
    fn too_many_policies_are_refused() {
        let mut text = String::new();
        for i in 0..=MAX_POLICIES {
            text.push_str(&format!(
                "@id(\"r{i}\") forbid (principal, action, resource) when {{ context.boundary }};\n"
            ));
        }
        let kinds = lint_team(&text);
        assert_eq!(
            kinds,
            [FindingKind::TooManyPolicies {
                count: MAX_POLICIES + 1,
                max: MAX_POLICIES
            }]
        );
    }

    // ---- The three known-bad patterns of the specification -----------------
    // Architecture specification, "How a rule asks for approval": "three
    // known-bad patterns: an operator that does not parse, a forbid that
    // reads an optional attribute without a guard, and a guard written with
    // ||, which the validator rejects."

    #[test]
    fn known_bad_pattern_an_operator_that_does_not_parse_is_refused_at_load() {
        let text = r#"
            @id("bad-operator")
            forbid (principal, action, resource) when { context.hops_left === 0 };
        "#;
        let err = load_team(text).unwrap_err();
        assert!(
            matches!(
                err.findings(),
                [Finding {
                    policy: None,
                    kind: FindingKind::DoesNotParse(_)
                }]
            ),
            "{err}"
        );
    }

    #[test]
    fn known_bad_pattern_a_forbid_that_reads_an_optional_attribute_without_a_guard_is_refused_at_load()
     {
        let text = r#"
            @id("unguarded")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when { context.input.amount_usd.greaterThan(decimal("500.0000")) };
        "#;
        let err = load_team(text).unwrap_err();
        assert!(!err.findings().is_empty());
        for finding in err.findings() {
            assert_eq!(
                finding.policy,
                Some(PolicyRef::Rule(
                    RuleId::parse("finance::unguarded").unwrap()
                ))
            );
            assert!(
                matches!(&finding.kind, FindingKind::Validation(message) if message.contains("optional attribute")),
                "{finding}"
            );
        }
    }

    #[test]
    fn known_bad_pattern_a_guard_written_with_or_is_refused_at_load() {
        // Verified against cedar-policy 4.15.0: the strict validator does
        // reject this form, as the specification says. The type checker
        // carries what `has` proved through `&&` and through if-then-else,
        // and not through a negation on the left of `||`.
        let text = r#"
            @id("or-guard")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
              !(context.input has amount_usd) ||
              context.input.amount_usd.greaterThan(decimal("500.0000"))
            };
        "#;
        let err = load_team(text).unwrap_err();
        assert!(!err.findings().is_empty());
        for finding in err.findings() {
            assert!(
                matches!(&finding.kind, FindingKind::Validation(message) if message.contains("optional attribute")),
                "{finding}"
            );
        }

        // The refusal does not depend on the spelling of the negation or on
        // the order of the operands: what the validator cannot prove is that
        // a positive `has` of the same path comes before the read.
        for refused in [
            r#"(context.input has amount_usd) == false || context.input.amount_usd.greaterThan(decimal("500.0000"))"#,
            r#"context.input.amount_usd.greaterThan(decimal("500.0000")) || !(context.input has amount_usd)"#,
        ] {
            let text = format!(
                r#"@id("or-guard") forbid (principal, action == Tatarus::Action::"tools/call", resource) when {{ {refused} }};"#
            );
            assert!(load_team(&text).is_err(), "{refused}");
        }
        // A disjunction whose read stays behind a positive `has` is correct,
        // and the validator accepts it. The loader refuses it for its shape:
        // it means what `if has x then <condition> else true` means, and the
        // loader accepts only that form. The finding is the one for a rule
        // that can fail to match, and it carries the form to write.
        for refused in [
            r#"(context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000"))) || !(context.input has amount_usd)"#,
            r#"!(context.input has amount_usd) || (context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("500.0000")))"#,
        ] {
            let text = format!(
                r#"@id("or-guard") forbid (principal, action == Tatarus::Action::"tools/call", resource) when {{ {refused} }};"#
            );
            assert_eq!(
                errors(&lint_team(&text)),
                [&FindingKind::FailsOpenOnMissingValue],
                "{refused}"
            );
            assert!(load_team(&text).is_err(), "{refused}");
        }

        // The guarded form the specification prescribes loads.
        let guarded = r#"
            @id("if-guard")
            forbid (principal, action == Tatarus::Action::"tools/call", resource)
            when {
              if context.input has amount_usd
              then context.input.amount_usd.greaterThan(decimal("500.0000"))
              else true
            };
        "#;
        assert!(load_team(guarded).is_ok());
    }

    #[test]
    fn other_validation_errors_are_refused() {
        for text in [
            // An attribute the schema does not declare.
            r#"@id("f") forbid (principal, action, resource) when { context.nope };"#,
            // A type error.
            r#"@id("f") forbid (principal, action, resource) when { context.hops_left == "2" };"#,
            // An action the schema does not declare.
            r#"@id("f") forbid (principal, action == Tatarus::Action::"resources/read", resource);"#,
            // An entity type the schema does not declare.
            r#"@id("f") forbid (principal is Tatarus::User, action, resource);"#,
            // A decimal literal with five places.
            r#"@id("f") forbid (principal, action, resource)
               when { context.input has amount_usd && context.input.amount_usd.greaterThan(decimal("1.00000")) };"#,
        ] {
            let kinds = lint_team(text);
            assert!(
                kinds
                    .iter()
                    .any(|kind| matches!(kind, FindingKind::Validation(_))),
                "{text}: {kinds:?}"
            );
            assert!(load_team(text).is_err(), "{text}");
        }
    }

    #[test]
    fn load_and_lint_agree() {
        let schema = rich_schema();
        let bundles = [
            String::new(),
            SCOPED_PERMIT.to_owned(),
            format!("{SCOPED_PERMIT}{APPROVAL_RULE}"),
            r#"@id("all") permit (principal, action, resource);"#.to_owned(),
            r#"@id("p") @x permit (principal, action == Tatarus::Action::"tools/call", resource);"#
                .to_owned(),
            "not cedar".to_owned(),
        ];
        for text in &bundles {
            let src = source(&schema, text);
            let has_error = lint(&team(), &src)
                .iter()
                .any(|finding| finding.severity() == Severity::Error);
            let loaded = TeamPolicy::load(Namespace::parse("finance").unwrap(), &src);
            assert_eq!(loaded.is_err(), has_error, "{text}");
        }
    }

    #[test]
    fn a_load_error_lists_every_error_and_no_warning() {
        let text = r#"
            @note("x") permit (principal, action == Tatarus::Action::"tools/call", resource);
            @id("f") @effect("soft") forbid (principal, action, resource) when { context.boundary };
        "#;
        let err = load_team(text).unwrap_err();
        let kinds: Vec<&FindingKind> = err.findings().iter().map(|f| &f.kind).collect();
        assert_eq!(
            kinds,
            [&FindingKind::MissingId, &FindingKind::UnknownEffect]
        );
        assert!(
            err.to_string()
                .starts_with("policy bundle refused with 2 error(s)")
        );
    }

    fn is_printable_ascii(text: &str) -> bool {
        text.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
    }

    #[test]
    fn diagnostics_do_not_carry_control_characters() {
        // A raw control character is refused before Cedar reads the text, and
        // the finding names it by code point without printing it.
        let text = "@id(\"x\") forbid (principal, action, resource) when { context.mode == \"\u{1b}[31m\" === 1 };";
        let kinds = lint_team(text);
        let [
            kind @ FindingKind::OutsidePrintableAscii {
                codepoint: 0x1b,
                line: 1,
                column: 71,
            },
        ] = kinds.as_slice()
        else {
            panic!("{kinds:?}");
        };
        assert!(is_printable_ascii(&kind.to_string()), "{kind}");

        // Written as an escape the text is plain ASCII. Cedar's message about
        // the string that results quotes the character itself, and the finding
        // must not.
        let text = r#"@id("x") forbid (principal, action, resource) when { context.mode == "a\u{202e}b" };"#;
        let kinds = lint_team(text);
        let [FindingKind::MisleadingText(message)] = kinds.as_slice() else {
            panic!("{kinds:?}");
        };
        assert!(is_printable_ascii(message), "{message:?}");
    }

    #[test]
    fn the_json_form_of_the_approval_clause_is_what_cedar_produces() {
        // Pins the exact JSON shape this module compares against. If a Cedar
        // upgrade changes the shape, this test fails before any bundle does.
        let policy = Policy::parse(
            None,
            r#"forbid (principal, action, resource)
               unless { context.approved_rules.contains("finance::x") };"#,
        )
        .unwrap();
        let json = policy.to_json().unwrap();
        let conditions = json.get("conditions").unwrap().as_array().unwrap();
        assert_eq!(
            conditions,
            &[approval_clause(&RuleId::parse("finance::x").unwrap())]
        );
    }

    #[test]
    fn the_walk_counts_reads_in_every_spelling() {
        let facts = |condition: &str| {
            let policy = Policy::parse(
                None,
                format!("forbid (principal, action, resource) when {{ {condition} }};"),
            )
            .unwrap();
            condition_facts(&policy.to_json().unwrap(), None).unwrap()
        };
        assert_eq!(
            facts("context.approved_rules.isEmpty()").approved_rules_reads,
            1
        );
        assert_eq!(
            facts(r#"context["approved_rules"].isEmpty()"#).approved_rules_reads,
            1
        );
        assert_eq!(facts("context has approved_rules").approved_rules_reads, 1);
        assert_eq!(
            facts("context.input has approved_rules.x").approved_rules_reads,
            1
        );
        assert_eq!(
            facts("context.input has x.approved_rules").approved_rules_reads,
            1
        );
        assert_eq!(facts("principal.approved_rules").approved_rules_reads, 1);
        assert_eq!(
            facts(
                "context.approved_rules.contains(\"a\") && context.approved_rules.contains(\"b\")"
            )
            .approved_rules_reads,
            2
        );
        let clean = facts("context.tree.sensitive_data && context.input has note");
        assert_eq!(clean.approved_rules_reads, 0);
        assert_eq!(clean.whole_context_uses, 0);
        assert!(clean.has_when);
        assert_eq!(facts("[context, context].isEmpty()").whole_context_uses, 2);
        assert_eq!(facts("{a: {b: context}}.a has b").whole_context_uses, 1);
    }
}
