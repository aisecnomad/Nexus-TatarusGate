//! What the evaluator answers: allow, deny or require approval, each with the
//! trace of how the answer was reached.
//!
//! Architecture specification, "How the stages compose".

use tatarus_core::{BackendName, Namespace, Reason, RuleId, SpiffeId, ToolName};

use crate::approval::Hold;
use crate::bundle::{BundleOwner, BundleVersion};
use crate::input::PolicyAction;

/// The answer to one request.
///
/// There is no fourth state and no error variant: a failure anywhere in the
/// evaluation is a [`Decision::Deny`] with the reason `policy_error`.
#[derive(Debug, PartialEq, Eq)]
pub enum Decision {
    /// The floor forbids nothing, every applicable team permits, and no rule
    /// holds the call.
    Allow(Permit),
    /// The call is refused. No approval can change that.
    Deny(Denial),
    /// The call would be allowed if every rule in the set were approved, and
    /// is refused until then.
    RequireApproval(Holds),
}

/// Proof that policy allowed one call.
///
/// Only [`evaluate`](crate::evaluate) creates a value of this type. It has no
/// public constructor, its fields are private, and it implements neither
/// `Default`, `Clone` nor `Deserialize`, so code that holds a `Permit` holds
/// the result of an evaluation and not a value assembled from parts.
///
/// A struct literal does not compile outside this crate, because the fields
/// are private:
///
/// ```compile_fail,E0451
/// use tatarus_policy::{Permit, PolicyAction, Trace};
/// fn forge(
///     principal: tatarus_core::SpiffeId,
///     backend: tatarus_core::BackendName,
///     tool: tatarus_core::ToolName,
///     trace: Trace,
/// ) -> Permit {
///     Permit {
///         principal,
///         action: PolicyAction::ToolsCall,
///         backend,
///         tool,
///         rules: Vec::new(),
///         trace,
///     }
/// }
/// ```
///
/// The constructor is private to the crate as well:
///
/// ```compile_fail,E0624
/// use tatarus_policy::{Permit, PolicyAction, Trace};
/// fn forge(
///     principal: tatarus_core::SpiffeId,
///     backend: tatarus_core::BackendName,
///     tool: tatarus_core::ToolName,
///     trace: Trace,
/// ) -> Permit {
///     Permit::new(principal, PolicyAction::ToolsCall, backend, tool, Vec::new(), trace)
/// }
/// ```
///
/// Neither does a default value:
///
/// ```compile_fail,E0277
/// let forged: tatarus_policy::Permit = Default::default();
/// ```
///
/// Nor a value read from bytes:
///
/// ```compile_fail,E0277
/// let forged: tatarus_policy::Permit = serde_json::from_str("{}").unwrap();
/// ```
///
/// Nor a copy of one that exists:
///
/// ```compile_fail,E0308
/// fn duplicate(permit: &tatarus_policy::Permit) -> tatarus_policy::Permit {
///     permit.clone()
/// }
/// ```
///
/// The same code shape compiles when it only reads a permit, which shows that
/// the examples above fail for the stated reason and not for a missing
/// import:
///
/// ```
/// fn read(permit: &tatarus_policy::Permit) -> usize {
///     permit.rules().len()
/// }
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Permit {
    principal: SpiffeId,
    action: PolicyAction,
    backend: BackendName,
    tool: ToolName,
    rules: Vec<RuleId>,
    trace: Trace,
}

impl Permit {
    pub(crate) fn new(
        principal: SpiffeId,
        action: PolicyAction,
        backend: BackendName,
        tool: ToolName,
        rules: Vec<RuleId>,
        trace: Trace,
    ) -> Self {
        Self {
            principal,
            action,
            backend,
            tool,
            rules,
            trace,
        }
    }

    /// The actor the call was allowed for.
    #[must_use]
    pub fn principal(&self) -> &SpiffeId {
        &self.principal
    }

    /// The action that was allowed.
    #[must_use]
    pub fn action(&self) -> PolicyAction {
        self.action
    }

    /// The backend of the tool the call was allowed on.
    #[must_use]
    pub fn backend(&self) -> &BackendName {
        &self.backend
    }

    /// The tool the call was allowed on.
    #[must_use]
    pub fn tool(&self) -> &ToolName {
        &self.tool
    }

    /// The permit rules that matched, over every applicable team, sorted.
    #[must_use]
    pub fn rules(&self) -> &[RuleId] {
        &self.rules
    }

    /// The version of the platform floor that was evaluated.
    #[must_use]
    pub fn floor_version(&self) -> BundleVersion {
        self.trace.floor_version
    }

    /// The version of each team bundle that was evaluated.
    #[must_use]
    pub fn team_versions(&self) -> &[(Namespace, BundleVersion)] {
        &self.trace.team_versions
    }
}

/// A refusal, with what an operator needs to find its cause.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Denial {
    detail: DenialDetail,
    deciding_rule: Option<RuleId>,
    trace: Trace,
}

impl Denial {
    pub(crate) fn new(detail: DenialDetail, deciding_rule: Option<RuleId>, trace: Trace) -> Self {
        Self {
            detail,
            deciding_rule,
            trace,
        }
    }

    /// The reason code to report: `policy_denied` when policy was evaluated
    /// and refuses the call, `policy_error` when the evaluation could not be
    /// completed as intended.
    #[must_use]
    pub fn reason(&self) -> Reason {
        self.detail.reason()
    }

    /// The rule that decided: the forbid that matched, or the rule whose
    /// evaluation failed. `None` when no single rule is the cause.
    #[must_use]
    pub fn deciding_rule(&self) -> Option<&RuleId> {
        self.deciding_rule.as_ref()
    }

    /// The internal cause. It is meant for receipts and operators. Show a
    /// caller the reason code and the deciding rule, not this.
    #[must_use]
    pub fn detail(&self) -> &DenialDetail {
        &self.detail
    }
}

/// Why a call was denied, in more detail than the reason code.
///
/// No variant carries text taken from the request or from a Cedar error
/// message: those can repeat argument values, and this value is written to
/// receipts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DenialDetail {
    /// The principal's SPIFFE ID does not have the form
    /// `/ns/<namespace>/sa/<service-account>`, so the team whose policy
    /// governs it is unknown. A tenant is never guessed.
    PrincipalWithoutNamespace,
    /// `input` or `arg_zones` is not a JSON object, or is nested deeper or
    /// holds more values than the request limits allow.
    ArgumentsOutOfBounds(BoundsFault),
    /// The request does not have the shape the schema declares.
    RequestInvalid(RequestFault),
    /// A policy raised an error while it was evaluated. Cedar on its own
    /// skips such a policy; here the whole request is denied.
    EvaluationError(EvaluationErrorKind),
    /// Cedar's answer for one stage did not have one of the shapes this
    /// library accepts.
    UnexpectedEngineResponse,
    /// A rule still holds the call when its own approval is assumed. An
    /// approval could never lift it, so nobody is asked.
    ApprovalDoesNotLiftHold,
    /// No policy bundle is loaded for a namespace whose team must permit the
    /// call.
    NoBundle {
        /// The namespace without a bundle.
        namespace: Namespace,
    },
    /// A forbid without `@effect("require_approval")` matched.
    Forbidden,
    /// No permit of this team matched.
    NoPermit {
        /// The namespace whose team does not permit the call.
        namespace: Namespace,
    },
}

impl DenialDetail {
    /// The reason code for this cause.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        match self {
            Self::PrincipalWithoutNamespace
            | Self::ArgumentsOutOfBounds(_)
            | Self::RequestInvalid(_)
            | Self::EvaluationError(_)
            | Self::UnexpectedEngineResponse
            | Self::ApprovalDoesNotLiftHold => Reason::PolicyError,
            Self::NoBundle { .. } | Self::Forbidden | Self::NoPermit { .. } => Reason::PolicyDenied,
        }
    }
}

/// Which bound `input` or `arg_zones` broke.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BoundsFault {
    /// The value is not a JSON object.
    NotAnObject,
    /// The value is nested deeper than the request limit.
    TooDeep,
    /// The two values together hold more JSON values than the request limit.
    TooManyValues,
}

/// Which part of the request did not fit the schema.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestFault {
    /// The principal or the resource entity, or a name built into this
    /// library.
    Entities,
    /// The context could not be built: a value has no Cedar form (a float, a
    /// null) or an extension value such as a decimal is malformed.
    Context,
    /// The request does not match the schema: an argument the schema does
    /// not declare, or a value of another type than declared.
    Schema,
}

/// The kind of error a policy raised while it was evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EvaluationErrorKind {
    /// The policy read an entity that is not in the request.
    EntityDoesNotExist,
    /// The policy read an attribute that the entity or record does not have.
    AttributeDoesNotExist,
    /// An operand had the wrong type.
    TypeError,
    /// Integer arithmetic overflowed.
    IntegerOverflow,
    /// An extension function was not found, was given the wrong number of
    /// arguments or failed, such as `decimal("x")`.
    ExtensionFunction,
    /// The expression was nested too deeply to evaluate.
    RecursionLimit,
    /// An error that cannot occur for a policy this library loaded: a
    /// template slot without a value or a residual expression.
    Internal,
}

/// The rules that hold a call. Never empty.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holds {
    first: Hold,
    rest: Vec<Hold>,
    trace: Trace,
}

impl Holds {
    /// Builds the set from its first hold and the others, sorted by rule.
    /// Taking the first one apart is what makes an empty set impossible.
    pub(crate) fn new(first: Hold, rest: Vec<Hold>, trace: Trace) -> Self {
        Self { first, rest, trace }
    }

    /// The first hold in rule order.
    #[must_use]
    pub fn first(&self) -> &Hold {
        &self.first
    }

    /// Every hold, in rule order. The request needs an approval for each one:
    /// an approval of one rule never lifts another.
    pub fn iter(&self) -> impl Iterator<Item = &Hold> {
        std::iter::once(&self.first).chain(self.rest.iter())
    }

    /// How many rules hold the call. At least 1.
    #[must_use]
    pub fn count(&self) -> usize {
        self.rest.len().saturating_add(1)
    }

    /// Whether the given rule is one of those that hold the call.
    #[must_use]
    pub fn contains(&self, rule: &RuleId) -> bool {
        self.iter().any(|hold| hold.rule() == rule)
    }
}

/// Which policies a stage evaluated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StageKind {
    /// The forbids and approval rules of the platform floor.
    FloorForbids,
    /// The forbids and approval rules of one team.
    TeamForbids,
    /// The permits of one team.
    TeamPermits,
}

/// One rule whose evaluation raised an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuleFailure {
    /// The rule that failed.
    pub rule: RuleId,
    /// The kind of error.
    pub kind: EvaluationErrorKind,
}

/// What one stage of one evaluation found.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StageTrace {
    /// Which policies were evaluated.
    pub kind: StageKind,
    /// The bundle they belong to.
    pub owner: BundleOwner,
    /// The version of that bundle.
    pub version: BundleVersion,
    /// The rules whose conditions were satisfied, sorted.
    pub satisfied: Vec<RuleId>,
    /// The rules whose evaluation raised an error, sorted by rule.
    pub errored: Vec<RuleFailure>,
    /// Whether Cedar's answer for this stage had a shape this library does
    /// not accept.
    pub unexpected_response: bool,
}

/// One evaluation of every stage against one set of approvals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PassTrace {
    /// The rules treated as approved in this evaluation, sorted. In the
    /// first pass these are the verified approvals of the request. In the
    /// second pass the rules that hold the call are added, to find out
    /// whether approving them would lead to an allow.
    pub approved: Vec<RuleId>,
    /// The stages in the order they were evaluated: the floor, then each
    /// applicable team's forbids and permits.
    pub stages: Vec<StageTrace>,
}

/// How a decision was reached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    /// The version of the platform floor in the store.
    pub floor_version: BundleVersion,
    /// The teams whose policy applies to the request and the version of each
    /// bundle: the team of the principal first, then the team of the resource
    /// when it is another one. A team without a bundle is not listed.
    pub team_versions: Vec<(Namespace, BundleVersion)>,
    /// The evaluations that ran. Empty when the request was denied before
    /// any policy was evaluated, one pass for most requests, and two when at
    /// least one rule holds the call.
    pub passes: Vec<PassTrace>,
}

/// The full internal trace of a decision: which rules were satisfied at each
/// stage, which raised an error, and which bundle versions were evaluated.
#[must_use]
pub fn explain(decision: &Decision) -> &Trace {
    match decision {
        Decision::Allow(permit) => &permit.trace,
        Decision::Deny(denial) => &denial.trace,
        Decision::RequireApproval(holds) => &holds.trace,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_denial_detail_maps_to_one_of_the_two_policy_reasons() {
        let namespace = Namespace::parse("finance").unwrap();
        let errors = [
            DenialDetail::PrincipalWithoutNamespace,
            DenialDetail::ArgumentsOutOfBounds(BoundsFault::TooDeep),
            DenialDetail::RequestInvalid(RequestFault::Schema),
            DenialDetail::EvaluationError(EvaluationErrorKind::TypeError),
            DenialDetail::UnexpectedEngineResponse,
            DenialDetail::ApprovalDoesNotLiftHold,
        ];
        for detail in errors {
            assert_eq!(detail.reason(), Reason::PolicyError, "{detail:?}");
        }
        let denials = [
            DenialDetail::NoBundle {
                namespace: namespace.clone(),
            },
            DenialDetail::Forbidden,
            DenialDetail::NoPermit { namespace },
        ];
        for detail in denials {
            assert_eq!(detail.reason(), Reason::PolicyDenied, "{detail:?}");
        }
    }
}
