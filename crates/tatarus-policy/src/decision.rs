//! What the evaluator answers: allow, deny or require approval, each with the
//! trace of how the answer was reached.
//!
//! Architecture specification, "How the stages compose".

use serde_json::Value;
use tatarus_core::{
    BackendName, Namespace, Reason, RuleId, Sha256Digest, SpiffeId, TaintFlags, ToolName,
};

use crate::approval::Hold;
use crate::bundle::{BundleOwner, BundleVersion};
use crate::evaluate::PolicyStore;
use crate::input::{DecisionInput, PolicyAction};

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

/// Proof that policy allowed one call, bound to the request that was
/// evaluated.
///
/// Only [`evaluate`](crate::evaluate) creates a value of this type. It has no
/// public constructor, its fields are private, and it implements neither
/// `Default`, `Clone` nor `Deserialize`, so code that holds a `Permit` holds
/// the result of an evaluation and not a value assembled from parts.
///
/// # What a permit covers
///
/// A permit records what it was issued for: the principal, the action, the
/// tool with its namespace and backend, the arg-zone record and the
/// effective taint of the tree the call was decided under, the versions of
/// the floor and of each team bundle that decided, and the SHA-256 digest of
/// the canonical form (RFC 8785) of the whole [`DecisionInput`] that was
/// evaluated: the arguments, their zones, the scopes, the taint, the
/// approvals and every other fact policy read. [`Permit::covers`] compares
/// each recorded fact with the input it is given and recomputes the digest;
/// it is `false` for any difference. [`Permit::issued_under`] compares the
/// recorded bundle versions with a store's.
///
/// **The dispatcher must call [`Permit::authorizes`] (which is
/// [`Permit::covers`] and [`Permit::issued_under`]) on the exact request it
/// forwards and the store in force, immediately before it forwards it, and
/// must refuse to forward when it returns `false`.** Without that call a permit proves only that
/// some request for this tool was allowed. A permit for a refund of 5 does
/// not cover a refund of 50 000, and a permit for a `tools/list` does not
/// cover a `tools/call`; `covers` is what tells them apart.
///
/// `covers` binds the permit to a [`DecisionInput`], not to wire bytes. The
/// caller must build the input that it passes to `covers` from the request
/// it forwards, by the same code that built the input it passed to
/// [`evaluate`](crate::evaluate), and must not forward arguments that it did
/// not put into `input`. Object member order does not matter, because the
/// digest is taken over the canonical form. An input without a canonical
/// form (a float, an integer beyond 2^53 - 1) is denied by `evaluate`, and
/// is never covered.
///
/// A struct literal does not compile outside this crate, because the fields
/// are private:
///
/// ```compile_fail,E0451
/// use tatarus_policy::{Permit, PolicyAction, Trace};
/// fn forge(
///     principal: tatarus_core::SpiffeId,
///     namespace: tatarus_core::Namespace,
///     backend: tatarus_core::BackendName,
///     tool: tatarus_core::ToolName,
///     input_digest: tatarus_core::Sha256Digest,
///     trace: Trace,
/// ) -> Permit {
///     Permit {
///         principal,
///         action: PolicyAction::ToolsCall,
///         namespace,
///         backend,
///         tool,
///         arg_zones: Box::new(serde_json::json!({})),
///         taint: tatarus_core::TaintFlags::CLEAN,
///         input_digest,
///         rules: Vec::new(),
///         trace: Box::new(trace),
///     }
/// }
/// ```
///
/// The constructor is private to the crate as well:
///
/// ```compile_fail,E0624
/// use tatarus_policy::{DecisionInput, Permit, Trace};
/// fn forge(input: &DecisionInput, digest: tatarus_core::Sha256Digest, trace: Trace) -> Permit {
///     Permit::new(input, digest, Vec::new(), trace)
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
    namespace: Namespace,
    backend: BackendName,
    tool: ToolName,
    arg_zones: Box<Value>,
    taint: TaintFlags,
    input_digest: Sha256Digest,
    rules: Vec<RuleId>,
    /// Boxed, with the arg-zone record, so that a permit stays small enough
    /// to be one variant of the decision types that carry it by value.
    trace: Box<Trace>,
}

impl Permit {
    /// Records what the input the permit is issued for carries. `input_digest`
    /// is the digest of that same input; the caller has computed it, so that
    /// an input without a canonical form is refused before a permit exists.
    pub(crate) fn new(
        input: &DecisionInput,
        input_digest: Sha256Digest,
        rules: Vec<RuleId>,
        trace: Trace,
    ) -> Self {
        Self {
            principal: input.principal.id.clone(),
            action: input.action,
            namespace: input.resource.namespace.clone(),
            backend: input.resource.backend.clone(),
            tool: input.resource.name.clone(),
            arg_zones: Box::new(input.context.arg_zones.clone()),
            taint: input.context.tree.effective(),
            input_digest,
            rules,
            trace: Box::new(trace),
        }
    }

    /// Whether this permit was issued for exactly this input.
    ///
    /// Compares the principal, the action, the tool with its namespace and
    /// backend, the arg-zone record and the effective taint that the permit
    /// recorded with the input's, then recomputes the digest of the canonical
    /// form of `input` and compares it with the one recorded when the request
    /// was evaluated. It is `false` for any difference in those, or in the
    /// arguments, scopes, approvals or any other fact that policy reads, and
    /// `false` for an input that has no canonical form. The recorded facts
    /// are compared on their own and not only through the digest, so that
    /// a difference in one of them is refused whatever the digest says.
    ///
    /// The dispatcher must call this on the input built from the exact
    /// request it forwards, and must not forward the request when it returns
    /// `false`. See the type's documentation. Whether the store that issued
    /// the permit is still the one in force is [`issued_under`](Self::issued_under).
    #[must_use]
    pub fn covers(&self, input: &DecisionInput) -> bool {
        self.principal == input.principal.id
            && self.action == input.action
            && self.namespace == input.resource.namespace
            && self.backend == input.resource.backend
            && self.tool == input.resource.name
            && self.taint == input.context.tree.effective()
            && *self.arg_zones == input.context.arg_zones
            && input
                .digest()
                .is_ok_and(|digest| digest == self.input_digest)
    }

    /// Whether the permit was issued by policy of the versions this store
    /// holds: the same floor version and, for every team that decided, the
    /// same team bundle version.
    ///
    /// A store is replaced as a whole when a bundle is published, so a permit
    /// issued under the previous store may rest on a rule that no longer
    /// exists. A dispatcher that holds the permit across a store replacement
    /// checks this beside [`covers`](Self::covers). It is `false` for a
    /// permit no team decided, which `evaluate` never issues.
    ///
    /// It is also `false` for a store of another trust domain than the
    /// principal's, which could not have issued the permit.
    #[must_use]
    pub fn issued_under(&self, store: &PolicyStore) -> bool {
        !self.trace.team_versions.is_empty()
            && store.trust_domain().as_str() == self.principal.trust_domain()
            && self.trace.floor_version == store.floor_version()
            && self
                .trace
                .team_versions
                .iter()
                .all(|(namespace, version)| store.team_version(namespace) == Some(*version))
    }

    /// Whether this permit allows forwarding exactly this input under the
    /// policy this store holds: [`issued_under`](Self::issued_under) the
    /// store and [`covers`](Self::covers) the input. This is the one check a
    /// dispatcher makes immediately before it forwards; it is `false` when
    /// any recorded fact, the digest or a bundle version differs.
    #[must_use]
    pub fn authorizes(&self, store: &PolicyStore, input: &DecisionInput) -> bool {
        self.issued_under(store) && self.covers(input)
    }

    /// The digest of the canonical form of the input that was evaluated, for
    /// receipts. Decide whether to forward a request with
    /// [`covers`](Self::covers), not by comparing this value.
    #[must_use]
    pub fn input_digest(&self) -> Sha256Digest {
        self.input_digest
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

    /// The namespace of the tool the call was allowed on.
    #[must_use]
    pub fn namespace(&self) -> &Namespace {
        &self.namespace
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

    /// The arg-zone record of the request that was allowed, as the caller
    /// recorded it: the zone of each argument whose zone was recorded.
    #[must_use]
    pub fn arg_zones(&self) -> &Value {
        &self.arg_zones
    }

    /// The effective taint of the tree the call was decided under. An
    /// unknown taint record was decided as fully tainted and is recorded so.
    #[must_use]
    pub fn taint(&self) -> TaintFlags {
        self.taint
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
    /// evaluation failed. `None` when no single rule is the cause. It is meant
    /// for receipts and operators: a rule's identifier names a rule of the
    /// policy, so it is not shown to the caller.
    #[must_use]
    pub fn deciding_rule(&self) -> Option<&RuleId> {
        self.deciding_rule.as_ref()
    }

    /// The internal cause. It is meant for receipts and operators. A caller is
    /// shown the reason code and nothing else: the cause and the deciding rule
    /// each say which part of the policy refused the call, and a caller that
    /// can read them while it varies a request can map the policy.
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
    /// The principal's trust domain is not the one the policy store was
    /// built for. The namespace of an ID is meaningful only inside its own
    /// trust domain, so no team's policy is applied to such a principal.
    ForeignTrustDomain,
    /// A rule holds the call for approval by the user in `sub` (`@approvers
    /// ("self")`), and `sub` is not a user. Nobody could resolve that ticket,
    /// and it would occupy a slot of the tree's pending limit until it
    /// expired, so the call is refused instead.
    SelfApprovalWithoutUser,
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
    /// A rule holds the call for approval by the user in `sub` (`@approvers
    /// ("self")`) while the tree's taint has `untrusted_content` set. Content
    /// nobody trusted to instruct the tree may be what asked for the call,
    /// and the user it would deceive is the user such a hold would ask, so
    /// that user's approval does not count on this tree. A rule that names
    /// no other approver is refused rather than asked.
    SelfApprovalUnderUntrustedContent,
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
            | Self::ForeignTrustDomain
            | Self::SelfApprovalWithoutUser
            | Self::ArgumentsOutOfBounds(_)
            | Self::RequestInvalid(_)
            | Self::EvaluationError(_)
            | Self::UnexpectedEngineResponse
            | Self::ApprovalDoesNotLiftHold
            | Self::SelfApprovalUnderUntrustedContent => Reason::PolicyError,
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
    /// The request has no canonical form, so an allow could not be bound to
    /// it: a number that is not an integer, or an integer beyond 2^53 - 1 in
    /// magnitude.
    NotCanonical,
    /// `arg_zones` names an argument that the request does not carry, or gives
    /// an argument something other than the zone 1, 2 or 3.
    Zones,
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
            DenialDetail::ForeignTrustDomain,
            DenialDetail::SelfApprovalWithoutUser,
            DenialDetail::RequestInvalid(RequestFault::NotCanonical),
            DenialDetail::ArgumentsOutOfBounds(BoundsFault::TooDeep),
            DenialDetail::RequestInvalid(RequestFault::Schema),
            DenialDetail::EvaluationError(EvaluationErrorKind::TypeError),
            DenialDetail::UnexpectedEngineResponse,
            DenialDetail::ApprovalDoesNotLiftHold,
            DenialDetail::SelfApprovalUnderUntrustedContent,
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
