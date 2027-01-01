//! Request, decision, assessment, reload, and audit record types for
//! [`crate::DecisionEngine`].

use std::collections::BTreeSet;
use std::sync::Arc;

use serde_json::Value as JsonValue;
use tatarus_approval::VerifiedTaskGrant as VerifiedAuthority;
use tatarus_behaviour_detector::Anomaly;
use tatarus_core::{
    ActionClasses, Effect, EnforcementMode, KeyCustody, Namespace, OperationId, Reason, Refusal,
    RouteId, ScopeName, Sha256Digest, Stage, Subject, TaintView, TicketId, TraceId, Txn,
};
use tatarus_pep::{Allowed, EchoedTag, EngineAnswer, EngineReply, Pending, Target};
use tatarus_policy::{
    BundleVersion, Denial, Holds, PolicyAction, Principal, Tool, VerifiedApprovals,
};
use tatarus_registry::Registry;
use tatarus_schema::CompiledSchema;

use crate::advisor::{AdvisorFailure, AdvisorHold};
use crate::budget::{BudgetDenyReason, OutageShare};
use crate::engine::EngineAllowed;

/// Request submitted to [`crate::DecisionEngine::evaluate_call`].
pub struct EngineCallRequest<'a> {
    /// Tenant isolation key (`DEP-031`).
    pub tenant_id: &'a str,
    /// Trace ID propagated into refusals and receipts.
    pub trace_id: &'a TraceId,
    /// Delegation tree (`Txn`) identifier (`DEP-246`).
    pub txn: &'a Txn,
    /// Authenticated caller principal (from mTLS + Registry).
    pub principal: Principal,
    /// Dispatches use `ToolsCall`. Evaluate `ToolsList` directly in policy
    /// when simulating listing visibility without releasing a request.
    pub action: PolicyAction,
    /// Registry-authoritative tool metadata including [`ActionClasses`] (`RMP-050`).
    pub tool: Tool,
    /// Compiled Gate 4 argument schema for `tool`.
    pub schema: &'a CompiledSchema,
    /// Raw JSON request arguments bytes parsed via RFC 8785 strict canonical parser.
    pub raw_arguments_json: &'a [u8],
    /// Per-argument data zones JSON object (`{"arg": 1|2|3}`).
    pub arg_zones: JsonValue,
    /// Authenticated user subject (`RMP-053`).
    pub sub: Subject,
    /// Optional pod UID for per-replica budget scoping (`IDN-039`).
    pub pod: Option<tatarus_core::PodUid>,
    /// Verified token scopes.
    pub scope: BTreeSet<ScopeName>,
    /// Delegation tree taint state.
    pub tree_taint: TaintView,
    /// Registry snapshot captured for this request, after signature and version checks.
    pub registry: Arc<Registry>,
    /// The route the call arrived on. The Engine reads the route's signed
    /// behaviour thresholds from `registry`. `None` for an enforcement point
    /// that has no route; a route the snapshot does not hold is refused, and
    /// a gateway call naming no route is refused when the snapshot holds a
    /// route to the tool's backend, so a signed tightening cannot be dropped
    /// by omission.
    pub route: Option<&'a RouteId>,
    /// The final transport message. It must carry exactly the validated arguments.
    pub request_payload: &'a [u8],
    /// Authority independently verified by the workflow or owner verifier.
    pub task_grant: Option<VerifiedAuthority>,
    /// Enforcement point mode.
    pub mode: EnforcementMode,
    /// Whether high-assurance mode is active.
    pub high_assurance: bool,
    /// Remaining delegation hops.
    pub hops_left: u8,
    /// Signing key custody class.
    pub key_custody: KeyCustody,
    /// Pre-verified human approvals bound to this exact request.
    pub approved_rules: VerifiedApprovals,
    /// Estimated budget units to reserve before dispatch.
    pub estimated_budget_units: u64,
    /// Current Valkey connectivity / per-node outage share (`DEP-154`).
    pub outage_share: OutageShare,
    /// Request hint. Only [`crate::DecisionEngine::with_advisor`] or
    /// [`crate::DecisionEngine::set_advisor`] determines whether permitted or
    /// held calls consult the advisor.
    pub consult_advisor: bool,
    /// Operation identifier for allowed dispatch.
    pub operation_id: OperationId,
    /// Resolved PEP dispatch target.
    pub target: Target,
    /// Optional approval ticket ID to attach when held.
    pub hold_ticket_id: Option<TicketId>,
}

impl EngineCallRequest<'_> {
    pub(crate) fn refusal(&self, reason: Reason, stage: Stage) -> Refusal {
        Refusal::new(reason, stage).with_trace(self.trace_id.clone())
    }

    pub(crate) fn deny(&self, reason: Reason, stage: Stage) -> EngineDecision {
        EngineDecision::Deny {
            refusal: self.refusal(reason, stage),
            policy_denial: None,
        }
    }
}

/// Summary kind recorded on every [`EngineDecisionRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedOutcome {
    /// Call passed validation, policy, advisor, budget, behaviour and task-grant checks.
    Allow,
    /// Validation, policy, advisor, behaviour or task grant denied the call.
    /// [`EngineDecisionRecord::anomaly`] identifies a behaviour threshold denial.
    Deny,
    /// Call was held for human approval.
    Hold,
    /// Call was refused due to identity budget or tree call cap (HTTP 429).
    BudgetExhausted,
    /// External advisor failed closed (HTTP 503).
    Outage,
}

/// Structured audit record emitted for every Engine evaluation (`RMP-050`, `RMP-062`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineDecisionRecord {
    /// Tenant identifier.
    pub tenant_id: String,
    /// Registry-authoritative action classes recorded verbatim (`RMP-050`).
    pub action_classes: ActionClasses,
    /// Registry-authoritative effect.
    pub effect: Effect,
    /// Version of the platform floor the call was judged under.
    pub floor_version: BundleVersion,
    /// Outcome classification.
    pub outcome: RecordedOutcome,
    /// Signed grant considered by the decision, when present and valid.
    pub task_grant_digest: Option<Sha256Digest>,
    /// Canonical input digest when Cedar issued a permit, even if a later gate refused.
    pub input_digest: Option<Sha256Digest>,
    /// Elapsed Cedar policy evaluation latency in microseconds (`RMP-062`).
    pub policy_eval_micros: u64,
    /// The behaviour threshold that denied the call, when the deny came from the
    /// fixed-threshold detector (`THR-050`).
    pub anomaly: Option<Anomaly>,
}

/// Outcome of [`crate::DecisionEngine::evaluate_call`].
pub enum EngineDecision {
    /// Call is allowed; carries unforgeable [`tatarus_policy::Permit`] and budget
    /// [`tatarus_pep::Reservation`].
    Allow(Box<EngineAllowed>),
    /// Call is denied at Gate 4 (validation) or Gate 5 (authorization).
    Deny {
        /// Canonical refusal for the caller.
        refusal: Refusal,
        /// Optional Cedar [`Denial`] detail when Cedar refused.
        policy_denial: Option<Box<Denial>>,
    },
    /// Call is held for human approval (`POL-015`).
    Hold {
        /// Canonical refusal (`ApprovalRequired` or `ApprovalPendingGroup`).
        refusal: Refusal,
        /// Cedar holds (if held by Cedar).
        cedar_holds: Option<Holds>,
        /// Advisor hold (rule and approver specification) when narrowed by the external advisor.
        advisor_hold: Option<Box<AdvisorHold>>,
        /// Optional ticket ID for PEP `Pending` replies.
        ticket: Option<TicketId>,
    },
    /// Call exceeded identity budget or tree call cap (HTTP `429` + `Retry-After`, `LIFE-199`).
    BudgetDenied {
        /// Canonical refusal with `Retry-After`.
        refusal: Refusal,
        /// Budget refusal detail.
        detail: BudgetDenyReason,
    },
    /// External advisor timed out or failed closed (HTTP `503` + `Retry-After`).
    Outage {
        /// Canonical refusal (`DependencyUnavailable`).
        refusal: Refusal,
        /// Advisor failure reason.
        failure: AdvisorFailure,
    },
}

/// Non-mutating pre-dispatch policy assessment produced by
/// [`crate::SharedEngine::assess_for_approval`].
///
/// Runs Gate 4 (canonical argument validation, schema projection, `arg_zones`,
/// `RecordCheck`, `VerifiedTaskGrant` assessment, and exact `policy_version`
/// digest computation) plus Gate 5a (Cedar) and Gate 5b (external advisor)
/// without mutating budgets, behaviour counters, open operations, or durable
/// grant counters.
pub enum ApprovalAssessment {
    /// Policy already permits the call under the active grant and rules.
    Allow {
        /// Exact policy bundle version digest enforced by Gate 5 at dispatch.
        policy_version: Sha256Digest,
    },
    /// Cedar and/or the external advisor hold the call for human approval.
    Hold {
        /// Exact policy bundle version digest enforced by Gate 5 at dispatch.
        policy_version: Sha256Digest,
        /// Cedar holds, when Cedar held the call.
        cedar_holds: Option<Holds>,
        /// Advisor hold, when the external advisor narrowed to a hold.
        advisor_hold: Option<Box<AdvisorHold>>,
    },
    /// Call is refused by Gate 4, Cedar, or the external advisor.
    Deny {
        /// Canonical refusal.
        refusal: Refusal,
    },
    /// External advisor timed out or was unavailable (fail-closed, retryable).
    Outage {
        /// Canonical refusal (`DependencyUnavailable`).
        refusal: Refusal,
    },
}

/// Outcome of a validated in-place [`tatarus_policy::PolicyStore`] hot swap on
/// [`crate::DecisionEngine::replace_policy_store`] or
/// [`crate::SharedEngine::replace_policy_store`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyStoreSwap {
    /// Previously active platform floor version.
    pub previous_floor: BundleVersion,
    /// Newly installed platform floor version.
    pub next_floor: BundleVersion,
}

/// Why an in-place [`tatarus_policy::PolicyStore`] hot swap was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyReloadError {
    /// The replacement policy store targets a different trust domain.
    #[error("policy store trust domain mismatch")]
    TrustDomainMismatch,
    /// The replacement platform floor version is lower than the currently active floor version.
    #[error("platform floor version rollback refused ({next} < {current})")]
    FloorRollback {
        /// Currently active floor version.
        current: u64,
        /// Rejected replacement floor version.
        next: u64,
    },
    /// A team policy bundle present in both stores moved backward in version.
    #[error("team policy rollback refused for namespace `{namespace}` ({next} < {current})")]
    TeamRollback {
        /// Team namespace whose bundle regressed.
        namespace: Namespace,
        /// Currently active bundle version.
        current: u64,
        /// Rejected replacement bundle version.
        next: u64,
    },
    /// The shared engine lock or durable accounting journal was poisoned.
    #[error(transparent)]
    Poisoned(#[from] crate::EnginePoisoned),
}

/// Complete Engine evaluation output pairing the [`EngineDecision`] with its
/// [`EngineDecisionRecord`] (`RMP-050`).
pub struct EvaluationOutput {
    /// The enforcement decision.
    pub decision: EngineDecision,
    /// Receipt record capturing exact [`ActionClasses`] (`RMP-050`) and Cedar latency (`RMP-062`).
    pub record: EngineDecisionRecord,
}

impl EvaluationOutput {
    /// Converts this Engine outcome into a [`tatarus_pep::EngineReply`] bound to `tag`.
    #[must_use]
    pub fn into_pep_reply(self, tag: EchoedTag) -> EngineReply<EngineAllowed> {
        let answer = match self.decision {
            EngineDecision::Allow(allowed) => EngineAnswer::Allow(Allowed {
                request_digest: allowed.request_digest(),
                policy_version: allowed.policy_version(),
                registry_version: allowed.registry_version(),
                operation: allowed.operation().clone(),
                target: allowed.target.clone(),
                payload: *allowed,
            }),
            EngineDecision::Deny { refusal, .. }
            | EngineDecision::BudgetDenied { refusal, .. }
            | EngineDecision::Outage { refusal, .. } => EngineAnswer::Refuse(refusal),
            EngineDecision::Hold {
                refusal, ticket, ..
            } => {
                if let Some(ticket) = ticket {
                    EngineAnswer::Pause(Pending { refusal, ticket })
                } else {
                    // `AG-AUD-034` / `AG-AUD-070`: `EngineAnswer::Refuse` MUST NOT carry a
                    // pause-only reason (`ApprovalRequired` / `ApprovalPendingGroup`); if a
                    // caller invokes `into_pep_reply` without minting/attaching a `TicketId`,
                    // fail closed explicitly as `Reason::PolicyError` at `Stage::Authorize`.
                    let mut err_refusal = Refusal::new(Reason::PolicyError, Stage::Authorize);
                    if let Some(trace_id) = refusal.trace_id {
                        err_refusal = err_refusal.with_trace(trace_id);
                    }
                    EngineAnswer::Refuse(err_refusal)
                }
            }
        };
        EngineReply { tag, answer }
    }
}

// Only stages actually reached can contribute these fields. Derive the recorded
// outcome from the final decision so a new decision cannot silently diverge.
pub(crate) struct EvaluationFacts {
    pub(crate) floor_version: BundleVersion,
    pub(crate) task_grant_digest: Option<Sha256Digest>,
    pub(crate) input_digest: Option<Sha256Digest>,
    pub(crate) policy_eval_micros: u64,
    pub(crate) anomaly: Option<Anomaly>,
}

impl EvaluationFacts {
    pub(crate) const fn new(floor_version: BundleVersion) -> Self {
        Self {
            floor_version,
            task_grant_digest: None,
            input_digest: None,
            policy_eval_micros: 0,
            anomaly: None,
        }
    }

    pub(crate) fn finish(
        self,
        req: &EngineCallRequest<'_>,
        decision: EngineDecision,
    ) -> EvaluationOutput {
        let outcome = match &decision {
            EngineDecision::Allow(_) => RecordedOutcome::Allow,
            EngineDecision::Deny { .. } => RecordedOutcome::Deny,
            EngineDecision::Hold { .. } => RecordedOutcome::Hold,
            EngineDecision::BudgetDenied { .. } => RecordedOutcome::BudgetExhausted,
            EngineDecision::Outage { .. } => RecordedOutcome::Outage,
        };
        EvaluationOutput {
            decision,
            record: EngineDecisionRecord {
                tenant_id: req.tenant_id.to_owned(),
                action_classes: req.tool.classes.clone(),
                effect: req.tool.effect,
                floor_version: self.floor_version,
                outcome,
                task_grant_digest: self.task_grant_digest,
                input_digest: self.input_digest,
                policy_eval_micros: self.policy_eval_micros,
                anomaly: self.anomaly,
            },
        }
    }
}
