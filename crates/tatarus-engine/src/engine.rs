//! Phase 2 Local Decision Engine orchestrating Gate 4 (`tatarus-schema`),
//! Gate 5 (`tatarus-policy` + restrict-only [`PolicyAdvisorPort`] +
//! identity-keyed [`BudgetLedger`] + fixed-threshold [`BehaviourMonitor`]),
//! action-class receipt recording, and [`tatarus_pep::EngineReply`] bridging
//! (`RMP-048`, `RMP-050`, `RMP-053`, `RMP-062`, `LIFE-147`, `LIFE-199`,
//! `MED-166`, `MED-167`, `THR-050`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Instant;

use crate::grant::{self, GrantCounter, RecordCheck};
use tatarus_approval::VerifiedTaskGrant as VerifiedAuthority;
use tatarus_registry::Registry;

use serde_json::{Map as JsonMap, Value as JsonValue};
use tatarus_behaviour_detector::{Anomaly, CallRecord, Profile, Verdict};
use tatarus_core::{
    ActionClasses, DataZone, Effect, EnforcementMode, KeyCustody, ManualClock, Namespace,
    OperationId, Outcome, Reason, Refusal, ScopeName, Sha256Digest, Stage, Subject, TaintView,
    TicketId, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_inspection::{ArgZoneIndex, ValueKind};
use tatarus_pep::{
    Allowed, EchoedTag, EngineAnswer, EngineReply, Pending, Reservation, Target, TargetKind,
};
use tatarus_policy::{
    Approvers, CallContext, Decision, DecisionInput, Denial, DispatchBinding, Holds, Permit,
    PolicyAction, PolicyStore, Principal, Tool, VerifiedApprovals, evaluate,
};
use tatarus_schema::{CompiledSchema, project};

use crate::advisor::{AdvisorFailure, AdvisorHold, AdvisorVerdict, PolicyAdvisorPort};
use crate::behaviour::{
    BehaviourMonitor, BehaviourMonitorError, anomaly_reason, anomaly_retry_after_secs,
    call_signature, tree_identity,
};
use crate::budget::{BudgetDenyReason, BudgetKey, BudgetLedger, OutageShare, StreamBudgetVerdict};
use crate::envelope::{AuthorizedDispatch, DispatchSeal, EnvelopeError};
use crate::task_grant::{
    TaskGrantError, TaskGrantReservation, TaskGrantTracker, VerifiedTaskGrant,
};

/// Derives a validated Cedar `arg_zones` JSON object (`{"arg": 1|2|3}`) directly from
/// canonical JSON tool arguments and a [`tatarus_inspection::ArgZoneIndex`] (`NTG-SWARM-033`, `L-151-2`).
///
/// # Errors
/// Returns [`Reason::InvalidArguments`] if `raw_arguments_json` fails RFC 8785 strict JSON
/// parsing or is not a top-level JSON object.
pub fn derive_arg_zones(
    raw_arguments_json: &[u8],
    index: &ArgZoneIndex,
    key: &HmacKey,
) -> Result<JsonValue, Reason> {
    let parsed = tatarus_canon::parse(raw_arguments_json, &tatarus_canon::Limits::DEFAULT)
        .map_err(|_| Reason::InvalidArguments)?;
    let tatarus_canon::Value::Object(entries) = parsed else {
        return Err(Reason::InvalidArguments);
    };
    let mut out = JsonMap::with_capacity(entries.len());
    for (name, val) in &entries {
        let zone = resolve_canon_value_zone(val, index, key);
        out.insert((*name).to_owned(), JsonValue::from(zone.as_number()));
    }
    Ok(JsonValue::Object(out))
}

fn resolve_canon_value_zone(
    value: &tatarus_canon::Value,
    index: &ArgZoneIndex,
    key: &HmacKey,
) -> DataZone {
    let mut worst: Option<DataZone> = None;
    let mut stack = vec![value];
    while let Some(cur) = stack.pop() {
        let z = match cur {
            tatarus_canon::Value::String(s) => {
                index.resolve(key, s, ValueKind::Generic).effective_zone
            }
            tatarus_canon::Value::Null
            | tatarus_canon::Value::Bool(_)
            | tatarus_canon::Value::Number(_) => index.unmatched_zone(),
            tatarus_canon::Value::Array(items) => {
                if items.is_empty() {
                    index.unmatched_zone()
                } else {
                    stack.extend(items.iter());
                    continue;
                }
            }
            tatarus_canon::Value::Object(fields) => {
                if fields.is_empty() {
                    index.unmatched_zone()
                } else {
                    stack.extend(fields.iter().map(|(_, v)| v));
                    continue;
                }
            }
        };
        worst = Some(match worst {
            Some(prev) => prev.combine(z),
            None => z,
        });
    }
    worst.unwrap_or_else(|| index.unmatched_zone())
}

fn validate_arg_zones(arg_zones: &JsonValue, projected_input: &JsonValue) -> bool {
    let Some(zone_obj) = arg_zones.as_object() else {
        return false;
    };
    let Some(in_map) = projected_input.as_object() else {
        return false;
    };
    if !in_map.keys().all(|k| zone_obj.contains_key(k)) {
        return false;
    }
    for (k, v) in zone_obj {
        let Some(num) = v.as_u64() else {
            return false;
        };
        if !(1..=3).contains(&num) {
            return false;
        }
        if !in_map.contains_key(k) {
            return false;
        }
    }
    true
}

const fn target_kind_rank(kind: TargetKind) -> u8 {
    match kind {
        TargetKind::Model => 0,
        TargetKind::Tool => 1,
        TargetKind::Agent => 2,
    }
}

fn validate_and_merge_target(tool: &Tool, supplied: &Target) -> Option<Target> {
    let derived_kind = if tool.agentic {
        TargetKind::Agent
    } else {
        TargetKind::Tool
    };
    if target_kind_rank(supplied.kind) < target_kind_rank(derived_kind)
        || supplied.effect < tool.effect
        || !tool.classes.iter().all(|c| supplied.classes.contains(c))
    {
        return None;
    }
    let mut merged_classes: Vec<_> = tool.classes.iter().collect();
    for c in supplied.classes.iter() {
        if !tool.classes.contains(c) {
            merged_classes.push(c);
        }
    }
    Some(Target {
        audience: supplied.audience.clone(),
        kind: supplied.kind,
        classes: ActionClasses::from_recorded(Some(&merged_classes)),
        effect: supplied.effect.max(tool.effect),
    })
}

fn hold_refusal_reason(cedar_holds: Option<&Holds>, advisor_hold: Option<&AdvisorHold>) -> Reason {
    let cedar_group = cedar_holds.is_some_and(|holds| {
        holds
            .iter()
            .any(|h| matches!(h.approvers(), Approvers::Group { .. }))
    });
    let advisor_group =
        advisor_hold.is_some_and(|h| matches!(h.approvers, Approvers::Group { .. }));
    if cedar_group || advisor_group {
        Reason::ApprovalPendingGroup
    } else {
        Reason::ApprovalRequired
    }
}

/// Request submitted to [`DecisionEngine::evaluate_call`].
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
    /// Whether an external policy advisor should be consulted on permitted or held calls.
    pub consult_advisor: bool,
    /// Operation identifier for allowed dispatch.
    pub operation_id: OperationId,
    /// Resolved PEP dispatch target.
    pub target: Target,
    /// Optional approval ticket ID to attach when held.
    pub hold_ticket_id: Option<TicketId>,
}

/// Summary kind recorded on every [`EngineDecisionRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedOutcome {
    /// Call passed Gate 4, Gate 5 Cedar + advisor, budget, and behaviour checks.
    Allow,
    /// Call was denied by Gate 4 schema, Gate 5 Cedar floor/team, advisor, or the
    /// behaviour detector ([`EngineDecisionRecord::anomaly`] says which threshold).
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
    /// Outcome classification.
    pub outcome: RecordedOutcome,
    /// Signed grant considered by the decision, when present and valid.
    pub task_grant_digest: Option<Sha256Digest>,
    /// Canonical input digest when Gate 4 succeeded and Cedar evaluated the call.
    pub input_digest: Option<Sha256Digest>,
    /// Elapsed Cedar policy evaluation latency in microseconds (`RMP-062`).
    pub policy_eval_micros: u64,
    /// The behaviour threshold that denied the call, when the deny came from the
    /// fixed-threshold detector (`THR-050`).
    pub anomaly: Option<Anomaly>,
}

/// A single Engine decision. Neither its permit nor its decision input can be
/// replaced or handed to a second operation.
///
/// ```compile_fail,E0616
/// fn split(allowed: tatarus_engine::EngineAllowed) {
///     let _ = (allowed.permit, allowed.decision_input);
/// }
/// ```
pub struct EngineAllowed {
    pub(crate) permit: Permit,
    pub(crate) decision_input: DecisionInput,
    binding: DispatchBinding,
    pub(crate) reservation: Reservation,
    pub(crate) target: Target,
    pub(crate) payload: Vec<u8>,
    // Retain the exact bounds in force when the Engine evaluated this operation.
    pub(crate) dispatch_grant: Option<Arc<VerifiedTaskGrant>>,
    authority_deadline: Option<UnixMillis>,
}

impl AsRef<[u8]> for EngineAllowed {
    fn as_ref(&self) -> &[u8] {
        &self.payload
    }
}

impl EngineAllowed {
    /// Redeem the permit against the active store and seal the exact bytes and
    /// destination evaluated by the Engine into a single-use dispatch.
    ///
    /// # Errors
    /// Returns [`EnvelopeError`] if redemption fails or the dispatch would
    /// exceed either the verified task authority or a registered tree limit.
    pub fn into_authorized_dispatch(
        self,
        store: &PolicyStore,
        seal: DispatchSeal,
        now: UnixMillis,
    ) -> Result<AuthorizedDispatch, EnvelopeError> {
        AuthorizedDispatch::seal_from_allowed(self, store, seal, now)
    }

    /// Active budget reservation to settle or release.
    #[must_use]
    pub const fn reservation(&self) -> Reservation {
        self.reservation
    }

    /// Authorized operation.
    #[must_use]
    pub const fn operation(&self) -> &OperationId {
        &self.binding.operation
    }

    /// Registry-resolved dispatch target.
    #[must_use]
    pub const fn target(&self) -> &Target {
        &self.target
    }

    /// Registry version captured at evaluation.
    #[must_use]
    pub const fn registry_version(&self) -> u64 {
        self.binding.registry_version
    }

    /// Digest of the bytes that may be sent.
    #[must_use]
    pub const fn request_digest(&self) -> Sha256Digest {
        self.binding.request_digest
    }

    /// Digest of the exact version map of the evaluated bundles.
    #[must_use]
    pub const fn policy_version(&self) -> Sha256Digest {
        self.binding.policy_version
    }

    /// Verified task grant to record before dispatch.
    #[must_use]
    pub const fn task_grant_digest(&self) -> Option<Sha256Digest> {
        self.decision_input.context.task_grant.digest
    }

    /// Exclusive deadline for both dispatch paths. A registered tree limit
    /// may shorten but can never extend the signed task authority.
    #[must_use]
    pub fn grant_deadline(&self) -> Option<UnixMillis> {
        self.authority_deadline
            .into_iter()
            .chain(self.dispatch_grant.as_ref().map(|g| g.grant().expires_at))
            .min()
    }

    /// Exact versions of the platform and applicable team bundles.
    #[must_use]
    pub fn policy_bundle_versions(&self) -> Option<BTreeMap<Namespace, u64>> {
        permit_versions(&self.permit)
    }

    /// Recheck this permit against the exact request that will be forwarded.
    #[must_use]
    pub fn covers(&self, req: &EngineCallRequest<'_>) -> bool {
        let ctx = &self.decision_input.context;
        self.operation() == &req.operation_id
            && self.binding.txn == *req.txn
            && self.target == req.target
            && self.registry_version() == req.registry.version()
            && self.binding.registry_digest == *req.registry.digest()
            && self.payload == req.request_payload
            && self.decision_input.resource == req.tool
            && self.decision_input.principal == req.principal
            && self.decision_input.action == req.action
            && ctx.sub == req.sub
            && ctx.scope == req.scope
            && ctx.tree == req.tree_taint
            && ctx.arg_zones == req.arg_zones
            && ctx.mode == req.mode
            && ctx.high_assurance == req.high_assurance
            && ctx.hops_left == req.hops_left
            && ctx.key_custody == req.key_custody
            && ctx.approved_rules == req.approved_rules
            && ctx
                .task_grant
                .digest
                .is_none_or(|h| req.task_grant.as_ref().is_some_and(|g| g.digest() == h))
            && tatarus_canon::parse(req.raw_arguments_json, &tatarus_canon::Limits::DEFAULT)
                .is_ok_and(|value| {
                    payload_matches(req, &value)
                        && project(req.schema, &value)
                            .is_ok_and(|projected| projected.into_json() == ctx.input)
                })
            && self.permit.covers(&self.decision_input)
    }
}

fn permit_versions(permit: &Permit) -> Option<BTreeMap<Namespace, u64>> {
    let platform = Namespace::parse("platform").ok()?;
    let mut versions = BTreeMap::from([(platform, permit.floor_version().0)]);
    for (team, version) in permit.team_versions() {
        if versions.insert(team.clone(), version.0).is_some() {
            return None;
        }
    }
    Some(versions)
}

fn versions_digest(versions: &BTreeMap<Namespace, u64>) -> Option<Sha256Digest> {
    Some(tatarus_crypto::sha256(
        &tatarus_canon::canonical_bytes_of(versions).ok()?,
    ))
}

fn is_bare_arguments(arguments: &tatarus_canon::Value) -> bool {
    arguments.as_object().is_some()
        && arguments.get("jsonrpc").is_none()
        && arguments.get("method").is_none()
}

// The in-process adapter sends the argument bytes directly. An MCP adapter
// must supply the final JSON-RPC message, including the exact tool identity.
fn payload_matches(req: &EngineCallRequest<'_>, arguments: &tatarus_canon::Value) -> bool {
    if req.request_payload == req.raw_arguments_json {
        // Never treat a protocol envelope as bare arguments to a different
        // tool, even when an adapter supplies the same bytes in both slots.
        return is_bare_arguments(arguments);
    }
    let Ok(message) = tatarus_canon::parse(req.request_payload, &tatarus_canon::Limits::DEFAULT)
    else {
        return false;
    };
    let Some(params) = message.get("params") else {
        return false;
    };
    message
        .get("jsonrpc")
        .and_then(tatarus_canon::Value::as_str)
        == Some("2.0")
        && message.get("method").and_then(tatarus_canon::Value::as_str) == Some("tools/call")
        && params.get("name").and_then(tatarus_canon::Value::as_str) == Some(req.tool.name.as_str())
        && params.get("arguments") == Some(arguments)
}

fn dispatch_binding(
    req: &EngineCallRequest<'_>,
    arguments: &tatarus_canon::Value,
    store: &PolicyStore,
) -> Option<DispatchBinding> {
    let backend = req.registry.backend_by_name(&req.tool.backend)?;
    let tool = req.registry.tool(&req.tool.backend, &req.tool.name)?;
    let agent = req.registry.agent_by_spiffe_id(&req.principal.id)?;
    if req.action != PolicyAction::ToolsCall
        || req.target.audience.as_ref() != Some(&backend.resource)
        || backend.namespace != req.tool.namespace
        || backend.agentic() != req.tool.agentic
        || backend.trust_tier() != req.tool.server_trust_tier
        || tool.action_classes() != req.tool.classes
        || tool.effect() != req.tool.effect
        || (tool.effect() != Effect::ReadOnly
            && tool
                .action_classes()
                .contains(tatarus_core::ActionClass::InternalRecord)
            && tool.record_argument.is_none())
        || !agent
            .grants
            .iter()
            .any(|grant| grant.backend == backend.name && grant.scopes.contains(&tool.scope))
        || agent.name != req.principal.entry
        || agent.trust_tier() != req.principal.trust_tier
        || agent.autonomy_level() != req.principal.autonomy_level
        || !payload_matches(req, arguments)
    {
        return None;
    }
    let platform = Namespace::parse("platform").ok()?;
    let mut versions = BTreeMap::from([(platform, store.floor_version().0)]);
    let teams = BTreeSet::from([req.principal.id.namespace()?, backend.namespace.clone()]);
    for team in teams {
        let version = store.team_version(&team)?;
        if versions.insert(team, version.0).is_some() {
            return None;
        }
    }
    Some(DispatchBinding {
        txn: req.txn.clone(),
        operation: req.operation_id.clone(),
        audience: backend.resource.clone(),
        registry_version: req.registry.version(),
        registry_digest: *req.registry.digest(),
        policy_version: versions_digest(&versions)?,
        request_digest: tatarus_crypto::sha256(req.request_payload),
    })
}

/// Outcome of [`DecisionEngine::evaluate_call`].
pub enum EngineDecision {
    /// Call is allowed; carries unforgeable [`Permit`] and budget [`Reservation`].
    Allow(Box<EngineAllowed>),
    /// Call is denied at Gate 4 (schema/projection) or Gate 5 (policy/advisor).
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

/// One allowed call that has not been closed: its budget reservation, optional
/// task-grant reservation, and the delegation tree whose in-flight count it holds.
#[derive(Debug, PartialEq, Eq)]
struct OpenOperation {
    reservation: Reservation,
    tree: Txn,
    task_grant: Option<TaskGrantReservation>,
}

/// Phase 2 Local Decision Engine (`engine` component).
pub struct DecisionEngine {
    policy_store: PolicyStore,
    budgets: BudgetLedger,
    open_operations: BTreeMap<OperationId, OpenOperation>,
    // Index only trees with open operations. Detector history is evictable.
    open_by_tree: BTreeMap<Txn, u32>,
    /// Whether Gate 5b consults the advisor. This is deployment configuration.
    /// [`EngineCallRequest::consult_advisor`] does not turn it on or off.
    advisor_required: bool,
    /// Fixed-threshold behaviour detector, always on (`THR-050`). Its profile is
    /// deployment configuration; a request cannot choose it.
    behaviour: BehaviourMonitor,
    /// Explicit bounded task grants per delegation tree (`#238`, `RC-4`).
    task_grants: TaskGrantTracker,
    grant_counter: Option<Arc<dyn GrantCounter>>,
    record_check: Option<Arc<dyn RecordCheck>>,
}

impl DecisionEngine {
    /// Constructs a new [`DecisionEngine`] from a validated [`PolicyStore`] and [`BudgetLedger`].
    #[must_use]
    pub const fn new(policy_store: PolicyStore, budgets: BudgetLedger) -> Self {
        Self {
            policy_store,
            budgets,
            open_operations: BTreeMap::new(),
            open_by_tree: BTreeMap::new(),
            advisor_required: false,
            behaviour: BehaviourMonitor::with_default_profile(),
            task_grants: TaskGrantTracker::new(),
            grant_counter: None,
            record_check: None,
        }
    }

    /// Register an additional limit on a delegation tree (`#238`, `RC-4`).
    /// This check can restrict a decision but never supplies the owner or
    /// workflow authority in [`EngineCallRequest::task_grant`].
    ///
    /// # Errors
    /// Returns [`TaskGrantError`] if the grant is expired, widens an existing
    /// grant for the same `txn`, or exceeds tracker capacity.
    pub fn register_task_grant(
        &mut self,
        grant: VerifiedTaskGrant,
        now: UnixMillis,
    ) -> Result<(), TaskGrantError> {
        self.task_grants.register(grant, now)
    }

    /// Requires every evaluated call to match a registered [`VerifiedTaskGrant`]
    /// (`#238`). When `true`, calls without a grant are deterministically denied.
    pub fn set_require_task_grants(&mut self, required: bool) {
        self.task_grants.set_require_grants(required);
    }

    /// Read-only access to the Engine's bounded [`TaskGrantTracker`].
    #[must_use]
    pub const fn task_grants(&self) -> &TaskGrantTracker {
        &self.task_grants
    }

    /// Replaces the behaviour detector's [`DEFAULT_PROFILE`](tatarus_behaviour_detector::DEFAULT_PROFILE)
    /// with `profile`. The detector cannot be turned off: every call is checked.
    ///
    /// # Errors
    /// Returns [`BehaviourMonitorError`] when `profile` fails
    /// [`Profile::validate`]; the engine keeps its current monitor then.
    pub fn with_behaviour_profile(
        mut self,
        profile: Profile,
    ) -> Result<Self, BehaviourMonitorError> {
        self.behaviour = BehaviourMonitor::new(profile)?;
        Ok(self)
    }

    /// Replaces the behaviour detector with a fully built [`BehaviourMonitor`],
    /// for a deployment that sets its own tracked-tree bound or idle duration.
    #[must_use]
    pub fn with_behaviour_monitor(mut self, monitor: BehaviourMonitor) -> Self {
        self.behaviour = monitor;
        self
    }

    /// Read-only access to the behaviour detector's per-tree state.
    #[must_use]
    pub const fn behaviour(&self) -> &BehaviourMonitor {
        &self.behaviour
    }

    /// Configure authoritative cumulative grant accounting. Without it, a
    /// call that needs a cumulative grant is held for fresh approval.
    #[must_use]
    pub fn with_grant_counter(mut self, counter: Arc<dyn GrantCounter>) -> Self {
        self.grant_counter = Some(counter);
        self
    }

    /// Configure the relationship store for Registry-declared record tools.
    #[must_use]
    pub fn with_record_check(mut self, check: Arc<dyn RecordCheck>) -> Self {
        self.record_check = Some(check);
        self
    }

    /// Sets whether every call consults the external advisor (`TG-AUD-094`).
    ///
    /// A request cannot choose this. The deployment does.
    #[must_use]
    pub const fn with_advisor(mut self, required: bool) -> Self {
        self.advisor_required = required;
        self
    }

    /// Same choice as [`Self::with_advisor`] for an engine that already exists.
    pub fn set_advisor(&mut self, required: bool) {
        self.advisor_required = required;
    }

    /// Borrow the underlying [`PolicyStore`].
    #[must_use]
    pub const fn policy_store(&self) -> &PolicyStore {
        &self.policy_store
    }

    /// Read-only access to the identity-keyed [`BudgetLedger`].
    #[must_use]
    pub const fn budgets(&self) -> &BudgetLedger {
        &self.budgets
    }

    /// Evaluates a call through Gate 4 (canonical JSON + strict schema validation
    /// & typed projection), Gate 5a (Cedar platform floor + team Cedar/JSON rules),
    /// Gate 5b (restrict-only external advisor), Gate 5c (identity-keyed budget
    /// reservation), Gate 5d (behaviour detector, `THR-050`), and Gate 5e
    /// (registered tree limits), recording [`ActionClasses`] (`RMP-050`) and
    /// Cedar latency (`RMP-062`).
    ///
    /// The behaviour check runs after budget reservation and before the final
    /// grant debit, so that an `Allow` is exactly one in-flight call of its
    /// tree and a behaviour deny releases the reservation it would have held. The
    /// detector's counters advance on a deny as well: a retry storm does not reset it.
    pub fn evaluate_call(
        &mut self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        self.evaluate_with_spend(req, advisor, now, true)
    }

    fn evaluate_with_spend(
        &mut self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
        spending_available: bool,
    ) -> EvaluationOutput {
        let action_classes = req.tool.classes.clone();
        let mut task_grant_digest = None;
        let effect = req.tool.effect;

        // 1. Gate 4: Strict canonical JSON parsing + schema validation + typed Cedar projection (`RMP-048`).
        let canonical =
            match tatarus_canon::parse(req.raw_arguments_json, &tatarus_canon::Limits::DEFAULT) {
                Ok(v) => v,
                Err(_) => {
                    let refusal = Refusal::new(Reason::InvalidArguments, Stage::Validate)
                        .with_trace(req.trace_id.clone());
                    return EvaluationOutput {
                        decision: EngineDecision::Deny {
                            refusal,
                            policy_denial: None,
                        },
                        record: EngineDecisionRecord {
                            task_grant_digest,
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: None,
                            policy_eval_micros: 0,
                            anomaly: None,
                        },
                    };
                }
            };

        let projected = match project(req.schema, &canonical) {
            Ok(pi) => pi,
            Err(err) => {
                let refusal =
                    Refusal::new(err.reason(), Stage::Validate).with_trace(req.trace_id.clone());
                return EvaluationOutput {
                    decision: EngineDecision::Deny {
                        refusal,
                        policy_denial: None,
                    },
                    record: EngineDecisionRecord {
                        task_grant_digest,
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros: 0,
                        anomaly: None,
                    },
                };
            }
        };

        let projected_json = projected.into_json();
        if !validate_arg_zones(&req.arg_zones, &projected_json) {
            let refusal =
                Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                    anomaly: None,
                },
            };
        }

        let (Some(verified_target), Some(binding), Some(registered)) = (
            validate_and_merge_target(&req.tool, &req.target),
            dispatch_binding(req, &canonical, &self.policy_store),
            req.registry.tool(&req.tool.backend, &req.tool.name),
        ) else {
            let refusal =
                Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                    anomaly: None,
                },
            };
        };

        // An `OperationId` names one live reservation: reusing it would overwrite the open
        // operation's mapping and orphan its reservation in the ledger (`CCA-044`). The
        // request is refused here, as input validation and before Cedar or the advisor is
        // asked, because no policy answer could make it admissible: a hold would come back
        // to this same check once approved.
        if self.open_operations.contains_key(&req.operation_id) {
            let refusal =
                Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                    anomaly: None,
                },
            };
        }

        let argument = registered.record_argument.as_deref();
        let mut grant = grant::assess(req, &canonical, argument, self.record_check.as_deref(), now);
        task_grant_digest = grant.facts.digest;
        if !grant.charges.is_empty() && (!spending_available || self.grant_counter.is_none()) {
            grant.facts.covered = false;
        }
        let decision_input = DecisionInput {
            dispatch: Some(binding.clone()),
            principal: req.principal.clone(),
            action: req.action,
            resource: req.tool.clone(),
            context: CallContext {
                sub: req.sub.clone(),
                scope: req.scope.clone(),
                tree: req.tree_taint,
                input: projected_json,
                arg_zones: req.arg_zones.clone(),
                task_grant: grant.facts,
                record_in_task_scope: grant.record_in_scope,
                mode: req.mode,
                high_assurance: req.high_assurance,
                hops_left: req.hops_left,
                key_custody: req.key_custody,
                approved_rules: req.approved_rules.clone(),
            },
        };

        // 2. Gate 5a: Cedar evaluation (platform floor + team rules; errors deny, `RMP-048`, `RMP-062`).
        let start = Instant::now();
        let cedar_decision = evaluate(&self.policy_store, &decision_input);
        let policy_eval_micros = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);

        let (cedar_permit, cedar_holds) = match cedar_decision {
            Decision::Allow(p) => (Some(p), None),
            Decision::Deny(denial) => {
                let refusal = Refusal::new(denial.reason(), Stage::Authorize)
                    .with_trace(req.trace_id.clone());
                return EvaluationOutput {
                    decision: EngineDecision::Deny {
                        refusal,
                        policy_denial: Some(Box::new(denial)),
                    },
                    record: EngineDecisionRecord {
                        task_grant_digest,
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros,
                        anomaly: None,
                    },
                };
            }
            Decision::RequireApproval(holds) => (None, Some(holds)),
        };

        let opt_input_digest = cedar_permit.as_ref().map(Permit::input_digest);

        // 3. Gate 5b: Restrict-only external policy advisor (`RMP-048`, `POL-043`, `NTG-SWARM-004`).
        // Runs on BOTH Cedar `Allow` and Cedar `RequireApproval` so the advisor can escalate a
        // Cedar hold to `RestrictDeny` or union an additional advisor hold, while NEVER lifting
        // a Cedar hold.
        let mut advisor_hold: Option<Box<AdvisorHold>> = None;
        if self.advisor_required {
            match advisor.consult(&decision_input) {
                Ok(AdvisorVerdict::NoObjection) => {}
                Ok(AdvisorVerdict::RestrictDeny { .. }) => {
                    let refusal = Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                        .with_trace(req.trace_id.clone());
                    return EvaluationOutput {
                        decision: EngineDecision::Deny {
                            refusal,
                            policy_denial: None,
                        },
                        record: EngineDecisionRecord {
                            task_grant_digest,
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                            anomaly: None,
                        },
                    };
                }
                Ok(AdvisorVerdict::RestrictHold {
                    rule_id,
                    approvers,
                    approver_count,
                }) => {
                    // `POL-049`: a verified approval already recorded for the advisor's
                    // rule satisfies that hold; holding again would never terminate.
                    if !req.approved_rules.contains(&rule_id) {
                        advisor_hold = Some(Box::new(AdvisorHold {
                            rule_id,
                            approvers,
                            approver_count,
                        }));
                    }
                }
                Err(AdvisorFailure::Malformed) => {
                    // `POL-035` / `PRIN-085`: an unusable/malformed advisor reply is a deny
                    // with `policy_error` (403), never a 503 outage.
                    let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                        .with_trace(req.trace_id.clone());
                    return EvaluationOutput {
                        decision: EngineDecision::Deny {
                            refusal,
                            policy_denial: None,
                        },
                        record: EngineDecisionRecord {
                            task_grant_digest,
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                            anomaly: None,
                        },
                    };
                }
                Err(failure @ (AdvisorFailure::Timeout | AdvisorFailure::Unavailable)) => {
                    let refusal = Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                        .with_trace(req.trace_id.clone())
                        .with_retry_after_secs(1);
                    return EvaluationOutput {
                        decision: EngineDecision::Outage { refusal, failure },
                        record: EngineDecisionRecord {
                            task_grant_digest,
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Outage,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                            anomaly: None,
                        },
                    };
                }
            }
        }

        if cedar_holds.is_some() || advisor_hold.is_some() {
            // `Grok-3` / `NTG-SWARM-012`: Map group-approval holds to `Reason::ApprovalPendingGroup`
            // so `tatarus-mcp` / downstream surfaces emit `Pause::ByGroup` instead of self-approval.
            let reason = hold_refusal_reason(cedar_holds.as_ref(), advisor_hold.as_deref());
            let refusal = Refusal::new(reason, Stage::Authorize).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Hold {
                    refusal,
                    cedar_holds,
                    advisor_hold,
                    ticket: req.hold_ticket_id.clone(),
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Hold,
                    input_digest: opt_input_digest,
                    policy_eval_micros,
                    anomaly: None,
                },
            };
        }

        let Some(permit) = cedar_permit else {
            let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                .with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros,
                    anomaly: None,
                },
            };
        };
        let input_digest = permit.input_digest();

        // 4. Gate 5c: Identity-keyed multi-tenant budget & tree call cap (`RMP-053`, `LIFE-199`, `DEP-246`).
        let bkey = BudgetKey {
            tenant_id: req.tenant_id.to_owned(),
            subject: req.sub.clone(),
            pod: req.pod.clone(),
        };
        let reservation = match self.budgets.reserve(
            &bkey,
            req.txn,
            req.estimated_budget_units,
            req.outage_share,
            now,
        ) {
            Ok(r) => r,
            Err(detail) => {
                let reason = match detail {
                    BudgetDenyReason::IdentityBudgetExhausted { .. } => Reason::BudgetExhausted,
                    BudgetDenyReason::TxnCallCapExhausted { .. } => Reason::CallBudgetExhausted,
                };
                let refusal = Refusal::new(reason, Stage::Authorize)
                    .with_trace(req.trace_id.clone())
                    .with_retry_after_secs(detail.retry_after_secs());
                return EvaluationOutput {
                    decision: EngineDecision::BudgetDenied { refusal, detail },
                    record: EngineDecisionRecord {
                        task_grant_digest,
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::BudgetExhausted,
                        input_digest: Some(input_digest),
                        policy_eval_micros,
                        anomaly: None,
                    },
                };
            }
        };

        // 5. Final Permit coverage sanity check before returning `Allow`.
        if !permit.covers(&decision_input)
            || permit_versions(&permit).as_ref().and_then(versions_digest)
                != Some(binding.policy_version)
            || (argument.is_some() && effect != Effect::ReadOnly && !grant.record_in_scope)
        {
            let _ = self.budgets.release(reservation);
            let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                .with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: Some(input_digest),
                    policy_eval_micros,
                    anomaly: None,
                },
            };
        }

        // 6. Gate 5d: Fixed-threshold behaviour detector (`THR-050`, `OBS-144`, `OBS-145`).
        // Restrict-only and fail-closed: a tree the detector cannot name is denied, and a
        // broken threshold denies and releases the reservation taken at Gate 5c.
        let tree_id = match tree_identity(self.policy_store.trust_domain(), req.txn) {
            Ok(id) => id,
            Err(_) => {
                let _ = self.budgets.release(reservation);
                let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                    .with_trace(req.trace_id.clone());
                return EvaluationOutput {
                    decision: EngineDecision::Deny {
                        refusal,
                        policy_denial: None,
                    },
                    record: EngineDecisionRecord {
                        task_grant_digest,
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: Some(input_digest),
                        policy_eval_micros,
                        anomaly: None,
                    },
                };
            }
        };
        let call_record = CallRecord {
            tree_id,
            tool_name: req.tool.name.clone(),
            call_signature: call_signature(
                &req.tool.name,
                &tatarus_canon::to_canonical_bytes(&canonical),
            ),
        };
        let clock = ManualClock::new(now);
        let open = self.open_by_tree.get(req.txn).copied().unwrap_or_default();
        // The internal policy retry after a lost grant debit is still the same
        // attempt. The first pass already counted it as an in-flight call.
        if spending_available
            && let Verdict::Deny(anomaly) =
                self.behaviour
                    .check_with_open_calls(req.txn, &call_record, &clock, open)
        {
            let _ = self.budgets.release(reservation);
            let mut refusal = Refusal::new(anomaly_reason(anomaly.kind), Stage::Authorize)
                .with_trace(req.trace_id.clone());
            if let Some(secs) = anomaly_retry_after_secs(self.behaviour.profile(), anomaly.kind) {
                refusal = refusal.with_retry_after_secs(secs);
            }
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    task_grant_digest,
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: Some(input_digest),
                    policy_eval_micros,
                    anomaly: Some(anomaly),
                },
            };
        }

        // 7. Gate 5e: A registered tree limit (#238) can only narrow the
        // authority established above. Reserve it before the durable debit
        // so that a denied call cannot consume the signed allowance.
        let task_grant_res = match self.task_grants.check_and_reserve(
            req.txn,
            req.tenant_id,
            &req.sub,
            &req.tool.backend,
            &req.tool.name,
            Some(&binding.audience),
            &canonical,
            now,
        ) {
            Ok(res) => res,
            Err(_) => {
                let _ = self.budgets.release(reservation);
                // On a retry the outer evaluation finishes the single in-flight call.
                if spending_available {
                    self.behaviour.complete(req.txn);
                }
                let refusal = Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                    .with_trace(req.trace_id.clone());
                return EvaluationOutput {
                    decision: EngineDecision::Deny {
                        refusal,
                        policy_denial: None,
                    },
                    record: EngineDecisionRecord {
                        task_grant_digest,
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: Some(input_digest),
                        policy_eval_micros,
                        anomaly: None,
                    },
                };
            }
        };
        // Charge only a fully permitted operation. If another Engine spent
        // the allowance first, release the reservation and rerun once with
        // that bound unsatisfied. The original permit is never released.
        if decision_input.context.task_grant.covers_call()
            && !grant.charges.is_empty()
            && !self
                .grant_counter
                .as_ref()
                .zip(task_grant_digest)
                .is_some_and(|(counter, h)| {
                    counter.debit(h, &req.operation_id, &grant.charges, now)
                })
        {
            if let Some(hold) = task_grant_res {
                self.task_grants.release(hold);
            }
            let _ = self.budgets.release(reservation);
            let retry = self.evaluate_with_spend(req, advisor, now, false);
            if !matches!(retry.decision, EngineDecision::Allow(_)) {
                self.behaviour.complete(req.txn);
            }
            return retry;
        }

        self.open_by_tree
            .insert(req.txn.clone(), open.saturating_add(1));
        self.open_operations.insert(
            req.operation_id.clone(),
            OpenOperation {
                reservation,
                tree: req.txn.clone(),
                task_grant: task_grant_res,
            },
        );

        EvaluationOutput {
            decision: EngineDecision::Allow(Box::new(EngineAllowed {
                permit,
                decision_input,
                reservation,
                binding,
                payload: req.request_payload.to_vec(),
                target: verified_target,
                dispatch_grant: self.task_grants.for_dispatch(req.txn),
                authority_deadline: req
                    .task_grant
                    .as_ref()
                    .filter(|grant| Some(grant.digest()) == task_grant_digest)
                    .map(VerifiedAuthority::expires_at),
            })),
            record: EngineDecisionRecord {
                task_grant_digest,
                tenant_id: req.tenant_id.to_owned(),
                action_classes,
                effect,
                outcome: RecordedOutcome::Allow,
                input_digest: Some(input_digest),
                policy_eval_micros,
                anomaly: None,
            },
        }
    }

    /// Gate 8 settlement of exact call usage (`MED-167`). Closing the operation also
    /// ends its call for the behaviour detector.
    pub fn settle_call(&mut self, reservation: Reservation, actual_units: u64) -> bool {
        let ok = self.budgets.settle(reservation, actual_units);
        self.forget_dead_operations(reservation);
        ok
    }

    /// Releases a budget reservation when a call is rejected or never dispatched
    /// (`LIFE-147`), and ends its call for the behaviour detector.
    pub fn release_rejected_call(&mut self, reservation: Reservation) -> bool {
        self.forget_operations_of(reservation, true);
        self.budgets.release(reservation)
    }

    /// Drops the operation mapping of `reservation` once the ledger no longer holds it,
    /// whether it settled within the cap, settled over it, or was released. A refused
    /// settlement leaves the reservation live, so its mapping stays.
    fn forget_dead_operations(&mut self, reservation: Reservation) {
        if self.budgets.reserved_units(reservation).is_none() {
            self.forget_operations_of(reservation, false);
        }
    }

    fn end_call(&mut self, tree: &Txn) {
        if let Some(count) = self.open_by_tree.get_mut(tree) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.open_by_tree.remove(tree);
            }
        }
        self.behaviour.complete(tree);
    }

    /// Drops every operation mapped to `reservation` and tells the behaviour detector
    /// that each one's call has ended, so the tree's in-flight count comes back down.
    fn forget_operations_of(&mut self, reservation: Reservation, release_task_grant: bool) {
        let mut ended: Vec<(Txn, Option<TaskGrantReservation>)> = Vec::new();
        self.open_operations.retain(|_, open| {
            if open.reservation == reservation {
                ended.push((open.tree.clone(), open.task_grant.take()));
                false
            } else {
                true
            }
        });
        for (tree, tg) in ended {
            if release_task_grant && let Some(res) = tg {
                self.task_grants.release(res);
            }
            self.end_call(&tree);
        }
    }

    /// Closes an allowed operation by [`OperationId`] and PEP [`Outcome`] (`AG-AUD-013`).
    ///
    /// What each outcome does to the Engine's budget reservation, without the adapter
    /// keeping side-channel reservation handles:
    ///
    /// - [`Outcome::NotSent`] (for example Gate 7 revocation or a failed token exchange
    ///   after an Engine `Allow`) and [`Outcome::Rejected`] release it.
    /// - [`Outcome::Committed`] settles it at `actual_units`, or at the reserved estimate
    ///   when no usage is known (fail closed: the call happened, so it is charged).
    /// - [`Outcome::Unknown`] with `actual_units` settles it at those units.
    /// - [`Outcome::Unknown`] without usage changes nothing. The request was sent and no
    ///   answer came, so the reservation stays live and keeps holding its units against
    ///   the budget (the ledger never expires a reservation) until the adapter closes the
    ///   operation again with the outcome it learns. The return value then says whether
    ///   the operation is still open.
    ///
    /// Whatever the outcome, closing the operation ends its call for the behaviour
    /// detector, so the tree's in-flight count comes back down.
    ///
    /// Returns `true` when the release or settlement took effect and the operation is
    /// closed, and for an [`Outcome::Unknown`] without usage when the operation is still
    /// open. Returns `false` when the operation is not open, and also when the ledger
    /// refuses a settlement (zero units on a non-zero reservation). A refused settlement
    /// leaves the reservation live, so the operation stays open and can be closed again.
    /// To tell the two `false` cases apart, check `budgets().reserved_units(reservation)`:
    /// it is `Some` only while the operation is still open.
    pub fn close_operation(
        &mut self,
        operation: &OperationId,
        outcome: Outcome,
        actual_units: Option<u64>,
    ) -> bool {
        if matches!((outcome, actual_units), (Outcome::Unknown, None)) {
            return self.open_operations.contains_key(operation);
        }
        let Some(reservation) = self.open_operations.get(operation).map(|o| o.reservation) else {
            return false;
        };
        let ok = match outcome {
            Outcome::NotSent | Outcome::Rejected => self.budgets.release(reservation),
            Outcome::Committed | Outcome::Unknown => {
                let units = actual_units
                    .or_else(|| self.budgets.reserved_units(reservation))
                    .unwrap_or(0);
                self.budgets.settle(reservation, units)
            }
        };
        // The key is known here, so the mapping goes by key once the ledger no longer
        // holds the reservation; a refused settlement leaves both in place.
        if self.budgets.reserved_units(reservation).is_none()
            && let Some(closed) = self.open_operations.remove(operation)
        {
            if matches!(outcome, Outcome::NotSent | Outcome::Rejected)
                && let Some(tg) = closed.task_grant
            {
                self.task_grants.release(tg);
            }
            self.end_call(&closed.tree);
        }
        ok
    }

    /// Checks a streaming response's cumulative usage against remaining budget (`MED-166`).
    #[must_use]
    pub fn check_stream_usage(
        &self,
        reservation: Reservation,
        cumulative_units: u64,
        outage: OutageShare,
    ) -> StreamBudgetVerdict {
        self.budgets
            .check_stream_usage(reservation, cumulative_units, outage)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn an_mcp_call_can_never_be_accepted_as_a_different_tools_bare_arguments() {
        let disguised = tatarus_canon::parse(
            br#"{"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":"other","arguments":{}}}"#,
            &tatarus_canon::Limits::DEFAULT,
        ).unwrap();
        assert!(!super::is_bare_arguments(&disguised));
    }
}
