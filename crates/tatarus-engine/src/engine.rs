//! Phase 2 Local Decision Engine orchestrating Gate 4 (`tatarus-schema`),
//! Gate 5 (`tatarus-policy` + restrict-only [`PolicyAdvisorPort`] +
//! identity-keyed [`BudgetLedger`] + [`BehaviourMonitor`] + [`TaskGrantTracker`]),
//! action-class receipt recording, and [`tatarus_pep::EngineReply`] bridging
//! (`RMP-048`, `RMP-050`, `RMP-053`, `RMP-062`, `LIFE-147`, `LIFE-199`,
//! `MED-166`, `MED-167`, `THR-050`).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::ControlFlow::{self, Break, Continue};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use crate::grant::{self, GrantCounter, GrantDebit, RecordCheck};
use tatarus_approval::VerifiedTaskGrant as VerifiedAuthority;
use tatarus_registry::{Registry, RouteBehaviour, ToolEntry};

use serde_json::{Map as JsonMap, Value as JsonValue};
use tatarus_behaviour_detector::{Anomaly, CallRecord, Profile, Verdict};
use tatarus_core::{
    ActionClasses, DataZone, Effect, EnforcementMode, KeyCustody, Namespace, OperationId, Outcome,
    Reason, Refusal, RouteId, ScopeName, Sha256Digest, Stage, Subject, TaintView, TicketId,
    TraceId, Txn, UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_inspection::{ArgZoneIndex, ValueKind};
use tatarus_pep::{
    Allowed, EchoedTag, EngineAnswer, EngineReply, Pending, Reservation, Target, TargetKind,
};
use tatarus_policy::{
    Approvers, BundleVersion, CallContext, Decision, DecisionInput, Denial, DispatchBinding, Holds,
    Permit, PolicyAction, PolicyStore, Principal, Tool, VerifiedApprovals, evaluate,
};
use tatarus_schema::{CompiledSchema, project};

use crate::advisor::{AdvisorFailure, AdvisorHold, AdvisorVerdict, PolicyAdvisorPort};
use crate::behaviour::{
    BehaviourMonitor, BehaviourMonitorError, anomaly_reason, anomaly_retry_after_secs,
    call_signature_for_backend, tree_identity,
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

fn resolve_string_zone(raw: &str, index: &ArgZoneIndex, key: &HmacKey) -> DataZone {
    let generic = index.resolve(key, raw, ValueKind::Generic);
    let mut worst = generic.effective_zone;
    let generic_matched = !generic.all_seen_zones.is_empty();
    for kind in [ValueKind::Identifier, ValueKind::Url, ValueKind::Path] {
        let res = index.resolve(key, raw, kind);
        if res.forced_zone3
            || res.matched_schema_literal
            || !res.all_seen_zones.is_empty()
            || (!generic_matched && res.confusable_of_trusted_value)
        {
            worst = worst.combine(res.effective_zone);
        }
    }
    worst
}

/// Checks whether `raw` matches any observed Zone 3 entry, confusable skeleton,
/// `tenant_forced_zone3` entry, or pinned schema/prompt literal (`INS-094`)
/// across all `ValueKind`s without forcing short schema keys (e.g. `"id"`) or
/// benign numeric literals (e.g. `10`) to Zone 3 on an untainted ephemeral tree.
fn resolve_matched_or_unmatched_zone(raw: &str, index: &ArgZoneIndex, key: &HmacKey) -> DataZone {
    if tatarus_inspection::has_stealth_chars(raw)
        || raw.len() > tatarus_inspection::MAX_NORMALIZE_BYTES
    {
        return DataZone::Zone3;
    }
    let mut worst = index.unmatched_zone();
    let generic = index.resolve(key, raw, ValueKind::Generic);
    let generic_matched = !generic.all_seen_zones.is_empty();
    if generic.forced_zone3
        || generic.matched_schema_literal
        || generic_matched
        || generic.confusable_of_trusted_value
    {
        worst = worst.combine(generic.effective_zone);
    }
    for kind in [ValueKind::Identifier, ValueKind::Url, ValueKind::Path] {
        let res = index.resolve(key, raw, kind);
        if res.forced_zone3
            || res.matched_schema_literal
            || !res.all_seen_zones.is_empty()
            || (!generic_matched && res.confusable_of_trusted_value)
        {
            worst = worst.combine(res.effective_zone);
        }
    }
    worst
}

fn resolve_canon_value_zone(
    value: &tatarus_canon::Value,
    index: &ArgZoneIndex,
    key: &HmacKey,
) -> DataZone {
    let mut worst: Option<DataZone> = None;
    let mut fold = |z: DataZone| {
        worst = Some(match worst {
            Some(prev) => prev.combine(z),
            None => z,
        });
    };
    let mut stack = vec![value];
    while let Some(cur) = stack.pop() {
        match cur {
            tatarus_canon::Value::String(s) => {
                fold(resolve_string_zone(s, index, key));
            }
            tatarus_canon::Value::Null => {
                fold(resolve_matched_or_unmatched_zone("null", index, key));
            }
            tatarus_canon::Value::Bool(b) => {
                fold(resolve_matched_or_unmatched_zone(
                    if *b { "true" } else { "false" },
                    index,
                    key,
                ));
            }
            tatarus_canon::Value::Number(_) => {
                let text = tatarus_canon::canonical_bytes_of(cur)
                    .ok()
                    .and_then(|bytes| String::from_utf8(bytes).ok());
                match text {
                    Some(s) => fold(resolve_matched_or_unmatched_zone(&s, index, key)),
                    None => fold(DataZone::Zone3),
                }
            }
            tatarus_canon::Value::Array(items) => {
                if items.is_empty() {
                    fold(index.unmatched_zone());
                } else {
                    stack.extend(items.iter());
                }
            }
            tatarus_canon::Value::Object(fields) => {
                if fields.is_empty() {
                    fold(index.unmatched_zone());
                } else {
                    for (k, v) in fields {
                        fold(resolve_matched_or_unmatched_zone(k, index, key));
                        stack.push(v);
                    }
                }
            }
        }
    }
    worst.unwrap_or_else(|| index.unmatched_zone())
}

/// Validates `arg_zones` against both raw `canonical` arguments and
/// schema-`projected` arguments, returning `(cedar_arg_zones, omitted_zone3)`:
///
/// - Every key in `projected` must have a `1 | 2 | 3` entry in `arg_zones`.
/// - Every key in `arg_zones` must exist in raw `canonical` top-level arguments
///   (so forged keys absent from the request fail closed, while valid
///   nullable-`null`, `Opaque`, and `additionalProperties` keys omitted by
///   [`tatarus_schema::project`] are accepted).
/// - If any argument omitted from `projected` carries Zone 3 (`untrusted`),
///   `omitted_zone3` is `true` so `CallContext.tree` raises `untrusted_content`
///   (`INV-10`), preventing opaque/extra arguments from bypassing taint guards.
fn validate_and_project_arg_zones(
    arg_zones: &JsonValue,
    canonical: &tatarus_canon::Value,
    projected_input: &JsonValue,
) -> Option<(JsonValue, bool)> {
    let zone_obj = arg_zones.as_object()?;
    let tatarus_canon::Value::Object(raw_map) = canonical else {
        return None;
    };
    let in_map = projected_input.as_object()?;
    if !in_map.keys().all(|k| zone_obj.contains_key(k)) {
        return None;
    }
    let mut projected_zones = JsonMap::with_capacity(in_map.len());
    let mut omitted_zone3 = false;
    for (k, v) in zone_obj {
        let num = v.as_u64()?;
        if !(1..=3).contains(&num) {
            return None;
        }
        if !raw_map.contains_key(k.as_str()) {
            return None;
        }
        if in_map.contains_key(k) {
            projected_zones.insert(k.clone(), v.clone());
        } else if num == 3 {
            omitted_zone3 = true;
        }
    }
    // Fail closed if a raw argument key was omitted from both the projected
    // Cedar input and `arg_zones`: treat unclassified omitted data as Zone 3.
    if raw_map.iter().any(|(k, _)| !zone_obj.contains_key(k)) {
        omitted_zone3 = true;
    }
    Some((JsonValue::Object(projected_zones), omitted_zone3))
}

fn raise_untrusted_taint(view: TaintView) -> TaintView {
    match view {
        TaintView::Known(mut flags) => {
            flags.untrusted_content = true;
            TaintView::Known(flags)
        }
        TaintView::Assumed | TaintView::Unknown => view,
    }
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
    /// Request hint. Only [`DecisionEngine::with_advisor`] or [`DecisionEngine::set_advisor`]
    /// determines whether permitted or held calls consult the advisor.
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
            && validate_and_merge_target(&req.tool, &req.target)
                .is_some_and(|merged| self.target == merged)
            && self.registry_version() == req.registry.version()
            && self.binding.registry_digest == *req.registry.digest()
            && self.payload == req.request_payload
            && self.decision_input.resource == req.tool
            && self.decision_input.principal == req.principal
            && self.decision_input.action == req.action
            && ctx.sub == req.sub
            && ctx.scope == req.scope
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
                        && project(req.schema, &value).is_ok_and(|projected| {
                            let projected_json = projected.into_json();
                            projected_json == ctx.input
                                && validate_and_project_arg_zones(
                                    &req.arg_zones,
                                    &value,
                                    &projected_json,
                                )
                                .is_some_and(
                                    |(cedar_arg_zones, omitted_zone3)| {
                                        let effective_tree = if omitted_zone3 {
                                            raise_untrusted_taint(req.tree_taint)
                                        } else {
                                            req.tree_taint
                                        };
                                        ctx.tree == effective_tree
                                            && ctx.arg_zones == cedar_arg_zones
                                    },
                                )
                        })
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
    tatarus_mcp::matches_forwarded_tools_call(req.request_payload, &req.tool.name, arguments)
}

fn dispatch_binding(
    req: &EngineCallRequest<'_>,
    arguments: &tatarus_canon::Value,
    tool: &ToolEntry,
    store: &PolicyStore,
) -> Option<DispatchBinding> {
    let backend = req.registry.backend_by_name(&req.tool.backend)?;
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
struct EvaluationFacts {
    floor_version: BundleVersion,
    task_grant_digest: Option<Sha256Digest>,
    input_digest: Option<Sha256Digest>,
    policy_eval_micros: u64,
    anomaly: Option<Anomaly>,
}

impl EvaluationFacts {
    const fn new(floor_version: BundleVersion) -> Self {
        Self {
            floor_version,
            task_grant_digest: None,
            input_digest: None,
            policy_eval_micros: 0,
            anomaly: None,
        }
    }

    fn finish(self, req: &EngineCallRequest<'_>, decision: EngineDecision) -> EvaluationOutput {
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

impl EngineCallRequest<'_> {
    fn refusal(&self, reason: Reason, stage: Stage) -> Refusal {
        Refusal::new(reason, stage).with_trace(self.trace_id.clone())
    }

    fn deny(&self, reason: Reason, stage: Stage) -> EngineDecision {
        EngineDecision::Deny {
            refusal: self.refusal(reason, stage),
            policy_denial: None,
        }
    }
}

#[derive(Clone)]
struct ValidatedCall {
    canonical: tatarus_canon::Value,
    input: DecisionInput,
    target: Target,
    binding: DispatchBinding,
    requires_record: bool,
    batched_read: bool,
    route_behaviour: Option<RouteBehaviour>,
    charges: Vec<GrantDebit>,
}

impl ValidatedCall {
    fn covered_by(&self, permit: &Permit) -> bool {
        permit.covers(&self.input)
            && permit_versions(permit).as_ref().and_then(versions_digest)
                == Some(self.binding.policy_version)
            && (!self.requires_record || self.input.context.record_in_task_scope)
    }

    /// Whether an allow must first charge the grant's cumulative allowance.
    fn spends_grant(&self) -> bool {
        self.input.context.task_grant.covers_call() && !self.charges.is_empty()
    }
}

/// What every call is judged by: the policy store, and what the deployment
/// chose about evaluation.
///
/// The engine keeps it behind an [`Arc`] and never edits a value that a call
/// is being judged by: a change makes a new one ([`Arc::make_mut`]). When a
/// judgement comes back, the engine can therefore tell whether the rules it
/// was made under are still the ones in force.
#[derive(Clone)]
struct Rules {
    policy_store: Arc<PolicyStore>,
    /// Whether Gate 5b consults the advisor. This is deployment configuration.
    /// [`EngineCallRequest::consult_advisor`] does not turn it on or off.
    advisor_required: bool,
    grant_counter: Option<Arc<dyn GrantCounter>>,
    record_check: Option<Arc<dyn RecordCheck>>,
}

/// One call on its way to a judgement. It has read what it needs from the
/// engine and holds nothing of it, so other calls go on while it waits.
#[must_use]
pub(crate) struct Evaluation {
    rules: Arc<Rules>,
    /// The operation was already open or finalized when the call arrived.
    reused: bool,
}

/// What Gate 4, Cedar and the advisor said about one call. Nothing has been
/// reserved or counted for it: only [`DecisionEngine::commit`] turns a permit
/// into an allow.
#[must_use]
pub(crate) struct Judgement {
    rules: Arc<Rules>,
    facts: EvaluationFacts,
    ruling: ControlFlow<EngineDecision, Box<PermittedCall>>,
}

/// A call that every rule permits, before the engine has counted it.
struct PermittedCall {
    call: ValidatedCall,
    permit: Permit,
    /// The ruling for the same call when the grant's allowance is already
    /// spent. Present for a call that would charge one.
    if_spent: Option<Judgement>,
}

pub(crate) type CommitStep = ControlFlow<EvaluationOutput, Box<PendingGrantDebit>>;

pub(crate) struct PendingGrantDebit {
    counter: Arc<dyn GrantCounter>,
    grant_digest: Sha256Digest,
    charges: Vec<GrantDebit>,
    debit_now: UnixMillis,
    reservation: Reservation,
    rules: Arc<Rules>,
    call: ValidatedCall,
    permit: Permit,
    facts: EvaluationFacts,
    if_spent: Option<Judgement>,
}

impl PendingGrantDebit {
    pub(crate) fn execute_debit(&self, operation_id: &OperationId) -> bool {
        self.counter.debit(
            self.grant_digest,
            operation_id,
            &self.charges,
            self.debit_now,
        )
    }
}

/// Maximum finalized `OperationId` tombstones retained per tenant by
/// [`DecisionEngine`] so one tenant cannot evict another tenant's replay tombstones.
const MAX_FINALIZED_OPERATIONS_PER_TENANT: usize = 4_096;

/// Maximum distinct tenants tracked in the finalized-operation tombstone map.
const MAX_FINALIZED_TENANTS: usize = 1_024;

/// Global aggregate ceiling on finalized `OperationId` tombstones across all tenants.
const MAX_FINALIZED_OPERATIONS_TOTAL: usize = 65_536;

#[derive(Debug, Default)]
struct TenantFinalized {
    entries: BTreeSet<(Txn, OperationId)>,
    order: std::collections::VecDeque<(Txn, OperationId)>,
    last_active_seq: u64,
}

impl TenantFinalized {
    fn contains(&self, tree: &Txn, operation: &OperationId) -> bool {
        self.entries.contains(&(tree.clone(), operation.clone()))
    }

    fn evict_oldest(&mut self) -> bool {
        let Some(oldest) = self.order.pop_front() else {
            return false;
        };
        self.entries.remove(&oldest)
    }

    /// Inserts `(tree, operation)` and returns `(inserted, evicted_count)`.
    fn insert(&mut self, tree: Txn, operation: OperationId, seq: u64) -> (bool, usize) {
        self.last_active_seq = seq;
        let key = (tree, operation);
        if self.entries.contains(&key) {
            return (false, 0);
        }
        let mut evicted = 0usize;
        while self.entries.len() >= MAX_FINALIZED_OPERATIONS_PER_TENANT {
            if !self.evict_oldest() {
                break;
            }
            evicted = evicted.saturating_add(1);
        }
        self.entries.insert(key.clone());
        self.order.push_back(key);
        (true, evicted)
    }
}

/// One allowed call that has not been closed: its tenant, budget reservation,
/// optional task-grant reservation, and the delegation tree whose in-flight
/// count it holds.
#[derive(Debug, PartialEq, Eq)]
struct OpenOperation {
    reservation: Reservation,
    tree: Txn,
    task_grant: Option<TaskGrantReservation>,
    pending_debit: bool,
}

static NEXT_ACCOUNTING_STAMP: AtomicU64 = AtomicU64::new(1);

fn next_accounting_stamp() -> u64 {
    let mut current = NEXT_ACCOUNTING_STAMP.load(Ordering::Relaxed);
    loop {
        if current == 0 {
            return 0;
        }
        let next = current.checked_add(1).unwrap_or(0);
        match NEXT_ACCOUNTING_STAMP.compare_exchange_weak(
            current,
            next,
            Ordering::Relaxed,
            Ordering::Relaxed,
        ) {
            Ok(_) => return current,
            Err(observed) => current = observed,
        }
    }
}

/// Phase 2 Local Decision Engine (`engine` component).
///
/// A decision has two parts. *Judging* the call (Gate 4, the record check,
/// Cedar and the advisor) reads only the `Rules` and may wait on the advisor.
/// *Committing* it (budget, detector, tree limits, grant debit and the open
/// operation) changes the engine and takes it exclusively.
/// [`Self::evaluate_call`] does one after the other for a caller that owns the
/// engine. [`crate::SharedEngine`] does the same for calls that share one, and
/// is not held while a call is judged.
pub struct DecisionEngine {
    rules: Arc<Rules>,
    budgets: BudgetLedger,
    // In-memory identity shared only with the journal holding the writer lock.
    pub(crate) accounting_id: Option<Arc<()>>,
    open_operations: BTreeMap<(String, OperationId), OpenOperation>,
    // Index only trees with open operations, isolated per `(tenant_id, Txn)`.
    open_by_tree: BTreeMap<(String, Txn), u32>,
    // Per-tenant bounded FIFO tombstones of finalized `(Txn, OperationId)` entries
    // preventing replay/re-allowance in a tree, bounded globally and evicted by
    // recency / largest-bucket fairness rather than lexicographic tenant name.
    finalized_operations: BTreeMap<String, TenantFinalized>,
    finalized_total: usize,
    finalized_seq: u64,
    /// Fixed-threshold behaviour detector, always on (`THR-050`). Its profile is
    /// deployment configuration; a request cannot choose it.
    behaviour: BehaviourMonitor,
    /// Explicit bounded task grants per `(tenant_id, Txn)` (`#238`, `RC-4`).
    task_grants: TaskGrantTracker,
    /// Globally unique, monotonic stamp bumped whenever persisted accounting
    /// state (or the engine instance itself) changes. `0` indicates counter
    /// saturation and disables the stamp cache without ever colliding.
    accounting_stamp: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct FinalizedAccounting {
    tenant: String,
    order: Vec<(Txn, OperationId)>,
    last_active_seq: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct AccountingSnapshot {
    version: u32,
    budgets: crate::budget::BudgetSnapshot,
    behaviour: crate::behaviour::BehaviourSnapshot,
    open: Vec<((String, OperationId), Txn, u64)>,
    finalized: Vec<FinalizedAccounting>,
    finalized_seq: u64,
}

impl DecisionEngine {
    pub(crate) const fn accounting_stamp(&self) -> u64 {
        self.accounting_stamp
    }

    fn bump_accounting_stamp(&mut self) {
        self.accounting_stamp = next_accounting_stamp();
    }

    pub(crate) fn check_accounting_supported(&self) -> Result<(), crate::AccountingError> {
        // The older library-only task tracker has no durable grant recovery.
        // Refuse this combination rather than silently restore its allowance.
        if self.task_grants.has_grants()
            || self
                .open_operations
                .values()
                .any(|open| open.task_grant.is_some())
        {
            return Err(crate::AccountingError::Configuration);
        }
        Ok(())
    }

    pub(crate) fn accounting_snapshot(&self) -> Result<AccountingSnapshot, crate::AccountingError> {
        self.check_accounting_supported()?;
        Ok(AccountingSnapshot {
            version: 1,
            budgets: self.budgets.snapshot(),
            behaviour: self.behaviour.snapshot(),
            open: self
                .open_operations
                .iter()
                .map(|(key, value)| (key.clone(), value.tree.clone(), value.reservation.0))
                .collect(),
            finalized: self
                .finalized_operations
                .iter()
                .map(|(tenant, value)| FinalizedAccounting {
                    tenant: tenant.clone(),
                    order: value.order.iter().cloned().collect(),
                    last_active_seq: value.last_active_seq,
                })
                .collect(),
            finalized_seq: self.finalized_seq,
        })
    }

    pub(crate) fn restore_accounting(
        &mut self,
        state: AccountingSnapshot,
    ) -> Result<(), crate::AccountingError> {
        if self.task_grants.has_grants() {
            return Err(crate::AccountingError::Configuration);
        }
        self.bump_accounting_stamp();
        if state.version != 1 || state.finalized.len() > MAX_FINALIZED_TENANTS {
            return Err(crate::AccountingError::Invalid);
        }
        self.budgets.restore(state.budgets)?;
        self.behaviour.restore(state.behaviour)?;
        self.open_operations = crate::accounting::unique_map(
            state
                .open
                .into_iter()
                .map(|(key, tree, id)| {
                    (
                        key,
                        OpenOperation {
                            reservation: Reservation(id),
                            tree,
                            task_grant: None,
                            pending_debit: false,
                        },
                    )
                })
                .collect(),
        )?;
        if self.open_operations.len() != self.budgets.reservation_count() {
            return Err(crate::AccountingError::Invalid);
        }
        self.open_by_tree.clear();
        let mut claimed = BTreeSet::new();
        for ((tenant, _), open) in &self.open_operations {
            // Each operation owns exactly one hold. Closing it must never
            // release another operation's budget after a restart.
            if !claimed.insert(open.reservation.0)
                || !self
                    .budgets
                    .reservation_matches(open.reservation, tenant, &open.tree)
            {
                return Err(crate::AccountingError::Invalid);
            }
            let count = self
                .open_by_tree
                .entry((tenant.clone(), open.tree.clone()))
                .or_default();
            *count = count
                .checked_add(1)
                .ok_or(crate::AccountingError::Invalid)?;
        }
        self.finalized_operations.clear();
        self.finalized_total = 0;
        for FinalizedAccounting {
            tenant,
            order,
            last_active_seq: seq,
        } in state.finalized
        {
            if order.is_empty()
                || order.len() > MAX_FINALIZED_OPERATIONS_PER_TENANT
                || seq == 0
                || seq > state.finalized_seq
            {
                return Err(crate::AccountingError::Invalid);
            }
            self.finalized_total = self
                .finalized_total
                .checked_add(order.len())
                .ok_or(crate::AccountingError::Invalid)?;
            let entries: BTreeSet<_> = order.iter().cloned().collect();
            if entries.len() != order.len()
                || self.finalized_total > MAX_FINALIZED_OPERATIONS_TOTAL
                || self
                    .finalized_operations
                    .insert(
                        tenant,
                        TenantFinalized {
                            entries,
                            order: order.into(),
                            last_active_seq: seq,
                        },
                    )
                    .is_some()
            {
                return Err(crate::AccountingError::Invalid);
            }
        }
        self.finalized_seq = state.finalized_seq;
        Ok(())
    }

    pub(crate) fn copy_pending_debits_to(&self, replacement: &mut Self) {
        for (key, prev) in &self.open_operations {
            if prev.pending_debit
                && let Some(open) = replacement.open_operations.get_mut(key)
                && open.reservation == prev.reservation
            {
                open.pending_debit = true;
            }
        }
    }
}

impl DecisionEngine {
    /// Constructs a new [`DecisionEngine`] from a validated [`PolicyStore`] and [`BudgetLedger`].
    #[must_use]
    pub fn new(policy_store: PolicyStore, budgets: BudgetLedger) -> Self {
        Self {
            rules: Arc::new(Rules {
                policy_store: Arc::new(policy_store),
                advisor_required: false,
                grant_counter: None,
                record_check: None,
            }),
            budgets,
            accounting_id: None,
            open_operations: BTreeMap::new(),
            open_by_tree: BTreeMap::new(),
            finalized_operations: BTreeMap::new(),
            finalized_total: 0,
            finalized_seq: 0,
            behaviour: BehaviourMonitor::with_default_profile(),
            task_grants: TaskGrantTracker::new(),
            accounting_stamp: next_accounting_stamp(),
        }
    }

    fn is_finalized(&self, tenant_id: &str, tree: &Txn, operation: &OperationId) -> bool {
        self.finalized_operations
            .get(tenant_id)
            .is_some_and(|bucket| bucket.contains(tree, operation))
    }

    /// One live reservation per `(tenant_id, OperationId)` (CCA-044), and no
    /// re-evaluation of an operation already finalized for this tenant (`H7`).
    fn is_reused(&self, req: &EngineCallRequest<'_>) -> bool {
        self.open_operations
            .contains_key(&(req.tenant_id.to_owned(), req.operation_id.clone()))
            || self.is_finalized(req.tenant_id, req.txn, &req.operation_id)
    }

    fn record_finalized(&mut self, tenant_id: String, tree: Txn, operation: OperationId) {
        self.bump_accounting_stamp();
        self.finalized_seq = self.finalized_seq.saturating_add(1);
        let seq = self.finalized_seq;

        if let Some(bucket) = self.finalized_operations.get_mut(&tenant_id)
            && bucket.contains(&tree, &operation)
        {
            bucket.last_active_seq = seq;
            return;
        }

        // Upstream identity layers must bind tenant IDs to provisioned tenants
        // well below MAX_FINALIZED_TENANTS. If the table ever saturates, evict
        // the smallest tenant bucket (tie-breaking by LRU) rather than wiping
        // a busy tenant's finalized replay history for a single-entry churn key.
        if !self.finalized_operations.contains_key(&tenant_id)
            && self.finalized_operations.len() >= MAX_FINALIZED_TENANTS
            && let Some(victim_key) = self
                .finalized_operations
                .iter()
                .min_by_key(|(_, bucket)| (bucket.entries.len(), bucket.last_active_seq))
                .map(|(k, _)| k.clone())
            && let Some(removed) = self.finalized_operations.remove(&victim_key)
        {
            self.finalized_total = self.finalized_total.saturating_sub(removed.entries.len());
        }

        // Enforce the global aggregate memory ceiling by trimming the oldest
        // tombstone from the largest tenant bucket (tie-breaking by LRU) so
        // high-volume tenants absorb global pressure without wiping quiet ones.
        while self.finalized_total >= MAX_FINALIZED_OPERATIONS_TOTAL {
            let Some(victim_key) = self
                .finalized_operations
                .iter()
                .filter(|(_, bucket)| !bucket.entries.is_empty())
                .max_by(|(_, a), (_, b)| {
                    a.entries
                        .len()
                        .cmp(&b.entries.len())
                        .then_with(|| b.last_active_seq.cmp(&a.last_active_seq))
                })
                .map(|(k, _)| k.clone())
            else {
                self.finalized_total = 0;
                break;
            };
            let mut remove_empty = false;
            if let Some(victim) = self.finalized_operations.get_mut(&victim_key) {
                if victim.evict_oldest() {
                    self.finalized_total = self.finalized_total.saturating_sub(1);
                }
                remove_empty = victim.entries.is_empty();
            }
            if remove_empty {
                self.finalized_operations.remove(&victim_key);
            }
        }

        let (inserted, evicted) = self
            .finalized_operations
            .entry(tenant_id)
            .or_default()
            .insert(tree, operation, seq);
        self.finalized_total = self
            .finalized_total
            .saturating_sub(evicted)
            .saturating_add(usize::from(inserted));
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
        self.bump_accounting_stamp();
        self.task_grants.register(grant, now)
    }

    /// Requires every evaluated call to match a registered [`VerifiedTaskGrant`]
    /// (`#238`). When `true`, calls without a grant are deterministically denied.
    pub fn set_require_task_grants(&mut self, required: bool) {
        self.bump_accounting_stamp();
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
        self.bump_accounting_stamp();
        Ok(self)
    }

    /// Replaces the behaviour detector with a fully built [`BehaviourMonitor`],
    /// for a deployment that sets its own tracked-tree bound or idle duration.
    #[must_use]
    pub fn with_behaviour_monitor(mut self, monitor: BehaviourMonitor) -> Self {
        self.behaviour = monitor;
        self.bump_accounting_stamp();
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
        Arc::make_mut(&mut self.rules).grant_counter = Some(counter);
        self
    }

    /// Configure the relationship store for Registry-declared record tools.
    #[must_use]
    pub fn with_record_check(mut self, check: Arc<dyn RecordCheck>) -> Self {
        Arc::make_mut(&mut self.rules).record_check = Some(check);
        self
    }

    /// Sets whether every call consults the external advisor (`TG-AUD-094`).
    ///
    /// A request cannot choose this. The deployment does.
    #[must_use]
    pub fn with_advisor(mut self, required: bool) -> Self {
        self.set_advisor(required);
        self
    }

    /// Same choice as [`Self::with_advisor`] for an engine that already exists.
    /// A call judged before the change is refused when it is committed.
    pub fn set_advisor(&mut self, required: bool) {
        Arc::make_mut(&mut self.rules).advisor_required = required;
    }

    /// Borrow the underlying [`PolicyStore`].
    #[must_use]
    pub fn policy_store(&self) -> &PolicyStore {
        &self.rules.policy_store
    }

    /// Shares the immutable policy store for decisions made outside the engine
    /// lock. A caller can use [`Arc::ptr_eq`] to detect a replacement even
    /// when the new store reuses the previous bundle versions.
    #[must_use]
    pub fn policy_snapshot(&self) -> Arc<PolicyStore> {
        Arc::clone(&self.rules.policy_store)
    }

    /// Computes the exact policy bundle version digest bound into dispatch
    /// permits and approval subjects for a call from `actor_namespace` to
    /// `backend_namespace`.
    #[must_use]
    pub fn policy_version_for(
        &self,
        actor_namespace: &Namespace,
        backend_namespace: &Namespace,
    ) -> Option<Sha256Digest> {
        let store = &self.rules.policy_store;
        let platform = Namespace::parse("platform").ok()?;
        let mut versions = BTreeMap::from([(platform, store.floor_version().0)]);
        for team in BTreeSet::from([actor_namespace.clone(), backend_namespace.clone()]) {
            let version = store.team_version(&team)?;
            if versions.insert(team, version.0).is_some() {
                return None;
            }
        }
        versions_digest(&versions)
    }

    /// Read-only access to the identity-keyed [`BudgetLedger`].
    #[must_use]
    pub const fn budgets(&self) -> &BudgetLedger {
        &self.budgets
    }

    /// Gate 4 validates the arguments, Registry route and final dispatch bytes.
    /// Cedar and the advisor evaluate the signed task and record checks before
    /// Gate 5 reserves budget, checks permit coverage, measures behaviour,
    /// enforces registered tree limits and debits any cumulative grant.
    ///
    /// The detector counts each attempt once, even when a grant denies. Only
    /// an allow keeps the in-flight slot and reservations until Gate 8.
    pub fn evaluate_call(
        &mut self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        let judgement = self.begin(req).judge(req, advisor, now);
        self.commit(req, judgement, now)
    }

    /// Reads what judging `req` needs from the engine.
    pub(crate) fn begin(&self, req: &EngineCallRequest<'_>) -> Evaluation {
        Evaluation {
            rules: Arc::clone(&self.rules),
            reused: self.is_reused(req),
        }
    }

    /// Gates 5c to 5e, the grant debit and the open operation: everything one
    /// call changes in the engine, in one exclusive step. Only the debit can
    /// wait, on whatever the [`GrantCounter`] writes to.
    ///
    /// `judgement` must be [`Evaluation::judge`]'s answer for the same `req`.
    /// Other calls may have been committed since, so a permit is first checked
    /// against the engine as it is now ([`Self::recheck`]).
    pub(crate) fn commit(
        &mut self,
        req: &EngineCallRequest<'_>,
        judgement: Judgement,
        now: UnixMillis,
    ) -> EvaluationOutput {
        match self.prepare_commit(req, judgement, now) {
            Break(output) => output,
            Continue(pending) => {
                let debited = pending.execute_debit(&req.operation_id);
                self.finish_grant_debit(req, *pending, debited, now)
            }
        }
    }

    /// First locked phase of commit: reserves budget, checks behaviour and
    /// tree limits, and fences the `(tenant_id, OperationId)` slot before any
    /// external [`GrantCounter::debit`] I/O runs outside the shared mutex.
    pub(crate) fn prepare_commit(
        &mut self,
        req: &EngineCallRequest<'_>,
        judgement: Judgement,
        now: UnixMillis,
    ) -> CommitStep {
        self.prepare_commit_attempt(req, judgement, now, false)
    }

    /// The gateway has no narrower authenticated dependency graph. Treat a
    /// write as dependent on every preceding open call in this tenant's tree.
    /// An unknown outcome leaves the operation open, including across restore.
    pub(crate) fn prepare_commit_gateway(
        &mut self,
        req: &EngineCallRequest<'_>,
        judgement: Judgement,
        now: UnixMillis,
    ) -> ControlFlow<EvaluationOutput, Box<PendingGrantDebit>> {
        if judgement.ruling.is_continue()
            && req.tool.effect.is_write()
            && self
                .open_by_tree
                .contains_key(&(req.tenant_id.to_owned(), req.txn.clone()))
        {
            // This new operation never left the gateway. Do not imply it
            // dispatched, or suggest retrying the unresolved predecessor.
            let blocked = req.deny(Reason::PolicyDenied, Stage::Authorize);
            return Break(judgement.facts.finish(req, blocked));
        }
        self.prepare_commit(req, judgement, now)
    }

    /// `counted` is true for the second pass of a call whose debit was lost:
    /// the detector counted the attempt, and its in-flight slot, in the first.
    fn commit_attempt(
        &mut self,
        req: &EngineCallRequest<'_>,
        judgement: Judgement,
        now: UnixMillis,
        counted: bool,
    ) -> EvaluationOutput {
        match self.prepare_commit_attempt(req, judgement, now, counted) {
            Break(output) => output,
            Continue(pending) => {
                let debited = pending.execute_debit(&req.operation_id);
                self.finish_grant_debit(req, *pending, debited, now)
            }
        }
    }

    fn prepare_commit_attempt(
        &mut self,
        req: &EngineCallRequest<'_>,
        judgement: Judgement,
        now: UnixMillis,
        counted: bool,
    ) -> CommitStep {
        let Judgement {
            rules,
            mut facts,
            ruling,
        } = judgement;
        let PermittedCall {
            call,
            permit,
            if_spent,
        } = match ruling {
            Continue(permitted) => *permitted,
            Break(decision) => return Break(facts.finish(req, decision)),
        };
        if let Break(decision) = self.recheck(req, &rules, &call, now) {
            return Break(facts.finish(req, decision));
        }
        let reservation = match self.reserve_budget(req, now) {
            Continue(reservation) => reservation,
            Break(decision) => return Break(facts.finish(req, decision)),
        };

        if !call.covered_by(&permit) {
            self.release_budget_tracked(reservation);
            return Break(facts.finish(req, req.deny(Reason::PolicyError, Stage::Authorize)));
        }

        let tree_key = (req.tenant_id.to_owned(), req.txn.clone());
        let open = self
            .open_by_tree
            .get(&tree_key)
            .copied()
            .unwrap_or_default();
        if !counted && let Break(decision) = self.check_behaviour(req, &call, now, open, &mut facts)
        {
            self.release_budget_tracked(reservation);
            return Break(facts.finish(req, decision));
        }

        // Gate 5e (#238, RC-4). The detector counted this call as in flight.
        // A grant refusal must return both the budget and that slot.
        let task_grant = match self.task_grants.check_and_reserve(
            req.txn,
            req.tenant_id,
            &req.sub,
            &req.tool.backend,
            &req.tool.name,
            Some(&call.binding.audience),
            &call.canonical,
            now,
        ) {
            Ok(grant) => grant,
            Err(_) => {
                self.release_budget_tracked(reservation);
                // On a second pass the first closes the single in-flight call.
                if !counted {
                    self.behaviour.complete_for_tenant(req.tenant_id, req.txn);
                    self.bump_accounting_stamp();
                }
                return Break(facts.finish(req, req.deny(Reason::PolicyDenied, Stage::Authorize)));
            }
        };

        // Charge only a fully permitted operation. When an external GrantCounter
        // is configured, record the fenced pending reservation so concurrent
        // calls cannot overspend budgets, concurrency, or OperationIds while
        // `counter.debit` executes outside `SharedEngine`'s global lock.
        if call.spends_grant() {
            if let Some((counter, grant_digest)) =
                rules.grant_counter.as_ref().zip(facts.task_grant_digest)
            {
                self.bump_accounting_stamp();
                self.open_by_tree.insert(tree_key, open.saturating_add(1));
                self.open_operations.insert(
                    (req.tenant_id.to_owned(), req.operation_id.clone()),
                    OpenOperation {
                        reservation,
                        tree: req.txn.clone(),
                        task_grant,
                        pending_debit: true,
                    },
                );
                return Continue(Box::new(PendingGrantDebit {
                    counter: Arc::clone(counter),
                    grant_digest,
                    charges: call.charges.clone(),
                    debit_now: now,
                    reservation,
                    rules,
                    call,
                    permit,
                    facts,
                    if_spent,
                }));
            }
            if let Some(hold) = task_grant {
                self.task_grants.release(hold);
            }
            self.release_budget_tracked(reservation);
            let retry = match if_spent {
                Some(judgement) => self.commit_attempt(req, judgement, now, true),
                None => facts.finish(req, req.deny(Reason::PolicyError, Stage::Authorize)),
            };
            if !matches!(retry.decision, EngineDecision::Allow(_)) {
                self.behaviour.complete_for_tenant(req.tenant_id, req.txn);
                self.bump_accounting_stamp();
            }
            return Break(retry);
        }

        self.bump_accounting_stamp();
        self.open_by_tree.insert(tree_key, open.saturating_add(1));
        self.open_operations.insert(
            (req.tenant_id.to_owned(), req.operation_id.clone()),
            OpenOperation {
                reservation,
                tree: req.txn.clone(),
                task_grant,
                pending_debit: false,
            },
        );
        let allowed = self.build_allowed(req, permit, call, reservation, &facts);
        Break(facts.finish(req, EngineDecision::Allow(Box::new(allowed))))
    }

    /// Second locked phase of commit after [`PendingGrantDebit::execute_debit`]
    /// completes outside `SharedEngine`'s global lock.
    pub(crate) fn finish_grant_debit(
        &mut self,
        req: &EngineCallRequest<'_>,
        pending: PendingGrantDebit,
        debited: bool,
        now: UnixMillis,
    ) -> EvaluationOutput {
        let PendingGrantDebit {
            reservation,
            rules,
            call,
            permit,
            facts,
            if_spent,
            ..
        } = pending;
        let op_key = (req.tenant_id.to_owned(), req.operation_id.clone());
        let matches_pending = self
            .open_operations
            .get(&op_key)
            .is_some_and(|open| open.reservation == reservation);
        if !matches_pending {
            return facts.finish(
                req,
                EngineDecision::Deny {
                    refusal: req
                        .refusal(Reason::StaleBundle, Stage::Authorize)
                        .with_retry_after_secs(1),
                    policy_denial: None,
                },
            );
        }
        if !Arc::ptr_eq(&self.rules, &rules) {
            if let Some(closed) = self.open_operations.remove(&op_key)
                && let Some(hold) = closed.task_grant
            {
                self.task_grants.release(hold);
            }
            self.release_budget_tracked(reservation);
            self.end_call(req.tenant_id, req.txn);
            return facts.finish(
                req,
                EngineDecision::Deny {
                    refusal: req
                        .refusal(Reason::StaleBundle, Stage::Authorize)
                        .with_retry_after_secs(1),
                    policy_denial: None,
                },
            );
        }
        if debited {
            if call.input.context.task_grant.digest.is_some()
                && !req.task_grant.as_ref().is_some_and(|grant| {
                    grant.applies_to(req.txn, &req.sub, &req.principal.id, now)
                })
            {
                if let Some(closed) = self.open_operations.remove(&op_key)
                    && let Some(hold) = closed.task_grant
                {
                    self.task_grants.release(hold);
                }
                self.release_budget_tracked(reservation);
                self.end_call(req.tenant_id, req.txn);
                return facts.finish(req, req.deny(Reason::PolicyDenied, Stage::Authorize));
            }
            if let Some(open) = self.open_operations.get_mut(&op_key) {
                open.pending_debit = false;
            }
            let allowed = self.build_allowed(req, permit, call, reservation, &facts);
            return facts.finish(req, EngineDecision::Allow(Box::new(allowed)));
        }

        // Debit declined or unavailable: release the pending reservation and
        // evaluate the pre-computed `if_spent` ruling while keeping the single
        // behaviour-detector in-flight count for the second pass.
        if let Some(closed) = self.open_operations.remove(&op_key)
            && let Some(hold) = closed.task_grant
        {
            self.task_grants.release(hold);
        }
        let tree_key = (req.tenant_id.to_owned(), req.txn.clone());
        if let Some(count) = self.open_by_tree.get_mut(&tree_key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.open_by_tree.remove(&tree_key);
            }
        }
        self.release_budget_tracked(reservation);
        self.bump_accounting_stamp();

        let retry = match if_spent {
            Some(judgement) => self.commit_attempt(req, judgement, now, true),
            None => facts.finish(req, req.deny(Reason::PolicyError, Stage::Authorize)),
        };
        if !matches!(retry.decision, EngineDecision::Allow(_)) {
            self.behaviour.complete_for_tenant(req.tenant_id, req.txn);
            self.bump_accounting_stamp();
        }
        retry
    }

    fn build_allowed(
        &self,
        req: &EngineCallRequest<'_>,
        permit: Permit,
        call: ValidatedCall,
        reservation: Reservation,
        facts: &EvaluationFacts,
    ) -> EngineAllowed {
        EngineAllowed {
            permit,
            decision_input: call.input,
            reservation,
            binding: call.binding,
            payload: req.request_payload.to_vec(),
            target: call.target,
            dispatch_grant: self.task_grants.for_dispatch(req.tenant_id, req.txn),
            authority_deadline: req
                .task_grant
                .as_ref()
                .filter(|grant| Some(grant.digest()) == facts.task_grant_digest)
                .map(VerifiedAuthority::expires_at),
        }
    }

    fn release_budget_tracked(&mut self, reservation: Reservation) {
        let before = self.budgets.mutation_seq();
        let _ = self.budgets.release(reservation);
        if self.budgets.mutation_seq() != before {
            self.bump_accounting_stamp();
        }
    }

    /// Whether a permit still counts, when time has passed and other calls
    /// have run since it was made.
    ///
    /// The record check and the advisor are not asked again. An answer of
    /// theirs is always somewhat older than the allow it leads to, and the
    /// dispatch still checks revocation and the call's deadline after this.
    fn recheck(
        &self,
        req: &EngineCallRequest<'_>,
        rules: &Arc<Rules>,
        call: &ValidatedCall,
        now: UnixMillis,
    ) -> ControlFlow<EngineDecision> {
        // A bundle or a setting was replaced. The old permit says nothing
        // about the new rules, and a retry is judged under them.
        if !Arc::ptr_eq(&self.rules, rules) {
            return Break(EngineDecision::Deny {
                refusal: req
                    .refusal(Reason::StaleBundle, Stage::Authorize)
                    .with_retry_after_secs(1),
                policy_denial: None,
            });
        }
        // Another call may have opened the same operation in the meantime.
        if self.is_reused(req) {
            return Break(req.deny(Reason::PolicyError, Stage::Validate));
        }
        // The policy read a grant that was in force then. It must be now.
        if call.input.context.task_grant.digest.is_some()
            && !req
                .task_grant
                .as_ref()
                .is_some_and(|grant| grant.applies_to(req.txn, &req.sub, &req.principal.id, now))
        {
            return Break(req.deny(Reason::PolicyDenied, Stage::Authorize));
        }
        Continue(())
    }
}

impl Evaluation {
    /// Judges the call. May wait on the advisor and the record check.
    ///
    /// A call that would charge a grant's cumulative allowance needs two
    /// policy rulings, as asked and as if the allowance were already spent.
    /// Both must use the same Gate 4 facts, including the record lookup.
    /// Only the debit at commit tells us which ruling to use.
    pub(crate) fn judge(
        self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> Judgement {
        let validated = self.rules.validate_call(req, now, self.reused);
        let mut judgement = self.judge_once(req, advisor, validated);
        if let Continue(permitted) = &mut judgement.ruling
            && permitted.call.spends_grant()
        {
            let mut spent = permitted.call.clone();
            spent.input.context.task_grant.covered = false;
            permitted.if_spent = Some(self.judge_once(req, advisor, Ok(spent)));
        }
        judgement
    }

    fn judge_once(
        &self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        validated: Result<ValidatedCall, Reason>,
    ) -> Judgement {
        let rules = &self.rules;
        let mut facts = EvaluationFacts::new(rules.policy_store.floor_version());
        let ruling = match validated {
            Err(reason) => Break(req.deny(reason, Stage::Validate)),
            Ok(call) => {
                facts.task_grant_digest = call.input.context.task_grant.digest;
                rules
                    .authorize(req, &call.input, advisor, &mut facts)
                    .map_continue(|permit| {
                        Box::new(PermittedCall {
                            call,
                            permit,
                            if_spent: None,
                        })
                    })
            }
        };
        Judgement {
            rules: Arc::clone(rules),
            facts,
            ruling,
        }
    }

    /// Runs Gate 4 (validation, projection, `arg_zones`, `RecordCheck`,
    /// `task_grant`, and exact `policy_version`), Gate 5a (Cedar), and Gate 5b
    /// (advisor) without mutating budgets, behaviour counters, or open
    /// operations.
    pub(crate) fn assess_for_approval(
        self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> ApprovalAssessment {
        let call = match self.rules.validate_call(req, now, false) {
            Ok(call) => call,
            Err(reason) => {
                return ApprovalAssessment::Deny {
                    refusal: req.refusal(reason, Stage::Validate),
                };
            }
        };
        let policy_version = call.binding.policy_version;
        let mut facts = EvaluationFacts::new(self.rules.policy_store.floor_version());
        facts.task_grant_digest = call.input.context.task_grant.digest;
        match self.rules.authorize(req, &call.input, advisor, &mut facts) {
            Continue(permit) => {
                if !call.covered_by(&permit) {
                    return ApprovalAssessment::Deny {
                        refusal: req.refusal(Reason::PolicyError, Stage::Authorize),
                    };
                }
                ApprovalAssessment::Allow { policy_version }
            }
            Break(EngineDecision::Hold {
                cedar_holds,
                advisor_hold,
                ..
            }) => ApprovalAssessment::Hold {
                policy_version,
                cedar_holds,
                advisor_hold,
            },
            Break(EngineDecision::Outage { refusal, .. }) => ApprovalAssessment::Outage { refusal },
            Break(EngineDecision::Deny { refusal, .. })
            | Break(EngineDecision::BudgetDenied { refusal, .. }) => {
                ApprovalAssessment::Deny { refusal }
            }
            Break(EngineDecision::Allow(_)) => ApprovalAssessment::Deny {
                refusal: req.refusal(Reason::PolicyError, Stage::Authorize),
            },
        }
    }
}

impl Rules {
    // Gate 4 (RMP-048). Build the exact input shared by Cedar and the advisor.
    fn validate_call(
        &self,
        req: &EngineCallRequest<'_>,
        now: UnixMillis,
        reused: bool,
    ) -> Result<ValidatedCall, Reason> {
        let limits = &tatarus_canon::Limits::DEFAULT;
        let canonical = tatarus_canon::parse(req.raw_arguments_json, limits)
            .map_err(|_| Reason::InvalidArguments)?;
        let projected = project(req.schema, &canonical)
            .map_err(|err| err.reason())?
            .into_json();
        let Some((cedar_arg_zones, omitted_zone3)) =
            validate_and_project_arg_zones(&req.arg_zones, &canonical, &projected)
        else {
            return Err(Reason::PolicyError);
        };
        let effective_tree = if omitted_zone3 {
            raise_untrusted_taint(req.tree_taint)
        } else {
            req.tree_taint
        };
        let target =
            validate_and_merge_target(&req.tool, &req.target).ok_or(Reason::PolicyError)?;
        let registered = req
            .registry
            .tool(&req.tool.backend, &req.tool.name)
            .ok_or(Reason::PolicyError)?;
        let binding = dispatch_binding(req, &canonical, registered, &self.policy_store)
            .ok_or(Reason::PolicyError)?;
        let route_behaviour = match req.route {
            // A gateway call that names no route would silently drop a
            // signed tightening when the snapshot routes to this backend.
            // `None` is only for an enforcement point without routes.
            None if req.mode == EnforcementMode::Gateway
                && req
                    .registry
                    .routes()
                    .iter()
                    .any(|route| route.backend == req.tool.backend) =>
            {
                return Err(Reason::PolicyError);
            }
            None => None,
            Some(id) => req
                .registry
                .route(id)
                .filter(|route| route.backend == req.tool.backend)
                .ok_or(Reason::PolicyError)?
                .behaviour(),
        };

        if reused {
            return Err(Reason::PolicyError);
        }

        let argument = registered.record_argument.as_deref();
        let mut grant = grant::assess(req, &canonical, argument, self.record_check.as_deref(), now);
        if !grant.charges.is_empty() && self.grant_counter.is_none() {
            grant.facts.covered = false;
        }
        let input = DecisionInput {
            dispatch: Some(binding.clone()),
            principal: req.principal.clone(),
            action: req.action,
            resource: req.tool.clone(),
            context: CallContext {
                sub: req.sub.clone(),
                scope: req.scope.clone(),
                tree: effective_tree,
                input: projected,
                arg_zones: cedar_arg_zones,
                task_grant: grant.facts,
                record_in_task_scope: grant.record_in_scope,
                mode: req.mode,
                high_assurance: req.high_assurance,
                hops_left: req.hops_left,
                key_custody: req.key_custody,
                approved_rules: req.approved_rules.clone(),
            },
        };
        // The Registry has checked the tool and backend. A stricter target
        // or a different enforcement mode must still use ordinary limits.
        let batched_read = registered.batched_reads()
            && req.mode == EnforcementMode::Gateway
            && matches!(target.kind, TargetKind::Tool)
            && target.effect == Effect::ReadOnly
            && !target.classes.is_high_impact();
        Ok(ValidatedCall {
            batched_read,
            route_behaviour,
            canonical,
            input,
            target,
            binding,
            requires_record: argument.is_some() && req.tool.effect != Effect::ReadOnly,
            charges: grant.charges,
        })
    }

    // Gates 5a and 5b (RMP-048, RMP-062). Only Cedar can supply a permit.
    fn authorize(
        &self,
        req: &EngineCallRequest<'_>,
        input: &DecisionInput,
        advisor: &mut dyn PolicyAdvisorPort,
        facts: &mut EvaluationFacts,
    ) -> ControlFlow<EngineDecision, Permit> {
        let start = Instant::now();
        let decision = evaluate(&self.policy_store, input);
        facts.policy_eval_micros = u64::try_from(start.elapsed().as_micros()).unwrap_or(u64::MAX);
        let (permit, cedar_holds) = match decision {
            Decision::Allow(permit) => (Some(permit), None),
            Decision::Deny(denial) => {
                return Break(EngineDecision::Deny {
                    refusal: req.refusal(denial.reason(), Stage::Authorize),
                    policy_denial: Some(Box::new(denial)),
                });
            }
            Decision::RequireApproval(holds) => (None, Some(holds)),
        };
        facts.input_digest = permit.as_ref().map(Permit::input_digest);

        // The advisor can narrow either an allow or a hold (POL-043).
        let mut advisor_hold = None;
        if self.advisor_required {
            match advisor.consult(input) {
                Ok(AdvisorVerdict::NoObjection) => {}
                Ok(AdvisorVerdict::RestrictDeny { .. }) => {
                    return Break(req.deny(Reason::PolicyDenied, Stage::Authorize));
                }
                Ok(AdvisorVerdict::RestrictHold {
                    rule_id,
                    approvers,
                    approver_count,
                }) => {
                    // Only the user in `sub` may satisfy `@approvers("self")`;
                    // mirror `tatarus-policy`'s `SelfApprovalWithoutUser` deny
                    // so an advisor hold cannot be cleared or parked on a
                    // non-user subject.
                    if approvers == Approvers::SelfUser && req.sub.as_user().is_none() {
                        return Break(req.deny(Reason::PolicyError, Stage::Authorize));
                    }
                    // A verified approval for this rule satisfies its hold (POL-049).
                    if !req.approved_rules.contains(&rule_id) {
                        advisor_hold = Some(Box::new(AdvisorHold {
                            rule_id,
                            approvers,
                            approver_count,
                        }));
                    }
                }
                Err(AdvisorFailure::Malformed) => {
                    // A malformed reply is a policy error (POL-035, PRIN-085).
                    return Break(req.deny(Reason::PolicyError, Stage::Authorize));
                }
                Err(failure @ (AdvisorFailure::Timeout | AdvisorFailure::Unavailable)) => {
                    let refusal = req
                        .refusal(Reason::DependencyUnavailable, Stage::Authorize)
                        .with_retry_after_secs(1);
                    return Break(EngineDecision::Outage { refusal, failure });
                }
            }
        }

        if cedar_holds.is_some() || advisor_hold.is_some() {
            let reason = hold_refusal_reason(cedar_holds.as_ref(), advisor_hold.as_deref());
            return Break(EngineDecision::Hold {
                refusal: req.refusal(reason, Stage::Authorize),
                cedar_holds,
                advisor_hold,
                ticket: req.hold_ticket_id.clone(),
            });
        }
        match permit {
            Some(permit) => Continue(permit),
            None => Break(req.deny(Reason::PolicyError, Stage::Authorize)),
        }
    }
}

impl DecisionEngine {
    fn reserve_budget_key(
        &mut self,
        key: &BudgetKey,
        txn: &Txn,
        estimated_units: u64,
        outage_share: OutageShare,
        now: UnixMillis,
    ) -> Result<Reservation, BudgetDenyReason> {
        let before = self.budgets.mutation_seq();
        let outcome = self
            .budgets
            .reserve(key, txn, estimated_units, outage_share, now);
        if self.budgets.mutation_seq() != before {
            self.bump_accounting_stamp();
        }
        outcome
    }

    // Gate 5c (RMP-053, LIFE-199, DEP-246).
    fn reserve_budget(
        &mut self,
        req: &EngineCallRequest<'_>,
        now: UnixMillis,
    ) -> ControlFlow<EngineDecision, Reservation> {
        let key = BudgetKey {
            tenant_id: req.tenant_id.to_owned(),
            subject: req.sub.clone(),
            pod: req.pod.clone(),
        };
        match self.reserve_budget_key(
            &key,
            req.txn,
            req.estimated_budget_units,
            req.outage_share,
            now,
        ) {
            Ok(reservation) => Continue(reservation),
            Err(detail) => {
                let reason = match detail {
                    BudgetDenyReason::IdentityBudgetExhausted { .. } => Reason::BudgetExhausted,
                    BudgetDenyReason::TxnCallCapExhausted { .. } => Reason::CallBudgetExhausted,
                };
                let refusal = req
                    .refusal(reason, Stage::Authorize)
                    .with_retry_after_secs(detail.retry_after_secs());
                Break(EngineDecision::BudgetDenied { refusal, detail })
            }
        }
    }

    // Gate 5d (THR-050, OBS-144, OBS-145). Only an anomaly carries detector detail.
    fn check_behaviour(
        &mut self,
        req: &EngineCallRequest<'_>,
        call: &ValidatedCall,
        now: UnixMillis,
        open: u32,
        facts: &mut EvaluationFacts,
    ) -> ControlFlow<EngineDecision> {
        let Ok(tree_id) = tree_identity(self.policy_store().trust_domain(), req.txn) else {
            return Break(req.deny(Reason::PolicyError, Stage::Authorize));
        };
        self.bump_accounting_stamp();
        let call_record = CallRecord {
            tree_id,
            backend: Some(req.tool.backend.clone()),
            tool_name: req.tool.name.clone(),
            call_signature: call_signature_for_backend(
                &req.tool.backend,
                &req.tool.name,
                &tatarus_canon::to_canonical_bytes(&call.canonical),
            ),
        };
        let profile = self
            .behaviour
            .profile_for(call.batched_read, call.route_behaviour);
        let (verdict, profile) = self.behaviour.check_with_open_calls_for_tenant(
            req.tenant_id,
            req.txn,
            &call_record,
            now,
            open,
            profile,
        );
        if let Verdict::Deny(anomaly) = verdict {
            let mut refusal = req.refusal(anomaly_reason(anomaly.kind), Stage::Authorize);
            if let Some(secs) = anomaly_retry_after_secs(&profile, anomaly.kind) {
                refusal = refusal.with_retry_after_secs(secs);
            }
            facts.anomaly = Some(anomaly);
            return Break(EngineDecision::Deny {
                refusal,
                policy_denial: None,
            });
        }
        Continue(())
    }

    /// Gate 8 settlement of exact call usage (`MED-167`). Closing the operation also
    /// ends its call for the behaviour detector.
    pub fn settle_call(&mut self, reservation: Reservation, actual_units: u64) -> bool {
        let before = self.budgets.mutation_seq();
        let ok = self.budgets.settle(reservation, actual_units);
        if self.budgets.mutation_seq() != before {
            self.bump_accounting_stamp();
        }
        self.forget_dead_operations(reservation);
        ok
    }

    /// Releases a budget reservation when a call is rejected or never dispatched
    /// (`LIFE-147`), and ends its call for the behaviour detector.
    pub fn release_rejected_call(&mut self, reservation: Reservation) -> bool {
        self.forget_operations_of(reservation, true);
        let before = self.budgets.mutation_seq();
        let released = self.budgets.release(reservation);
        if self.budgets.mutation_seq() != before {
            self.bump_accounting_stamp();
        }
        released
    }

    /// Drops the operation mapping of `reservation` once the ledger no longer holds it,
    /// whether it settled within the cap, settled over it, or was released. A refused
    /// settlement leaves the reservation live, so its mapping stays.
    fn forget_dead_operations(&mut self, reservation: Reservation) {
        if self.budgets.reserved_units(reservation).is_none() {
            self.forget_operations_of(reservation, false);
        }
    }

    fn end_call(&mut self, tenant_id: &str, tree: &Txn) {
        self.bump_accounting_stamp();
        let key = (tenant_id.to_owned(), tree.clone());
        if let Some(count) = self.open_by_tree.get_mut(&key) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.open_by_tree.remove(&key);
            }
        }
        self.behaviour.complete_for_tenant(tenant_id, tree);
    }

    /// Drops every operation mapped to `reservation`, records its finalized
    /// tombstone so the `OperationId` cannot be replayed, and tells the
    /// behaviour detector that each one's call has ended.
    fn forget_operations_of(&mut self, reservation: Reservation, release_task_grant: bool) {
        let mut ended: Vec<(String, OperationId, Txn, Option<TaskGrantReservation>)> = Vec::new();
        self.open_operations.retain(|(tenant_id, op_id), open| {
            if !open.pending_debit && open.reservation == reservation {
                ended.push((
                    tenant_id.clone(),
                    op_id.clone(),
                    open.tree.clone(),
                    open.task_grant.take(),
                ));
                false
            } else {
                true
            }
        });
        for (tenant_id, op_id, tree, tg) in ended {
            if release_task_grant && let Some(res) = tg {
                self.task_grants.release(res);
            }
            self.end_call(&tenant_id, &tree);
            self.record_finalized(tenant_id, tree, op_id);
        }
    }

    /// Tenant-guarded closure of an allowed operation (`AG-AUD-013`, `H7`).
    ///
    /// Refuses (`false`) if `operation` is not open under `tenant_id`, so one
    /// tenant can never settle or release another tenant's open reservation.
    pub fn close_tenant_operation(
        &mut self,
        tenant_id: &str,
        operation: &OperationId,
        outcome: Outcome,
        actual_units: Option<u64>,
    ) -> bool {
        let key = (tenant_id.to_owned(), operation.clone());
        if self
            .open_operations
            .get(&key)
            .is_some_and(|o| o.pending_debit)
        {
            return false;
        }
        if matches!((outcome, actual_units), (Outcome::Unknown, None)) {
            return self.open_operations.contains_key(&key);
        }
        let Some(reservation) = self.open_operations.get(&key).map(|o| o.reservation) else {
            return false;
        };
        let before = self.budgets.mutation_seq();
        let ok = match outcome {
            Outcome::NotSent | Outcome::Rejected => self.budgets.release(reservation),
            Outcome::Committed | Outcome::Unknown => {
                let units = actual_units
                    .or_else(|| self.budgets.reserved_units(reservation))
                    .unwrap_or(0);
                self.budgets.settle(reservation, units)
            }
        };
        if self.budgets.mutation_seq() != before {
            self.bump_accounting_stamp();
        }
        if self.budgets.reserved_units(reservation).is_none()
            && let Some(closed) = self.open_operations.remove(&key)
        {
            if matches!(outcome, Outcome::NotSent | Outcome::Rejected)
                && let Some(tg) = closed.task_grant
            {
                self.task_grants.release(tg);
            }
            self.end_call(tenant_id, &closed.tree);
            if !matches!(outcome, Outcome::NotSent) {
                self.record_finalized(tenant_id.to_owned(), closed.tree, operation.clone());
            }
        }
        ok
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
        let mut matched_tenant: Option<String> = None;
        for (tenant_id, op_id) in self.open_operations.keys() {
            if op_id == operation {
                if matched_tenant.is_some() {
                    return false;
                }
                matched_tenant = Some(tenant_id.clone());
            }
        }
        let Some(tenant_id) = matched_tenant else {
            return false;
        };
        self.close_tenant_operation(&tenant_id, operation, outcome, actual_units)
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

    #[test]
    fn finalized_tenant_eviction_preserves_busy_tenant_under_singleton_churn() {
        use super::{
            BudgetLedger, DecisionEngine, MAX_FINALIZED_TENANTS, OperationId, PolicyStore, Txn,
        };
        use tatarus_core::TrustDomain;
        use tatarus_policy::{
            ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PlatformFloor,
            PolicySchema,
        };

        let schema = PolicySchema::parse(BASE_SCHEMA).unwrap();
        let floor = PlatformFloor::load(&BundleSource {
            policies: "",
            version: BundleVersion(1),
            schema: &schema,
            annotation_semantics: ANNOTATION_SEMANTICS,
        })
        .unwrap();
        let store =
            PolicyStore::new(TrustDomain::parse("corp.example").unwrap(), floor, []).unwrap();
        let mut engine = DecisionEngine::new(store, BudgetLedger::default());
        let tree_a = Txn::from_random([1; 16]);
        let tree_b = Txn::from_random([2; 16]);
        let op1 = OperationId::from_random([3; 16]);
        let op2 = OperationId::from_random([4; 16]);

        // Populate a busy tenant first (oldest last_active_seq, 2 entries).
        engine.record_finalized("busy".to_owned(), tree_a.clone(), op1.clone());
        engine.record_finalized("busy".to_owned(), tree_b.clone(), op2.clone());

        // Fill remaining slots up to MAX_FINALIZED_TENANTS with single-entry tenants.
        for i in 1..MAX_FINALIZED_TENANTS {
            engine.record_finalized(format!("churn-{i}"), tree_a.clone(), op1.clone());
        }
        assert_eq!(engine.finalized_operations.len(), MAX_FINALIZED_TENANTS);

        // One more churn tenant must evict the oldest singleton ("churn-1"), not "busy".
        engine.record_finalized("churn-overflow".to_owned(), tree_a.clone(), op1.clone());
        assert_eq!(engine.finalized_operations.len(), MAX_FINALIZED_TENANTS);
        assert!(engine.is_finalized("busy", &tree_a, &op1));
        assert!(engine.is_finalized("busy", &tree_b, &op2));
        assert!(!engine.is_finalized("churn-1", &tree_a, &op1));
        assert!(engine.is_finalized("churn-overflow", &tree_a, &op1));
        assert_eq!(engine.finalized_total, MAX_FINALIZED_TENANTS + 1);
    }

    #[test]
    fn reserve_budget_preserves_accounting_stamp_on_non_mutating_denial() {
        use super::{BudgetKey, BudgetLedger, DecisionEngine, PolicyStore, Txn};
        use crate::budget::{BudgetDenyReason, BudgetPolicy, OutageShare};
        use std::time::Duration;
        use tatarus_core::{Subject, TrustDomain, UnixMillis};
        use tatarus_policy::{
            ANNOTATION_SEMANTICS, BASE_SCHEMA, BundleSource, BundleVersion, PlatformFloor,
            PolicySchema,
        };

        let schema = PolicySchema::parse(BASE_SCHEMA).unwrap();
        let floor = PlatformFloor::load(&BundleSource {
            policies: "",
            version: BundleVersion(1),
            schema: &schema,
            annotation_semantics: ANNOTATION_SEMANTICS,
        })
        .unwrap();
        let store =
            PolicyStore::new(TrustDomain::parse("corp.example").unwrap(), floor, []).unwrap();
        let mut engine = DecisionEngine::new(
            store,
            BudgetLedger::new(BudgetPolicy {
                unit_cap: 100,
                txn_call_cap: 1,
                window_secs: 60,
            }),
        );
        let key = BudgetKey {
            tenant_id: "tenant-a".to_owned(),
            subject: Subject::parse("usr_0000000000000001").unwrap(),
            pod: None,
        };
        let tree_1 = Txn::from_random([1; 16]);
        let tree_2 = Txn::from_random([2; 16]);
        let t0 = UnixMillis(1_800_000_000_000);

        let res = engine
            .reserve_budget_key(&key, &tree_1, 100, OutageShare::CONNECTED, t0)
            .unwrap();
        assert!(engine.settle_call(res, 100));
        let stamp_settled = engine.accounting_stamp();

        // Refused tree-cap retry without expired entries must NOT bump accounting_stamp.
        assert!(matches!(
            engine.reserve_budget_key(&key, &tree_1, 10, OutageShare::CONNECTED, t0),
            Err(BudgetDenyReason::TxnCallCapExhausted { .. })
        ));
        assert_eq!(engine.accounting_stamp(), stamp_settled);

        // Refused unit-cap retry within the active window must NOT bump accounting_stamp.
        assert!(matches!(
            engine.reserve_budget_key(&key, &tree_2, 10, OutageShare::CONNECTED, t0),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));
        assert_eq!(engine.accounting_stamp(), stamp_settled);

        // Refused settlement on an unknown reservation handle must NOT bump accounting_stamp.
        assert!(!engine.settle_call(res, 10));
        assert!(!engine.release_rejected_call(res));
        assert_eq!(engine.accounting_stamp(), stamp_settled);

        // Rolling an elapsed window mutates persisted state even when the call still denies,
        // so accounting_stamp MUST advance.
        assert!(matches!(
            engine.reserve_budget_key(
                &key,
                &tree_2,
                200,
                OutageShare::CONNECTED,
                t0.plus(Duration::from_secs(61)),
            ),
            Err(BudgetDenyReason::IdentityBudgetExhausted { .. })
        ));
        assert_ne!(engine.accounting_stamp(), stamp_settled);
    }
}
