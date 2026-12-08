//! Phase 2 Local Decision Engine orchestrating Gate 4 (`tatarus-schema`),
//! Gate 5 (`tatarus-policy` + restrict-only [`PolicyAdvisorPort`] +
//! identity-keyed [`BudgetLedger`]), action-class receipt recording, and
//! [`tatarus_pep::EngineReply`] bridging (`RMP-048`, `RMP-050`, `RMP-053`,
//! `RMP-062`, `LIFE-147`, `LIFE-199`, `MED-166`, `MED-167`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde_json::{Map as JsonMap, Value as JsonValue};
use tatarus_core::{
    ActionClass, ActionClasses, DataZone, Effect, EnforcementMode, KeyCustody, OperationId,
    Outcome, Reason, Refusal, RuleId, ScopeName, Sha256Digest, Stage, Subject, TaintView, TicketId,
    TraceId, Txn, UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_inspection::{ArgZoneIndex, ValueKind};
use tatarus_pep::{
    Allowed, EchoedTag, EngineAnswer, EngineReply, Pending, Reservation, Target, TargetKind,
};
use tatarus_policy::{
    ApproverCount, Approvers, CallContext, Decision, DecisionInput, Denial, Holds, Permit,
    PolicyAction, PolicyStore, Principal, Tool, VerifiedApprovals, evaluate,
};
use tatarus_schema::{CompiledSchema, project};

use crate::advisor::{AdvisorFailure, AdvisorVerdict, PolicyAdvisorPort};
use crate::budget::{BudgetDenyReason, BudgetKey, BudgetLedger, OutageShare, StreamBudgetVerdict};

const fn target_kind_rank(kind: TargetKind) -> u8 {
    match kind {
        TargetKind::Model => 0,
        TargetKind::Tool => 1,
        TargetKind::Agent => 2,
    }
}

/// Derives the authoritative PEP [`Target`] from a Registry-verified [`Tool`] (`CC-SWARM-006`).
#[must_use]
pub fn target_for_tool(tool: &Tool) -> Target {
    Target {
        kind: if tool.agentic {
            TargetKind::Agent
        } else {
            TargetKind::Tool
        },
        classes: tool.classes.clone(),
        effect: tool.effect,
    }
}

/// Verifies that the adapter-supplied `declared` target never under-classifies
/// the Registry-authoritative `tool` on any axis (`kind`, `classes`, `effect`),
/// and returns the conservative monotonic union (`CC-SWARM-006`).
fn validate_and_derive_target(tool: &Tool, declared: &Target) -> Result<Target, ()> {
    let derived = target_for_tool(tool);
    if target_kind_rank(declared.kind) < target_kind_rank(derived.kind) {
        return Err(());
    }
    if declared.effect < derived.effect {
        return Err(());
    }
    for class in derived.classes.iter() {
        if !declared.classes.contains(class) {
            return Err(());
        }
    }
    let merged_kind = if target_kind_rank(declared.kind) >= target_kind_rank(derived.kind) {
        declared.kind
    } else {
        derived.kind
    };
    let merged_effect = declared.effect.max(derived.effect);
    let mut merged_classes: BTreeSet<ActionClass> = derived.classes.iter().collect();
    merged_classes.extend(declared.classes.iter());
    let merged_vec: Vec<ActionClass> = merged_classes.into_iter().collect();
    let classes = ActionClasses::from_recorded(Some(&merged_vec));
    Ok(Target {
        kind: merged_kind,
        classes,
        effect: merged_effect,
    })
}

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
    let input_obj = projected_input.as_object();
    for (k, v) in zone_obj {
        let Some(num) = v.as_u64() else {
            return false;
        };
        if !(1..=3).contains(&num) {
            return false;
        }
        if let Some(in_map) = input_obj
            && !in_map.contains_key(k)
        {
            return false;
        }
    }
    if let Some(in_map) = input_obj
        && !in_map.keys().all(|k| zone_obj.contains_key(k))
    {
        return false;
    }
    true
}

fn arg_zones_contains_untrusted(arg_zones: &JsonValue) -> bool {
    arg_zones
        .as_object()
        .is_some_and(|map| map.values().any(|v| v.as_u64() == Some(3)))
}

fn effective_tree_taint(tree_taint: TaintView, arg_zones: &JsonValue) -> TaintView {
    if !arg_zones_contains_untrusted(arg_zones) {
        return tree_taint;
    }
    match tree_taint {
        TaintView::Unknown => TaintView::Unknown,
        TaintView::Known(flags) => TaintView::Known(flags.join(tatarus_core::TaintFlags {
            untrusted_content: true,
            sensitive_data: false,
        })),
    }
}

fn hold_refusal_reason(
    cedar_holds: Option<&Holds>,
    advisor_approvers: Option<&Approvers>,
) -> Reason {
    let cedar_is_group = cedar_holds.is_some_and(|holds| {
        holds
            .iter()
            .any(|h| matches!(h.approvers(), Approvers::Group { .. }))
    });
    let advisor_is_group = matches!(advisor_approvers, Some(Approvers::Group { .. }));
    if cedar_is_group || advisor_is_group {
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
    /// Action (`ToolsCall` or `ToolsList`).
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
    /// Relationship / ReBAC result (`record_in_task_scope`).
    pub record_in_task_scope: bool,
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
    /// Adapter-supplied PEP dispatch target assertion (verified monotonically against `tool`, `CC-SWARM-006`).
    pub target: Target,
    /// Optional approval ticket ID to attach when held.
    pub hold_ticket_id: Option<TicketId>,
}

/// Summary kind recorded on every [`EngineDecisionRecord`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordedOutcome {
    /// Call passed Gate 4, Gate 5 Cedar + advisor, and budget checks.
    Allow,
    /// Call was denied by Gate 4 schema, Gate 5 Cedar floor/team, or advisor.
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
    /// Canonical input digest when Gate 4 succeeded and Cedar evaluated the call.
    pub input_digest: Option<Sha256Digest>,
    /// Elapsed Cedar policy evaluation latency in microseconds (`RMP-062`).
    pub policy_eval_micros: u64,
}

/// Forwardable payload returned when the Engine allows a call.
///
/// Carries the unforgeable [`Permit`] from `tatarus-policy` alongside the
/// canonical validated [`DecisionInput`] so downstream dispatchers can verify
/// `permit.covers(&decision_input)` immediately before forwarding.
pub struct EngineAllowed {
    /// Unforgeable Cedar permit proving evaluation succeeded for `decision_input`.
    pub permit: Permit,
    /// Exact validated & typed [`DecisionInput`] covered by `permit`.
    pub decision_input: DecisionInput,
    /// Active budget reservation to settle at Gate 8 (`MED-167`) or release if unsent (`LIFE-147`).
    pub reservation: Reservation,
    /// Operation ID for the allowed call.
    pub operation: OperationId,
    /// Registry-authoritative verified PEP target (`CC-SWARM-006`).
    pub target: Target,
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
        cedar_holds: Option<Box<Holds>>,
        /// Advisor hold rule ID when narrowed by the external advisor.
        advisor_rule: Option<RuleId>,
        /// Advisor approver policy when narrowed by the external advisor (`CCA-043`).
        advisor_approvers: Option<Approvers>,
        /// Advisor approver count when narrowed by the external advisor (`CCA-043`).
        advisor_approver_count: Option<ApproverCount>,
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
                operation: allowed.operation.clone(),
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

/// Phase 2 Local Decision Engine (`engine` component).
pub struct DecisionEngine {
    policy_store: PolicyStore,
    budgets: BudgetLedger,
    open_operations: BTreeMap<OperationId, Reservation>,
    open_call_tags: BTreeMap<u128, OperationId>,
    mandatory_advisor: bool,
}

impl DecisionEngine {
    /// Constructs a new [`DecisionEngine`] from a validated [`PolicyStore`] and [`BudgetLedger`].
    #[must_use]
    pub const fn new(policy_store: PolicyStore, budgets: BudgetLedger) -> Self {
        Self {
            policy_store,
            budgets,
            open_operations: BTreeMap::new(),
            open_call_tags: BTreeMap::new(),
            mandatory_advisor: false,
        }
    }

    /// Configures whether external [`PolicyAdvisorPort`] consultation is mandatory
    /// regardless of `EngineCallRequest::consult_advisor` (`TG-AUD-094`).
    #[must_use]
    pub const fn with_mandatory_advisor(mut self, required: bool) -> Self {
        self.mandatory_advisor = required;
        self
    }

    /// Toggles mandatory [`PolicyAdvisorPort`] consultation (`TG-AUD-094`).
    pub const fn set_mandatory_advisor(&mut self, required: bool) {
        self.mandatory_advisor = required;
    }

    /// Borrow the underlying [`PolicyStore`].
    #[must_use]
    pub const fn policy_store(&self) -> &PolicyStore {
        &self.policy_store
    }

    /// Mutable access to the identity-keyed [`BudgetLedger`].
    #[must_use]
    pub const fn budgets_mut(&mut self) -> &mut BudgetLedger {
        &mut self.budgets
    }

    /// Read-only access to the identity-keyed [`BudgetLedger`].
    #[must_use]
    pub const fn budgets(&self) -> &BudgetLedger {
        &self.budgets
    }

    /// Evaluates a call while deriving `arg_zones` authoritatively inside the Engine
    /// from `req.raw_arguments_json` + `zone_index`, ignoring caller-supplied
    /// `req.arg_zones` (`NTG-SWARM-033`).
    pub fn evaluate_call_with_zone_index(
        &mut self,
        req: &EngineCallRequest<'_>,
        zone_index: &ArgZoneIndex,
        zone_key: &HmacKey,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        let derived = match derive_arg_zones(req.raw_arguments_json, zone_index, zone_key) {
            Ok(zones) => zones,
            Err(reason) => {
                let refusal =
                    Refusal::new(reason, Stage::Validate).with_trace(req.trace_id.clone());
                return EvaluationOutput {
                    decision: EngineDecision::Deny {
                        refusal,
                        policy_denial: None,
                    },
                    record: EngineDecisionRecord {
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes: req.tool.classes.clone(),
                        effect: req.tool.effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros: 0,
                    },
                };
            }
        };
        self.evaluate_call_inner(req, Some(&derived), None, advisor, now)
    }

    /// Evaluates a call and binds any opened Gate 5c reservation to `call_tag` so
    /// an adapter whose PEP `Admitted` step is dropped or cancelled before `Allow`
    /// arrives can release the reservation via [`Self::close_call_tag`] (`M-60-1`).
    pub fn evaluate_call_for_tag(
        &mut self,
        call_tag: u128,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        self.evaluate_call_inner(req, None, Some(call_tag), advisor, now)
    }

    /// Evaluates a call through Gate 4 (canonical JSON + strict schema validation
    /// & typed projection), Gate 5a (Cedar platform floor + team Cedar/JSON rules),
    /// Gate 5b (restrict-only external advisor), and Gate 5c (identity-keyed budget
    /// reservation), recording [`ActionClasses`] (`RMP-050`) and Cedar latency (`RMP-062`).
    pub fn evaluate_call(
        &mut self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        self.evaluate_call_inner(req, None, None, advisor, now)
    }

    fn evaluate_call_inner(
        &mut self,
        req: &EngineCallRequest<'_>,
        derived_arg_zones: Option<&JsonValue>,
        call_tag: Option<u128>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        let action_classes = req.tool.classes.clone();
        let effect = req.tool.effect;

        // 0. Reject duplicate in-flight `operation_id` before touching budget (`M-60-1`, `CCA-044`).
        if self.open_operations.contains_key(&req.operation_id) {
            let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                .with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                },
            };
        }

        // 0b. Verify that `req.target` does not under-classify Registry-authoritative `req.tool`
        //     on any axis (`kind`, `classes`, `effect`) and derive the authoritative PEP `Target`
        //     (`CC-SWARM-006`).
        let Ok(verified_target) = validate_and_derive_target(&req.tool, &req.target) else {
            let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                .with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                },
            };
        };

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
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: None,
                            policy_eval_micros: 0,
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
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros: 0,
                    },
                };
            }
        };

        let projected_json = projected.into_json();
        let effective_zones = derived_arg_zones.unwrap_or(&req.arg_zones);
        if !validate_arg_zones(effective_zones, &projected_json) {
            let refusal =
                Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                },
            };
        }

        let decision_input = DecisionInput {
            principal: req.principal.clone(),
            action: req.action,
            resource: req.tool.clone(),
            context: CallContext {
                sub: req.sub.clone(),
                scope: req.scope.clone(),
                tree: effective_tree_taint(req.tree_taint, effective_zones),
                input: projected_json,
                arg_zones: effective_zones.clone(),
                record_in_task_scope: req.record_in_task_scope,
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
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros,
                    },
                };
            }
            Decision::RequireApproval(holds) => (None, Some(holds)),
        };

        let opt_input_digest = cedar_permit.as_ref().map(Permit::input_digest);

        // 3. Gate 5b: Restrict-only external policy advisor (`RMP-048`, `POL-043`, `NTG-SWARM-004`, `CCA-043`).
        // Runs on BOTH Cedar `Allow` and Cedar `RequireApproval` so the advisor can escalate a
        // Cedar hold to `RestrictDeny` or union an additional advisor hold, while NEVER lifting
        // a Cedar hold.
        let mut advisor_rule: Option<RuleId> = None;
        let mut advisor_approvers: Option<Approvers> = None;
        let mut advisor_approver_count: Option<ApproverCount> = None;
        if self.mandatory_advisor || req.consult_advisor {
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
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                        },
                    };
                }
                Ok(AdvisorVerdict::RestrictHold {
                    rule_id,
                    approvers,
                    approver_count,
                }) => {
                    // CCA-043: Skip an advisor hold whose rule is already verified in
                    // `req.approved_rules`; otherwise preserve its exact approver policy
                    // so Group holds map to `Reason::ApprovalPendingGroup`.
                    if !req.approved_rules.contains(&rule_id) {
                        advisor_rule = Some(rule_id);
                        advisor_approvers = Some(approvers);
                        advisor_approver_count = Some(approver_count);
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
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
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
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Outage,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                        },
                    };
                }
            }
        }

        if cedar_holds.is_some() || advisor_rule.is_some() {
            // `Grok-3` / `NTG-SWARM-012` / `CCA-043`: Map group-approval holds from EITHER
            // Cedar OR the external advisor to `Reason::ApprovalPendingGroup`.
            let reason = hold_refusal_reason(cedar_holds.as_ref(), advisor_approvers.as_ref());
            let refusal = Refusal::new(reason, Stage::Authorize).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Hold {
                    refusal,
                    cedar_holds: cedar_holds.map(Box::new),
                    advisor_rule,
                    advisor_approvers,
                    advisor_approver_count,
                    ticket: req.hold_ticket_id.clone(),
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Hold,
                    input_digest: opt_input_digest,
                    policy_eval_micros,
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
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros,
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
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::BudgetExhausted,
                        input_digest: Some(input_digest),
                        policy_eval_micros,
                    },
                };
            }
        };

        // 5. Final Permit coverage sanity check before returning `Allow`.
        if !permit.covers(&decision_input) {
            let _ = self.budgets.release(reservation);
            let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                .with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: Some(input_digest),
                    policy_eval_micros,
                },
            };
        }

        self.open_operations
            .insert(req.operation_id.clone(), reservation);
        if let Some(tag) = call_tag {
            self.open_call_tags.insert(tag, req.operation_id.clone());
        }

        EvaluationOutput {
            decision: EngineDecision::Allow(Box::new(EngineAllowed {
                permit,
                decision_input,
                reservation,
                operation: req.operation_id.clone(),
                target: verified_target,
            })),
            record: EngineDecisionRecord {
                tenant_id: req.tenant_id.to_owned(),
                action_classes,
                effect,
                outcome: RecordedOutcome::Allow,
                input_digest: Some(input_digest),
                policy_eval_micros,
            },
        }
    }

    /// Gate 8 settlement of exact call usage (`MED-167`).
    ///
    /// Always prunes `open_operations` whenever the reservation was consumed
    /// (including cap-breach settlements returning `false`), while keeping it open
    /// if settlement was refused for `actual_units == 0` (`AG-AUD-013`).
    pub fn settle_call(&mut self, reservation: Reservation, actual_units: u64) -> bool {
        let ok = self.budgets.settle(reservation, actual_units);
        if !self.budgets.is_active_reservation(reservation) {
            self.prune_closed_reservation(reservation);
        }
        ok
    }

    /// Releases a budget reservation when a call is rejected or never dispatched (`LIFE-147`).
    pub fn release_rejected_call(&mut self, reservation: Reservation) -> bool {
        self.prune_closed_reservation(reservation);
        self.budgets.release(reservation)
    }

    fn prune_closed_reservation(&mut self, reservation: Reservation) {
        let mut closed_ops = Vec::new();
        self.open_operations.retain(|op, &mut r| {
            if r == reservation {
                closed_ops.push(op.clone());
                false
            } else {
                true
            }
        });
        if !closed_ops.is_empty() {
            self.open_call_tags.retain(|_, op| !closed_ops.contains(op));
        }
    }

    /// Closes an allowed operation by [`OperationId`] and PEP [`Outcome`] (`AG-AUD-013`, `CCA-044`).
    ///
    /// Releases the Engine's internal budget reservation on [`Outcome::NotSent`] / [`Outcome::Rejected`],
    /// settles exact units on `Some(units)`, and settles the reserved estimate on
    /// `(Outcome::Committed, None)` so reservations never leak. If `settle` refuses an invalid
    /// settlement (such as `actual_units == 0` on a non-zero reservation), keeps the `open_operations`
    /// entry intact so the caller can retry with exact units or release cleanly.
    pub fn close_operation(
        &mut self,
        operation: &OperationId,
        outcome: Outcome,
        actual_units: Option<u64>,
    ) -> bool {
        if matches!((outcome, actual_units), (Outcome::Unknown, None)) {
            return self.open_operations.contains_key(operation);
        }
        let Some(&reservation) = self.open_operations.get(operation) else {
            return false;
        };
        let ok = match outcome {
            Outcome::NotSent | Outcome::Rejected => self.budgets.release(reservation),
            Outcome::Committed => match actual_units {
                Some(units) => self.budgets.settle(reservation, units),
                None => self.budgets.settle_reserved(reservation),
            },
            Outcome::Unknown => match actual_units {
                Some(units) => self.budgets.settle(reservation, units),
                None => true,
            },
        };
        if !self.budgets.is_active_reservation(reservation) {
            self.open_operations.remove(operation);
            self.open_call_tags.retain(|_, op| op != operation);
        }
        ok
    }

    /// Closes an operation previously registered via [`Self::evaluate_call_for_tag`]
    /// using only its PEP `CallTag::wire()` identifier (`M-60-1`), enabling cleanup
    /// when a PEP `Admitted` step drops or times out before `Allow` reaches the adapter.
    pub fn close_call_tag(
        &mut self,
        call_tag: u128,
        outcome: Outcome,
        actual_units: Option<u64>,
    ) -> bool {
        let Some(operation) = self.open_call_tags.get(&call_tag).cloned() else {
            return false;
        };
        let ok = self.close_operation(&operation, outcome, actual_units);
        if !self.open_operations.contains_key(&operation) {
            self.open_call_tags.remove(&call_tag);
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
