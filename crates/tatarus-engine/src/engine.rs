//! Phase 2 Local Decision Engine orchestrating Gate 4 (`tatarus-schema`
//! validation, typed projection, and argument-zone derivation from the
//! tree's [`ArgZoneIndex`]), Gate 5 (`tatarus-policy` + restrict-only
//! [`PolicyAdvisorPort`] + identity-keyed [`BudgetLedger`]), action-class
//! receipt recording, and [`tatarus_pep::EngineReply`] bridging (`RMP-048`,
//! `RMP-050`, `RMP-053`, `RMP-062`, `LIFE-147`, `LIFE-199`, `MED-166`,
//! `MED-167`, `CR-08`). Every top-level argument also carries a per-value
//! [`Provenance`] label; the label-based sink check and the opt-in coarse
//! taint relaxation live in [`crate::provenance`] (`CR-20`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use serde_json::{Map as JsonMap, Value as JsonValue};
use tatarus_core::provenance::{Provenance, SinkSet};
use tatarus_core::{
    ActionClasses, DataZone, Effect, EnforcementMode, KeyCustody, OperationId, Outcome, Reason,
    Refusal, RuleId, ScopeName, Sha256Digest, Stage, Subject, TaintView, TicketId, TraceId, Txn,
    UnixMillis,
};
use tatarus_crypto::HmacKey;
use tatarus_inspection::{ArgZoneIndex, ValueKind};
use tatarus_pep::{
    Allowed, EchoedTag, EngineAnswer, EngineReply, Pending, Reservation, Target, TargetKind,
};
use tatarus_policy::{
    Approvers, CallContext, Decision, DecisionInput, Denial, Holds, Permit, PolicyAction,
    PolicyStore, Principal, RuleTaint, Tool, VerifiedApprovals, evaluate_with_rule_taint,
};
use tatarus_schema::{CompiledSchema, OpaqueProperty, PolicyType, policy_type, project};

use crate::advisor::{AdvisorFailure, AdvisorHold, AdvisorVerdict, PolicyAdvisorPort};
use crate::budget::{BudgetDenyReason, BudgetKey, BudgetLedger, OutageShare, StreamBudgetVerdict};
use crate::provenance::{
    ProvenanceRecord, ProvenanceRules, SINK_DENIAL_REASON, SinkCheck, SinkDenial, check_sinks,
    coarse_taint_relaxation, target_sinks, tool_sinks,
};

/// Derives a Cedar `arg_zones` JSON object (`{"arg": 1|2|3}`) directly from canonical
/// JSON tool arguments and a [`tatarus_inspection::ArgZoneIndex`] (`NTG-SWARM-033`,
/// `L-151-2`).
///
/// Every top-level member of the arguments gets an entry, whether or not a schema
/// declares it, so this is the view an adapter can put on a receipt or a signing page.
/// The zone of a member is the least trusted zone of every string inside it, the
/// names of nested members included, since with no schema none of them is known to
/// be declared. A value the index has not seen takes the index's unmatched zone:
/// the preview has no tree taint, so it can show a value as more trusted than the
/// Engine, which takes such a value as untrusted content on a tree whose taint says
/// it has read some.
///
/// It is not an input to [`DecisionEngine::evaluate_call`]: the Engine derives the
/// zones itself, on every call, from [`EngineCallRequest::zone_index`] and
/// [`EngineCallRequest::zone_key`], for the arguments the schema declares, and a caller
/// can only narrow them through [`EngineCallRequest::narrowed_arg_zones`] (`CR-08`).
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
    let labeller = Labeller {
        index,
        key,
        unmatched: index.unmatched_zone(),
        declared_unread: &[],
    };
    let mut out = JsonMap::with_capacity(entries.len());
    let mut stack = Vec::new();
    for (name, val) in &entries {
        let label = labeller.label(val, Place::Unread, &mut stack);
        out.insert(name.to_owned(), JsonValue::from(label.zone().as_number()));
    }
    Ok(JsonValue::Object(out))
}

/// Why the Engine refused a call's argument zones at [`Stage::Validate`], before any
/// policy ran.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ArgZoneRefusal {
    /// A top-level argument that the tool's pinned schema does not declare. Policy
    /// could never read it, so no rule could allow the least trusted zone for it, and
    /// it would reach the tool server unjudged. Refused as
    /// [`Reason::InvalidArguments`], which is what a closed schema says about it.
    UndeclaredArgument,
    /// The caller's [`EngineCallRequest::narrowed_arg_zones`] is not an object, names
    /// an argument the projected input does not carry, holds a value that is not a
    /// zone number, or is looser than the zone the Engine derived. The adapter and the
    /// Engine disagree about provenance; refused as [`Reason::PolicyError`], the same
    /// reason a malformed zone object has always had, because an error is a deny.
    Narrowing,
}

impl ArgZoneRefusal {
    const fn reason(self) -> Reason {
        match self {
            Self::UndeclaredArgument => Reason::InvalidArguments,
            Self::Narrowing => Reason::PolicyError,
        }
    }
}

/// Derives `context.arg_zones` for one call from the tree's [`ArgZoneIndex`], checks
/// that every top-level argument is one the schema declares, and applies the caller's
/// narrowing (`CR-08`).
///
/// `arguments` is the canonical request object and `projected` its typed Gate 4
/// projection, so a member of `arguments` that `projected` lacks is one policy never
/// reads. Two such members are the Registry's declared choice when it pinned the
/// schema and are let through: a declared property given as `null`, which the
/// projection and Cedar both read as absent, and a declared property that policy
/// cannot read ([`CompiledSchema::opaque_properties`]), which Registry lint shows to
/// reviewers. Any other member is undeclared. It would take the least trusted zone,
/// no policy can allow Zone 3 for an argument it has no name for, and the call is
/// refused.
///
/// One zone object is built, keyed exactly by the projected arguments; the walk over a
/// value reuses one stack across arguments, and the declared-name checks run only for
/// a member the projection left out, which most calls do not have.
///
/// Alongside the zones, the per-value [`Provenance`] label of every top-level argument
/// is returned (`CR-20`), the declared members policy does not read included: their
/// value reaches the tool all the same, so the sink check and the coarse relaxation
/// read their label, although they have no zone for Cedar and cannot be narrowed. The
/// zone of a projected argument is [`Provenance::zone`] of its label, after the
/// caller's narrowing has demoted both. A value the index has not seen takes
/// `unmatched`.
fn derive_call_arg_zones(
    arguments: &tatarus_canon::Object,
    projected: &JsonMap<String, JsonValue>,
    schema: &CompiledSchema,
    labeller: &Labeller<'_>,
    narrowing: Option<&JsonValue>,
) -> Result<(JsonValue, BTreeMap<String, Provenance>), ArgZoneRefusal> {
    let mut readable: Option<PolicyType> = None;
    for (name, value) in arguments {
        if !projected.contains_key(name)
            && !is_declared_unread_property(schema, name, value, &mut readable)
        {
            return Err(ArgZoneRefusal::UndeclaredArgument);
        }
    }
    // The names inside an object that policy reads are the schema's, and are not
    // labelled; the walk needs the readable record only for such an argument.
    if readable.is_none()
        && arguments.iter().any(|(name, value)| {
            projected.contains_key(name) && matches!(value, tatarus_canon::Value::Object(_))
        })
    {
        readable = Some(policy_type(schema));
    }
    let top: &[(String, PolicyType, bool)] = match &readable {
        Some(PolicyType::Record(fields)) => fields,
        Some(_) | None => &[],
    };

    let mut labels = BTreeMap::new();
    let mut unread = BTreeMap::new();
    let mut stack = Vec::new();
    for (name, value) in arguments {
        if projected.contains_key(name) {
            let place = Place::Record {
                fields: top,
                path: Vec::new(),
            }
            .member(name, labeller.declared_unread)
            .0;
            labels.insert(name.to_owned(), labeller.label(value, place, &mut stack));
        } else {
            unread.insert(
                name.to_owned(),
                labeller.label(value, Place::Unread, &mut stack),
            );
        }
    }
    if let Some(narrowing) = narrowing {
        apply_narrowing(&mut labels, narrowing)?;
    }
    let zones = labels
        .iter()
        .map(|(name, label)| (name.clone(), JsonValue::from(label.zone().as_number())))
        .collect::<JsonMap<String, JsonValue>>();
    labels.extend(unread);
    Ok((JsonValue::Object(zones), labels))
}

/// Whether `name`, a top-level member that the projection left out, is a property the
/// schema declares but policy does not read: an opaque property with any value, or a
/// readable property whose value is `null`. The readable record is derived once per
/// call at most, and only on this path.
fn is_declared_unread_property(
    schema: &CompiledSchema,
    name: &str,
    value: &tatarus_canon::Value,
    readable: &mut Option<PolicyType>,
) -> bool {
    if is_opaque_property(schema.opaque_properties(), &[name]) {
        return true;
    }
    if !value.is_null() {
        return false;
    }
    let record = readable.get_or_insert_with(|| policy_type(schema));
    if let PolicyType::Record(fields) = record {
        fields.iter().any(|(field, _, _)| field == name)
    } else {
        false
    }
}

/// Whether the schema declares, at `path`, a property that policy cannot read.
fn is_opaque_property(opaque: &[OpaqueProperty], path: &[&str]) -> bool {
    declared_pointer(path)
        .is_some_and(|pointer| opaque.iter().any(|property| property.pointer == pointer))
}

/// The bounds `tatarus-schema` applies to the pointer of an opaque property: the RFC
/// 6901 pointer is cut at this many bytes, and its message form at this many
/// characters. A name whose pointer would be cut cannot be matched exactly, so it is
/// never taken for a declared property.
const OPAQUE_POINTER_MAX_BYTES: usize = 256;
const OPAQUE_POINTER_MAX_CHARS: usize = 128;

/// The pointer under which [`CompiledSchema::opaque_properties`] lists the property
/// reached through the member names `path`: the RFC 6901 pointer `/a/b`, with `~` and
/// `/` escaped, then rendered as `tatarus-schema` renders foreign text in a message,
/// where a backslash is doubled and every character that is not printable ASCII is
/// written as a `\u{..}` escape. `None` when either rendering would have cut it.
fn declared_pointer(path: &[&str]) -> Option<String> {
    let mut pointer = String::new();
    for name in path {
        pointer.push('/');
        for c in name.chars() {
            match c {
                '~' => pointer.push_str("~0"),
                '/' => pointer.push_str("~1"),
                other => pointer.push(other),
            }
            if pointer.len() > OPAQUE_POINTER_MAX_BYTES {
                return None;
            }
        }
        if pointer.len() > OPAQUE_POINTER_MAX_BYTES {
            return None;
        }
    }
    let mut shown = String::with_capacity(pointer.len());
    for (position, c) in pointer.chars().enumerate() {
        if position >= OPAQUE_POINTER_MAX_CHARS {
            return None;
        }
        if c == '\\' {
            shown.push_str("\\\\");
        } else if c == ' ' || c.is_ascii_graphic() {
            shown.push(c);
        } else {
            shown.extend(c.escape_unicode());
        }
    }
    Some(shown)
}

/// What the label walk knows about the place of a value in the arguments.
enum Place<'a> {
    /// A record policy reads: `fields` are its readable members, and `path` the
    /// member names that lead to it from the top of the arguments. The name of a
    /// member the schema declares here is the schema's, not data.
    Record {
        fields: &'a [(String, PolicyType, bool)],
        path: Vec<&'a str>,
    },
    /// Anything else: a scalar, a set, or a value policy does not read. The name of
    /// every member of an object here is data, as the Engine cannot tell a name the
    /// schema declares from one the caller chose.
    Unread,
}

impl<'a> Place<'a> {
    /// The place of the member `name` of an object at this place, and whether the
    /// schema declares that name here.
    fn member(&self, name: &'a str, declared_unread: &[OpaqueProperty]) -> (Self, bool) {
        let Self::Record { fields, path } = self else {
            return (Self::Unread, false);
        };
        let mut below = path.clone();
        below.push(name);
        match fields.iter().find(|(field, _, _)| field == name) {
            Some((_, PolicyType::Record(inner), _)) => (
                Self::Record {
                    fields: inner,
                    path: below,
                },
                true,
            ),
            Some(_) => (Self::Unread, true),
            None => (Self::Unread, is_opaque_property(declared_unread, &below)),
        }
    }
}

/// Derives the label of a value from the tree's index (`CR-20`).
struct Labeller<'a> {
    index: &'a ArgZoneIndex,
    key: &'a HmacKey,
    /// The zone of a value the index has not seen.
    unmatched: DataZone,
    /// The declared properties policy cannot read, whose names are the schema's.
    declared_unread: &'a [OpaqueProperty],
}

impl<'a> Labeller<'a> {
    /// The label of one string: its label in the index, at no more trusted a zone
    /// than [`Self::unmatched`] when the index has not seen it.
    fn text(&self, text: &str) -> Provenance {
        let resolution = self.index.resolve(self.key, text, ValueKind::Generic);
        let mut label = resolution.provenance;
        if resolution.all_seen_zones.is_empty() {
            label.demote_to(self.unmatched);
        }
        label
    }

    /// The join of the labels of every string inside `value` and of the name of
    /// every member the schema does not declare at its place; a value with no
    /// string takes a label with no origin at [`Self::unmatched`]. The label's zone
    /// is the least trusted zone of any of them, which is what the zone derivation
    /// has always been. `stack` is scratch space the caller keeps across values.
    fn label(
        &self,
        value: &'a tatarus_canon::Value,
        place: Place<'a>,
        stack: &mut Vec<(&'a tatarus_canon::Value, Place<'a>)>,
    ) -> Provenance {
        let mut joined: Option<Provenance> = None;
        stack.clear();
        stack.push((value, place));
        while let Some((cur, place)) = stack.pop() {
            match cur {
                tatarus_canon::Value::String(s) => join_into(&mut joined, self.text(s)),
                tatarus_canon::Value::Null
                | tatarus_canon::Value::Bool(_)
                | tatarus_canon::Value::Number(_) => {
                    join_into(&mut joined, Provenance::from_zone(self.unmatched));
                }
                tatarus_canon::Value::Array(items) => {
                    if items.is_empty() {
                        join_into(&mut joined, Provenance::from_zone(self.unmatched));
                    } else {
                        stack.extend(items.iter().map(|item| (item, Place::Unread)));
                    }
                }
                tatarus_canon::Value::Object(fields) => {
                    if fields.is_empty() {
                        join_into(&mut joined, Provenance::from_zone(self.unmatched));
                    }
                    for (name, member) in fields {
                        let (below, declared) = place.member(name, self.declared_unread);
                        if !declared {
                            join_into(&mut joined, self.text(name));
                        }
                        stack.push((member, below));
                    }
                }
            }
        }
        joined.unwrap_or_else(|| Provenance::from_zone(self.unmatched))
    }
}

/// Joins `label` into the label built so far.
fn join_into(joined: &mut Option<Provenance>, label: Provenance) {
    *joined = Some(match joined.take() {
        Some(prev) => prev.join(label),
        None => label,
    });
}

/// The zone of a value the tree's index has not seen: the index's own answer, and
/// Zone 3 whenever the tree's taint record says the tree has read untrusted content
/// or cannot be read. The index answers from what it has seen, and an index that has
/// not seen the content that tainted the tree (a fresh index, or the taint came from
/// another node) cannot tell a value from that content apart from one the user typed.
fn unmatched_zone(index: &ArgZoneIndex, tree: TaintView) -> DataZone {
    if tree.effective().untrusted_content {
        DataZone::Zone3
    } else {
        index.unmatched_zone()
    }
}

/// Applies the caller's narrowing to the derived labels. Each entry must name a
/// projected argument and hold a zone number that is the derived zone or a less
/// trusted one, and then demotes the label to it. An argument the caller does not
/// name keeps its derived label. Anything else is refused; nothing is corrected.
fn apply_narrowing(
    labels: &mut BTreeMap<String, Provenance>,
    narrowing: &JsonValue,
) -> Result<(), ArgZoneRefusal> {
    let Some(supplied) = narrowing.as_object() else {
        return Err(ArgZoneRefusal::Narrowing);
    };
    for (name, value) in supplied {
        let Some(label) = labels.get_mut(name) else {
            return Err(ArgZoneRefusal::Narrowing);
        };
        let supplied_zone = zone_from_json(value).ok_or(ArgZoneRefusal::Narrowing)?;
        if supplied_zone < label.zone() {
            return Err(ArgZoneRefusal::Narrowing);
        }
        label.demote_to(supplied_zone);
    }
    Ok(())
}

/// Reads a zone number `1`, `2` or `3`; any other JSON value is `None`.
fn zone_from_json(value: &JsonValue) -> Option<DataZone> {
    value
        .as_u64()
        .and_then(|number| u8::try_from(number).ok())
        .and_then(|number| DataZone::try_from(number).ok())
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
        kind: supplied.kind,
        classes: ActionClasses::from_recorded(Some(&merged_classes)),
        effect: supplied.effect.max(tool.effect),
    })
}

/// Whether a verified approval for `rule` is one the Engine can show a group gave: an
/// approval rule of the store whose approvers are a group, or the rule of the
/// advisor's hold in this evaluation when it asked for a group. An approval of a rule
/// the store says the user in `sub` approves, or of a rule the Engine cannot place,
/// is not.
fn approval_names_a_group(
    store: &PolicyStore,
    advisor_group_rule: Option<&RuleId>,
    rule: &RuleId,
) -> bool {
    match store.hold_approvers(rule) {
        Some(Approvers::Group { .. }) => true,
        Some(Approvers::SelfUser) => false,
        None => advisor_group_rule == Some(rule),
    }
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

/// A refusal at [`Stage::Validate`]: no policy ran, so the record carries no input
/// digest and no Cedar latency, and no budget was touched.
fn deny_at_validate(
    req: &EngineCallRequest<'_>,
    action_classes: ActionClasses,
    effect: Effect,
    reason: Reason,
) -> EvaluationOutput {
    let refusal = Refusal::new(reason, Stage::Validate).with_trace(req.trace_id.clone());
    EvaluationOutput {
        decision: EngineDecision::Deny {
            refusal,
            policy_denial: None,
            sink_denial: None,
        },
        record: EngineDecisionRecord {
            tenant_id: req.tenant_id.to_owned(),
            action_classes,
            effect,
            outcome: RecordedOutcome::Deny,
            input_digest: None,
            policy_eval_micros: 0,
            provenance: ProvenanceRecord::default(),
        },
    }
}

/// Request submitted to [`DecisionEngine::evaluate_call`].
///
/// # Trust boundary
///
/// The Engine derives what it can and refuses what it cannot check. The data zone of
/// every argument is derived here from [`zone_index`](Self::zone_index) and never taken
/// from the caller: [`narrowed_arg_zones`](Self::narrowed_arg_zones) may only make a
/// derived zone less trusted (`CR-08`). The PEP [`target`](Self::target) is checked
/// against the Registry [`tool`](Self::tool) and may only be stricter. Two inputs the
/// Engine cannot derive and takes as given, so they must come from their authoritative
/// stores and from nowhere else: [`tree_taint`](Self::tree_taint) from the tree's taint
/// store and [`approved_rules`](Self::approved_rules) from the Approval store's
/// verification of tickets against this exact request.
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
    /// Compiled Gate 4 argument schema for `tool`, pinned by the Registry. It decides
    /// which arguments policy reads and, with that, which top-level members the Engine
    /// accepts at all: a member it does not declare is refused with
    /// [`Reason::InvalidArguments`] at [`Stage::Validate`], whether the schema is open
    /// or closed (`CR-08`). A declared property that policy cannot read
    /// ([`CompiledSchema::opaque_properties`]) is the Registry's reviewed choice and is
    /// let through without a zone; it still gets a provenance label, which the sink
    /// check and the coarse relaxation read (`CR-20`).
    pub schema: &'a CompiledSchema,
    /// Raw JSON request arguments bytes parsed via RFC 8785 strict canonical parser.
    pub raw_arguments_json: &'a [u8],
    /// The delegation tree's argument-zone index: the zones in which every value the
    /// tree has read was seen (`INS-078..095`). The Engine derives `context.arg_zones`
    /// from it on every call, for the arguments the schema declares, and never takes a
    /// zone label from the caller as truth (`CR-08`). It is a required reference and
    /// not an option on purpose: a request cannot be built without one, so there is no
    /// default zone to fall back to.
    pub zone_index: &'a ArgZoneIndex,
    /// The keyed-digest key under which `zone_index` was built. The index must be
    /// bound to [`txn`](Self::txn) and this key
    /// ([`ArgZoneIndex::is_bound_to`]), or the call is refused `policy_error`.
    pub zone_key: &'a HmacKey,
    /// Zones the caller asserts on top of the derived ones, as a JSON object from
    /// argument name to zone number (`{"arg": 1|2|3}`), or `None` to let the derived
    /// zones stand. An entry may only narrow: it must name an argument the projected
    /// input carries and give the derived zone or a less trusted one, and is then
    /// taken. An argument that is not named keeps its derived zone. An entry that is
    /// looser than the derived zone, names an argument the input does not carry, or is
    /// not a zone number refuses the call with [`Reason::PolicyError`] at
    /// [`Stage::Validate`]; nothing is silently corrected (`CR-08`).
    pub narrowed_arg_zones: Option<JsonValue>,
    /// What the tool's bundle says about per-value provenance (`CR-20`): which sinks
    /// each trust class may reach and whether the coarse taint flags may be relaxed
    /// for a call whose arguments all carry trusted labels. The adapter builds it
    /// from the bundle's declared option; [`ProvenanceRules::default`] is Cedar-only
    /// sinks and the coarse check required, which is the behaviour before `CR-20`.
    pub provenance: ProvenanceRules,
    /// Authenticated user subject (`RMP-053`).
    pub sub: Subject,
    /// Optional pod UID for per-replica budget scoping (`IDN-039`).
    pub pod: Option<tatarus_core::PodUid>,
    /// Verified token scopes.
    pub scope: BTreeSet<ScopeName>,
    /// Delegation tree taint state.
    ///
    /// A boundary note, not a derivation: the Engine cannot compute the tree's taint
    /// from a single call and takes this value as given. It must be read from the
    /// authoritative taint store for `txn` by the adapter, never from the request
    /// body, a header the caller controls, or a hint found in content.
    ///
    /// The Engine reads it as given in three places that no opt-in relaxes: a value
    /// the zone index has not seen is Zone 3 when its `untrusted_content` flag is set
    /// or the view is unknown; on such a tree the user in `sub` is never the approver
    /// of a hold, the advisor's included (C-5, `INV-11`); and it is the taint the
    /// policy input, the advisor and the permit carry. Only the `context.tree`
    /// attribute the Cedar rules read may be relaxed, by
    /// [`ProvenanceRules::coarse_taint`] (`CR-20`).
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
    ///
    /// A boundary note, not a derivation: like `tree_taint`, the Engine takes this
    /// value as given and does not re-verify ticket signatures here. It must be the
    /// Approval store's verification of tickets against this request's digest, never a
    /// list of rule IDs the caller asserts.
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
    /// The per-value labels of the arguments and what the label checks did (`CR-20`).
    pub provenance: ProvenanceRecord,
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
    /// Resolved PEP target.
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
        /// The first argument, in name order, whose label refused one of the
        /// call's sinks, when that is what denied the call (`CR-20`). The record's
        /// [`ProvenanceRecord::sink_refusals`] lists every refusing argument.
        sink_denial: Option<Box<SinkDenial>>,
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
}

impl DecisionEngine {
    /// Constructs a new [`DecisionEngine`] from a validated [`PolicyStore`] and [`BudgetLedger`].
    #[must_use]
    pub const fn new(policy_store: PolicyStore, budgets: BudgetLedger) -> Self {
        Self {
            policy_store,
            budgets,
            open_operations: BTreeMap::new(),
        }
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
    /// Gate 5b (restrict-only external advisor), and Gate 5c (identity-keyed budget
    /// reservation), recording [`ActionClasses`] (`RMP-050`) and Cedar latency (`RMP-062`).
    pub fn evaluate_call(
        &mut self,
        req: &EngineCallRequest<'_>,
        advisor: &mut dyn PolicyAdvisorPort,
        now: UnixMillis,
    ) -> EvaluationOutput {
        let action_classes = req.tool.classes.clone();
        let effect = req.tool.effect;
        let mut provenance_record = ProvenanceRecord::default();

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
                            sink_denial: None,
                        },
                        record: EngineDecisionRecord {
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: None,
                            policy_eval_micros: 0,
                            provenance: provenance_record.clone(),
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
                        sink_denial: None,
                    },
                    record: EngineDecisionRecord {
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros: 0,
                        provenance: provenance_record.clone(),
                    },
                };
            }
        };

        let projected_json = projected.into_json();

        // The zone index must be the one built for this call's tree under this call's
        // key: sightings of another tree say nothing about this one, and a key mix-up
        // would make every lookup miss. An adapter that presents any other index has
        // been wired wrongly, so the decision cannot be computed: a deny.
        if !req.zone_index.is_bound_to(req.txn, req.zone_key) {
            return deny_at_validate(req, action_classes, effect, Reason::PolicyError);
        }

        // Gate 4, continued (`CR-08`): every top-level member must be one the schema
        // declares, and `context.arg_zones` is derived here from the tree's zone index.
        // The caller may narrow a derived zone and never loosen one. `project` has
        // already shown both values to be objects; anything else is refused all the same.
        let (arg_zones, arg_labels) = {
            let (Some(projected_object), tatarus_canon::Value::Object(arguments)) =
                (projected_json.as_object(), &canonical)
            else {
                return deny_at_validate(req, action_classes, effect, Reason::InvalidArguments);
            };
            let labeller = Labeller {
                index: req.zone_index,
                key: req.zone_key,
                unmatched: unmatched_zone(req.zone_index, req.tree_taint),
                declared_unread: req.schema.opaque_properties(),
            };
            match derive_call_arg_zones(
                arguments,
                projected_object,
                req.schema,
                &labeller,
                req.narrowed_arg_zones.as_ref(),
            ) {
                Ok((zones, mut labels)) => {
                    // `CR-20`: the bundle's sink policy narrows what each label may reach.
                    for label in labels.values_mut() {
                        label.apply_sink_policy(&req.provenance.sinks);
                    }
                    (zones, labels)
                }
                Err(refusal) => {
                    return deny_at_validate(req, action_classes, effect, refusal.reason());
                }
            }
        };
        // The coarse tree taint is what policy is given. With the bundle's opt-in, and
        // only then, the rules read a known `untrusted_content` flag cleared for a call
        // whose every argument carries a trusted label (`CR-20`). The input itself
        // keeps the tree's taint: the advisor, the permit and the check that keeps the
        // user from approving on a tainted tree read that (C-5, `INV-11`).
        let coarse_relaxed = coarse_taint_relaxation(
            &req.provenance,
            req.tree_taint,
            &arg_labels,
            &req.tool.namespace,
        );
        let rule_taint = if coarse_relaxed.is_some() {
            RuleTaint::UntrustedContentCleared
        } else {
            RuleTaint::Tree
        };
        provenance_record.arguments = arg_labels;
        provenance_record.coarse_taint_relaxed = coarse_relaxed;
        // C-5 (`INV-11`): the user in `sub` is never the approver of a call on a tree
        // whose own taint record says it has read untrusted content, or cannot be
        // read, and nobody can approve for a subject that is not a user. Read from
        // `req.tree_taint`, never from the view the rules read.
        let self_approval_barred =
            req.sub.as_user().is_none() || req.tree_taint.effective().untrusted_content;

        let Some(verified_target) = validate_and_merge_target(&req.tool, &req.target) else {
            let refusal =
                Refusal::new(Reason::PolicyError, Stage::Validate).with_trace(req.trace_id.clone());
            return EvaluationOutput {
                decision: EngineDecision::Deny {
                    refusal,
                    policy_denial: None,
                    sink_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                    provenance: provenance_record.clone(),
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
                    sink_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros: 0,
                    provenance: provenance_record.clone(),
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
                tree: req.tree_taint,
                input: projected_json,
                arg_zones,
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
        let cedar_decision =
            evaluate_with_rule_taint(&self.policy_store, &decision_input, rule_taint);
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
                        sink_denial: None,
                    },
                    record: EngineDecisionRecord {
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: None,
                        policy_eval_micros,
                        provenance: provenance_record.clone(),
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
        // The advisor's rule when it asked for a group, whose approval may release a
        // label on a tree where the user's own may not.
        let mut advisor_group_rule: Option<RuleId> = None;
        if req.consult_advisor {
            match advisor.consult(&decision_input) {
                Ok(AdvisorVerdict::NoObjection) => {}
                Ok(AdvisorVerdict::RestrictDeny { .. }) => {
                    let refusal = Refusal::new(Reason::PolicyDenied, Stage::Authorize)
                        .with_trace(req.trace_id.clone());
                    return EvaluationOutput {
                        decision: EngineDecision::Deny {
                            refusal,
                            policy_denial: None,
                            sink_denial: None,
                        },
                        record: EngineDecisionRecord {
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                            provenance: provenance_record.clone(),
                        },
                    };
                }
                Ok(AdvisorVerdict::RestrictHold {
                    rule_id,
                    approvers,
                    approver_count,
                }) => {
                    // C-5 (`INV-11`), as `tatarus-policy` decides it for a rule: a hold
                    // only the user in `sub` may approve is refused on a tree with
                    // untrusted content, or for a subject that is not a user, before
                    // anyone is asked, and an approval already recorded for it is not
                    // read. A policy error: the advisor asked for an approver that
                    // cannot be asked.
                    if approvers == Approvers::SelfUser && self_approval_barred {
                        let refusal = Refusal::new(Reason::PolicyError, Stage::Authorize)
                            .with_trace(req.trace_id.clone());
                        return EvaluationOutput {
                            decision: EngineDecision::Deny {
                                refusal,
                                policy_denial: None,
                                sink_denial: None,
                            },
                            record: EngineDecisionRecord {
                                tenant_id: req.tenant_id.to_owned(),
                                action_classes,
                                effect,
                                outcome: RecordedOutcome::Deny,
                                input_digest: opt_input_digest,
                                policy_eval_micros,
                                provenance: provenance_record.clone(),
                            },
                        };
                    }
                    if matches!(approvers, Approvers::Group { .. }) {
                        advisor_group_rule = Some(rule_id.clone());
                    }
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
                            sink_denial: None,
                        },
                        record: EngineDecisionRecord {
                            tenant_id: req.tenant_id.to_owned(),
                            action_classes,
                            effect,
                            outcome: RecordedOutcome::Deny,
                            input_digest: opt_input_digest,
                            policy_eval_micros,
                            provenance: provenance_record.clone(),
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
                            provenance: provenance_record.clone(),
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
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Hold,
                    input_digest: opt_input_digest,
                    policy_eval_micros,
                    provenance: provenance_record.clone(),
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
                    sink_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: None,
                    policy_eval_micros,
                    provenance: provenance_record.clone(),
                },
            };
        };
        let input_digest = permit.input_digest();

        // 3b. The label-based sink check (`CR-20`): an argument whose label does not
        // allow one of the sinks of the target the call is forwarded to refuses the
        // call with a fixed reason, whatever the tree's taint booleans say, unless a
        // verified approval for this exact request releases it, which is recorded as
        // a declassification. Where the user may not approve (C-5), only an approval
        // the Engine can show a group gave releases a label.
        let sinks: SinkSet = tool_sinks(&req.tool)
            .iter()
            .chain(target_sinks(&verified_target).iter())
            .collect();
        let releasing: BTreeSet<RuleId> = req
            .approved_rules
            .iter()
            .filter(|rule| {
                !self_approval_barred
                    || approval_names_a_group(&self.policy_store, advisor_group_rule.as_ref(), rule)
            })
            .cloned()
            .collect();
        match check_sinks(&provenance_record.arguments, &sinks, &releasing) {
            SinkCheck::Clear => {}
            SinkCheck::Released { refusals, record } => {
                provenance_record.sink_refusals = refusals;
                provenance_record.sink_declassification = Some(record);
            }
            SinkCheck::Denied(refusals) => {
                let denial = refusals.first().cloned().map(Box::new);
                provenance_record.sink_denial = denial.as_deref().cloned();
                provenance_record.sink_refusals = refusals;
                let refusal = Refusal::new(SINK_DENIAL_REASON, Stage::Authorize)
                    .with_trace(req.trace_id.clone());
                return EvaluationOutput {
                    decision: EngineDecision::Deny {
                        refusal,
                        policy_denial: None,
                        sink_denial: denial,
                    },
                    record: EngineDecisionRecord {
                        tenant_id: req.tenant_id.to_owned(),
                        action_classes,
                        effect,
                        outcome: RecordedOutcome::Deny,
                        input_digest: Some(input_digest),
                        policy_eval_micros,
                        provenance: provenance_record.clone(),
                    },
                };
            }
        }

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
                        provenance: provenance_record.clone(),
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
                    sink_denial: None,
                },
                record: EngineDecisionRecord {
                    tenant_id: req.tenant_id.to_owned(),
                    action_classes,
                    effect,
                    outcome: RecordedOutcome::Deny,
                    input_digest: Some(input_digest),
                    policy_eval_micros,
                    provenance: provenance_record.clone(),
                },
            };
        }

        self.open_operations
            .insert(req.operation_id.clone(), reservation);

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
                provenance: provenance_record.clone(),
            },
        }
    }

    /// Gate 8 settlement of exact call usage (`MED-167`).
    pub fn settle_call(&mut self, reservation: Reservation, actual_units: u64) -> bool {
        let ok = self.budgets.settle(reservation, actual_units);
        self.forget_dead_operations(reservation);
        ok
    }

    /// Releases a budget reservation when a call is rejected or never dispatched (`LIFE-147`).
    pub fn release_rejected_call(&mut self, reservation: Reservation) -> bool {
        self.open_operations.retain(|_, &mut r| r != reservation);
        self.budgets.release(reservation)
    }

    /// Drops the operation mapping of `reservation` once the ledger no longer holds it,
    /// whether it settled within the cap, settled over it, or was released. A refused
    /// settlement leaves the reservation live, so its mapping stays.
    fn forget_dead_operations(&mut self, reservation: Reservation) {
        if self.budgets.reserved_units(reservation).is_none() {
            self.open_operations.retain(|_, &mut r| r != reservation);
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
        let Some(reservation) = self.open_operations.get(operation).copied() else {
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
        if self.budgets.reserved_units(reservation).is_none() {
            self.open_operations.remove(operation);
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
