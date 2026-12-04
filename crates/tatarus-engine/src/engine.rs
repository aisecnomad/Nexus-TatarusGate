//! Gates 4–8 for an MCP `tools/call` (spec: *Request lifecycle*).
//!
//! Invariants this module holds, each tested in `tests/engine.rs`:
//!
//! * Nothing reaches a backend before gate 7 and nothing returns before gate 8.
//! * The bytes forwarded are the canonical bytes that were authorized. If
//!   inspection modifies the request, gates 4 and 5 run again (once).
//! * Any policy error denies; any dependency failure is a 503, never a deny.
//! * A high-impact call is not sent until its dispatch intent is durable in
//!   the audit WAL; a call that was sent and got no answer is
//!   `outcome_unknown` (504) and is never retried here.
//! * An approval counts only if the digest `H` recomputed over the request
//!   about to be sent equals the approved one.
//! * A tree the Engine has no record of is treated as fully tainted.
//! * A tool with a spend rule has its amount read from the canonical bytes
//!   that will be forwarded, before any intent is written. An amount that
//!   cannot be read denies with `policy_error`, and the call is recorded.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_approval::{ApprovalSubject, shape_digest};
use tatarus_canon::{Limits, Object, Value, canonical_bytes, parse};
use tatarus_crypto::{KeyedHasher, Sha256Digest, constant_time_eq, random_array, sha256};
use tatarus_dataflow::{
    ActionClass, Autonomy, CallFacts, Effect, ProvenanceIndex, Taint, TaintRule, TaintVerdict,
    Zone, evaluate as taint_rules,
};
use tatarus_pin::{ApprovedItem, CallRefusal, ItemKey, PinVerifier, tool_pin};
use tatarus_policy::{
    Advisor, ApproverSpec, BundleStore, Decision, DenyReason, Hold, HoldSource, PolicyInput,
    RuleId, VerifiedApprovals, evaluate as policy_evaluate,
};
use tatarus_receipt::{
    DispatchIntent, EnforcementMode, Event, InspectionDepth, MintHold, Outcome, ReceiptFields,
    rfc3339_millis,
};
use tatarus_revocation::{ActionClass as LadderClass, FreshnessLevel, permits};

use crate::error::{CallerError, Reason, Stage};
use crate::ports::{
    AuditWal, Backend, BackendAnswer, Direction, FastPath, FastVerdict, MintAnswer, MintApproval,
    TokenService, str_member,
};
use crate::registry::{Registry, ToolEntry, class_name};
use crate::spend::{self, SpendRule, Spending};

/// Rule id of the exfiltration taint hold.
pub const RULE_TAINT_EXFILTRATION: &str = "taint::exfiltration";
/// Rule id of the mutation taint hold.
pub const RULE_TAINT_MUTATION: &str = "taint::mutation";
/// Rule id of the hold raised when fast-path inspection is unsure.
pub const RULE_INSPECTION_UNSURE: &str = "inspection::unsure";
/// Floor hold on every destructive call (specification, *High-impact
/// actions*: "Destructive calls always need approval").
pub const RULE_EFFECT_DESTRUCTIVE: &str = "effect::destructive";
/// Receipt label for a refusal by the autonomy floor. Never shown to callers.
const RULE_AUTONOMY_FLOOR: &str = "autonomy::effect-floor";
/// Receipt label for a refusal by the freshness ladder. Never shown to callers.
const RULE_FRESHNESS_LADDER: &str = "freshness::ladder";

/// Node configuration.
#[derive(Debug, Clone)]
pub struct EngineConfig {
    /// Node id recorded in receipts.
    pub node_id: String,
    /// Enforcement mode of the point embedding this Engine.
    pub mode: EnforcementMode,
    /// Route option: when the fast path is late or absent on a call that is
    /// not high-impact, pass the content and mark the tree tainted instead of
    /// answering 503.
    pub pass_tainted: bool,
    /// `pinMaxAge`, seconds.
    pub pin_max_age_secs: u64,
}

/// Who is calling, from verified tokens (gates 1–2 ran in the enforcement point).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Caller {
    /// Opaque user.
    pub sub: String,
    /// Tenant.
    pub tenant: String,
    /// Delegation tree.
    pub txn: String,
    /// Actor chain, outermost first; the last entry is the calling agent.
    pub actor_chain: Vec<String>,
    /// Trace id.
    pub trace_id: Option<String>,
    /// The calling agent's autonomy level: the more restrictive of what its
    /// AgentBOM requested and what its signed grant allows. The enforcement
    /// point sets it from a verified grant, and sets `L1` when no valid
    /// grant exists, because an unsigned value counts as the most dangerous.
    pub autonomy: Autonomy,
}

/// The node's revocation state when gates 1 to 3 checked this call. The
/// enforcement point takes it from its verified heartbeat
/// (`tatarus_revocation::FreshnessMonitor`). It travels with the call, so the
/// Engine decides on, and records, the state the call was checked against.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SecurityState {
    /// Sequence number of the revocation list the node holds. The dispatch
    /// intent records it, so reconciliation can show which list was in force.
    pub revocation_list_seq: u64,
    /// Position on the degradation ladder (specification, *Freshness and the
    /// degradation ladder*).
    pub freshness: FreshnessLevel,
}

/// Approval evidence for a retried call. Build it only from a ticket the
/// approval service redeemed (WebAuthn assertions verified over `H`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalEvidence {
    /// The approved digest.
    pub approved_h: Sha256Digest,
    /// The ticket's nonce.
    pub ticket_nonce: [u8; 32],
    /// The ticket's expiry, Unix ms.
    pub ticket_expires_at_ms: u64,
    /// The rules the approvers approved.
    pub rules: Vec<RuleId>,
    /// Preview digest, where the class needed a preview.
    pub preview_digest: Option<Sha256Digest>,
}

/// An approval gate 7 accepted for this call: what the mint must redeem.
#[derive(Debug, Clone)]
struct Accepted {
    rules: Vec<String>,
    h: Sha256Digest,
    nonce: [u8; 32],
    expires_at_ms: u64,
}

/// One MCP `tools/call` as received by the enforcement point.
#[derive(Debug, Clone)]
pub struct ToolCall<'a> {
    /// Registry id of the MCP server on this route.
    pub server: &'a str,
    /// Raw request body.
    pub body: &'a [u8],
    /// `Mcp-Method` header, if sent.
    pub header_method: Option<&'a str>,
    /// `Mcp-Name` header, if sent.
    pub header_name: Option<&'a str>,
    /// Verified caller.
    pub caller: Caller,
    /// Approval evidence, on a retry after approval.
    pub approval: Option<ApprovalEvidence>,
    /// The node's revocation state for this call.
    pub security: SecurityState,
    /// Call deadline, Unix ms.
    pub deadline_ms: u64,
}

/// What the enforcement point needs to open an approval ticket. The ticket
/// adds its nonce and expiry; [`HoldRequest::subject`] then gives the exact
/// subject whose digest the approvers sign.
#[derive(Debug, Clone, PartialEq)]
pub struct HoldRequest {
    /// The holds, sorted.
    pub holds: Vec<Hold>,
    tool_name: String,
    tool_pin: Sha256Digest,
    arguments: Value,
    target: String,
    sub: String,
    actor_chain: Vec<String>,
    txn: String,
    bundle_version: u64,
}

impl HoldRequest {
    /// The approval subject for a ticket with `nonce` and `expires_at_ms`.
    #[must_use]
    pub fn subject(
        &self,
        nonce: [u8; 32],
        expires_at_ms: u64,
        preview_digest: Option<Sha256Digest>,
    ) -> ApprovalSubject {
        ApprovalSubject {
            tool_name: self.tool_name.clone(),
            tool_pin: self.tool_pin,
            arguments: self.arguments.clone(),
            idempotency_key: idempotency_key(&self.arguments),
            target: self.target.clone(),
            sub: self.sub.clone(),
            actor_chain: self.actor_chain.clone(),
            txn: self.txn.clone(),
            policy_bundle_version: self.bundle_version.to_string(),
            holding_rules: self.holds.iter().map(|h| h.rule_id.to_string()).collect(),
            ticket_nonce: nonce,
            ticket_expires_at_ms: expires_at_ms,
            preview_digest,
        }
    }
}

/// The idempotency key travels in the arguments as `idempotencyKey`, so it is
/// covered by `H` and by the canonical request.
fn idempotency_key(arguments: &Value) -> Option<String> {
    str_member(arguments, "idempotencyKey").map(str::to_owned)
}

/// The response the enforcement point sends back.
#[derive(Debug, Clone, PartialEq)]
pub enum Answer {
    /// Forward this body (already through gate 8).
    Forward {
        /// Response bytes.
        body: Vec<u8>,
        /// Outcome of the call.
        outcome: Outcome,
    },
    /// Refusal, outage or unknown outcome.
    Fail(CallerError),
    /// A person must approve first.
    Hold {
        /// Caller-facing refusal (`approval_required` or `approval_pending_group`).
        error: CallerError,
        /// For opening the ticket.
        request: Box<HoldRequest>,
    },
}

/// Result of [`Engine::handle_tool_call`].
#[derive(Debug, Clone, PartialEq)]
pub struct Handled {
    /// What to send back.
    pub answer: Answer,
    /// Receipt hashes written, in order.
    pub receipts: Vec<String>,
    /// Receipts that could not be written. Intents of high-impact calls
    /// are written synchronously before dispatch, so a gap here never hides
    /// an action; the spool records the gap and traffic continues.
    pub gaps: usize,
    /// The JSON-RPC id of the request, when it could be read, for
    /// [`CallerError::jsonrpc`].
    pub request_id: Option<Value>,
    /// Keyed hashes the caller must add to the tenant's list of Zone 3
    /// values (specification, *It follows a value into a record*): each
    /// identifier whose zone in this tree is Zone 3, in a write by a tainted
    /// tree that committed or may have. Empty for a read, a clean tree's
    /// write and a write that never landed.
    pub tenant_z3_additions: Vec<[u8; 32]>,
}

/// The services one call uses.
pub struct Ports<'a> {
    /// Fast-path inspection.
    pub fast_path: &'a mut dyn FastPath,
    /// Audit WAL.
    pub wal: &'a mut dyn AuditWal,
    /// Token Service.
    pub tokens: &'a mut dyn TokenService,
    /// Backend.
    pub backend: &'a mut dyn Backend,
    /// Policy advisor (restrict-only).
    pub advisor: &'a mut dyn Advisor,
}

impl std::fmt::Debug for Ports<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Ports")
    }
}

#[derive(Debug)]
struct TreeState {
    taint: Taint,
    provenance: ProvenanceIndex,
}

/// A request that passed gate 4.
#[derive(Debug, Clone)]
struct Validated {
    id: Option<Value>,
    entry: ToolEntry,
    /// The arguments as `canonical` spells them, not as the caller did.
    arguments: Value,
    canonical: Vec<u8>,
    /// The amount the call spends, where the tool has a spend rule.
    spending: Option<Spending>,
}

/// Facts recorded on the decision receipt as the call moves through gates.
#[derive(Debug, Clone, Default)]
struct Trail {
    request_id: Option<Value>,
    entry: Option<ToolEntry>,
    arguments_hash: Option<String>,
    argument_zones: BTreeMap<String, String>,
    bundle_version: Option<u64>,
    deciding_rule: Option<String>,
    fast_verdict: Option<String>,
    depth: Option<InspectionDepth>,
    approval_digest: Option<String>,
    op_id: Option<String>,
    request_digest: Option<String>,
    outcome: Option<Outcome>,
}

/// The Engine for one node.
pub struct Engine {
    config: EngineConfig,
    registry: Registry,
    pins: PinVerifier,
    policy: BundleStore,
    arguments_key: KeyedHasher,
    arguments_key_epoch: u64,
    index_key: [u8; 32],
    trees: BTreeMap<String, TreeState>,
    /// Ticket nonces whose approval has been spent on a mint, each kept
    /// until its ticket expires. An approval authorizes one dispatch
    /// (exchange rule 11); this stops a replay on this node. Across nodes
    /// only the Token Service marking the ticket used closes it (WP-TS1).
    redeemed: BTreeMap<[u8; 32], u64>,
    /// How to read the amount each spending tool's request moves, by
    /// (server, tool). Set by the operator with the Registry entry, never
    /// taken from a request.
    spend_rules: BTreeMap<(String, String), SpendRule>,
}

/// The call's arguments as the bytes that will be forwarded spell them.
/// Gates 5 to 7 decide on these, and the amount a call spends is read from
/// them, so what is authorized and reserved is what is sent: the canonical
/// form respells numbers, and one with more digits than a double holds is
/// forwarded rounded (`9007199254740995` is sent as `9007199254740996`).
///
/// The bytes can fail to parse where the caller's did not. The canonical
/// spelling can be longer (`1e20` is 21 digits), so it may be over the
/// request limit. And it can be an integer literal beyond 2^53 − 1, which
/// the parser refuses: `1e17` is spelled `100000000000000000`, and
/// `9007199254740993.0` becomes `9007199254740992`, a different value.
/// Such a request is refused as malformed, as the same value written as
/// plain digits is, rather than forwarded as bytes no reader accepts.
fn forwarded_arguments(canonical: &[u8]) -> Result<Value, Reason> {
    let forwarded = parse(canonical, &Limits::MCP_REQUEST).map_err(|p| {
        if p.is_size_limit() {
            Reason::OverLimit
        } else {
            Reason::MalformedRequest
        }
    })?;
    match forwarded
        .as_object()
        .and_then(|o| o.get("params"))
        .and_then(Value::as_object)
        .and_then(|p| p.get("arguments"))
    {
        None => Ok(Value::Object(Object::new())),
        Some(a @ Value::Object(_)) => Ok(a.clone()),
        Some(_) => Err(Reason::MalformedRequest),
    }
}

fn caller_error(call: &ToolCall<'_>, reason: Reason, stage: Stage) -> CallerError {
    let mut e = CallerError::new(reason, stage);
    e.trace_id.clone_from(&call.caller.trace_id);
    e
}

impl std::fmt::Debug for Engine {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Engine")
            .field("node_id", &self.config.node_id)
            .field("trees", &self.trees.len())
            .finish_non_exhaustive()
    }
}

impl Engine {
    /// An Engine. `arguments_key` is this node's key for the day
    /// (`KeyPurpose::ReceiptArguments`); `index_key` keys per-tree
    /// provenance indexes (`KeyPurpose::ArgumentIndex`).
    #[must_use]
    pub fn new(
        config: EngineConfig,
        policy: BundleStore,
        arguments_key: KeyedHasher,
        arguments_key_epoch: u64,
        index_key: [u8; 32],
    ) -> Self {
        let pins = PinVerifier::new(config.pin_max_age_secs);
        Self {
            config,
            registry: Registry::new(),
            pins,
            policy,
            arguments_key,
            arguments_key_epoch,
            index_key,
            trees: BTreeMap::new(),
            redeemed: BTreeMap::new(),
            spend_rules: BTreeMap::new(),
        }
    }

    /// Sets how to read the amount a tool's request spends, so that the
    /// Token Service can reserve it against the tenant's cumulative limit
    /// (specification, "Limits are cumulative"). From then on every call to
    /// the tool must carry a readable, positive amount in the rule's
    /// currency, or it is denied at gate 4; and every call is recorded, so
    /// its intent is durable before the mint.
    ///
    /// The Token Service, not this rule, holds the limit. A tool it limits
    /// and the Engine has no rule for is refused at the mint, because the
    /// call names no amount.
    pub fn set_spend_rule(&mut self, server: &str, tool: &str, rule: SpendRule) {
        self.spend_rules
            .insert((server.to_owned(), tool.to_owned()), rule);
    }

    /// Registers an approved tool: the Registry entry and the approved
    /// descriptor the model is shown. The entry's pin is computed here from
    /// the descriptor, so the two cannot disagree.
    ///
    /// # Errors
    /// The descriptor cannot be pinned (unknown field, bad type).
    pub fn register_tool(
        &mut self,
        mut entry: ToolEntry,
        approved_descriptor: Value,
        now_secs: u64,
    ) -> Result<(), tatarus_pin::PinError> {
        let pin = tool_pin(&approved_descriptor)?;
        entry.tool_pin = pin.digest;
        self.pins.approve(
            ItemKey::tool(&entry.server, &entry.name),
            ApprovedItem {
                digest: pin.digest,
                upgrade: None,
                approved_descriptor,
            },
            now_secs,
        );
        self.registry.insert(entry);
        Ok(())
    }

    /// The pin verifier, to feed live `tools/list` results.
    pub fn pins_mut(&mut self) -> &mut PinVerifier {
        &mut self.pins
    }

    /// The policy store, to install signed bundles.
    pub fn policy_mut(&mut self) -> &mut BundleStore {
        &mut self.policy
    }

    /// Opens a tree with the taint the Token Service recorded for it. Only
    /// the Token Service may open a tree clean; a tree never opened here is
    /// treated as fully tainted.
    ///
    /// Until [`Engine::load_tenant_z3`] reads the tenant's list of Zone 3
    /// values into the tree, every identifier argument counts as listed.
    pub fn open_tree(&mut self, txn: &str, taint: Taint) {
        let provenance = ProvenanceIndex::new(KeyedHasher::from_bytes(&self.index_key));
        self.trees
            .insert(txn.to_owned(), TreeState { taint, provenance });
    }

    /// Loads the tenant's list of Zone 3 values into a tree: the keyed
    /// hashes earlier trees reported in [`Handled::tenant_z3_additions`].
    /// `None` means the list could not be read, and then every identifier
    /// argument counts as listed.
    pub fn load_tenant_z3(&mut self, txn: &str, hashes: Option<Vec<[u8; 32]>>) {
        if let Some(tree) = self.trees.get_mut(txn) {
            tree.provenance.load_tenant_z3(hashes);
        }
    }

    /// Records content a tree took in outside tool calls (user turns, system
    /// prompt, retrieved documents) with its zone. Z3 content taints the tree.
    pub fn take_in(&mut self, txn: &str, text: &str, zone: Zone, sensitive: bool) {
        if let Some(tree) = self.trees.get_mut(txn) {
            tree.provenance.index(text, zone);
            raise(&mut tree.taint, zone, sensitive);
        }
    }

    /// Marks literals from the system prompt or tool descriptions: they never
    /// gain trust by matching an argument.
    pub fn exclude_literals(&mut self, txn: &str, text: &str) {
        if let Some(tree) = self.trees.get_mut(txn) {
            tree.provenance.exclude_literals(text);
        }
    }

    /// The taint the Engine would decide with for `txn`.
    #[must_use]
    pub fn taint(&self, txn: &str) -> Taint {
        self.trees
            .get(txn)
            .map_or_else(Taint::assume_worst, |t| t.taint.clone())
    }

    /// Runs gates 4–8 for one `tools/call`.
    pub fn handle_tool_call(
        &mut self,
        call: &ToolCall<'_>,
        ports: &mut Ports<'_>,
        now_ms: u64,
    ) -> Handled {
        let mut run = Run {
            receipts: Vec::new(),
            gaps: 0,
            trail: Trail::default(),
            tenant_z3: BTreeSet::new(),
        };
        let answer = match self.gates(call, ports, now_ms, &mut run) {
            Ok(answer) | Err(answer) => answer,
        };
        // Gate 8 recording: one decision receipt per call, whatever happened.
        let mut fields = self.decision_fields(call, &answer, &run.trail, now_ms);
        if let Answer::Fail(e) = &answer {
            fields.stage = Some(e.stage.number());
        }
        // A refusal stays a refusal even if its receipt is lost: turning it
        // into a 503 would invite a retry of a request policy refused.
        match ports.wal.append(&fields) {
            Ok(hash) => run.receipts.push(hash),
            Err(_) => run.gaps = run.gaps.saturating_add(1),
        }
        Handled {
            answer,
            receipts: run.receipts,
            gaps: run.gaps,
            request_id: run.trail.request_id,
            tenant_z3_additions: run.tenant_z3.into_iter().collect(),
        }
    }

    fn err(&self, call: &ToolCall<'_>, reason: Reason, stage: Stage) -> CallerError {
        caller_error(call, reason, stage)
    }

    fn gates(
        &mut self,
        call: &ToolCall<'_>,
        ports: &mut Ports<'_>,
        now_ms: u64,
        run: &mut Run,
    ) -> Result<Answer, Answer> {
        let fail = |e: CallerError| Answer::Fail(e);
        let now_secs = now_ms / 1000;

        // Gate 4, gate 5 and the request half of gate 6. A modified request
        // goes back to gate 4 exactly once.
        let mut body = call.body.to_vec();
        let mut modified_once = false;
        let (validated, holds, depth) = loop {
            let v = self.validate(call, &body, now_secs).map_err(fail)?;
            run.trail.request_id.clone_from(&v.id);
            run.trail.entry = Some(v.entry.clone());
            run.trail.arguments_hash = canonical_bytes(&v.arguments)
                .ok()
                .map(|b| hex(&self.arguments_key.tag(&b)));
            run.trail.request_digest = Some(sha256(&v.canonical).prefixed());
            let mut holds = self.authorize(call, &v, ports, &mut run.trail)?;
            match ports
                .fast_path
                .scan(Direction::Request, &v.entry.name, &v.canonical)
            {
                FastVerdict::Clean => {
                    run.trail.fast_verdict = Some("clean".into());
                    break (v, holds, InspectionDepth::FastPathOnly);
                }
                FastVerdict::Block => {
                    run.trail.fast_verdict = Some("block".into());
                    return Err(fail(self.err(
                        call,
                        Reason::InspectionDenied,
                        Stage::InspectRequest,
                    )));
                }
                FastVerdict::Unsure => {
                    run.trail.fast_verdict = Some("unsure".into());
                    holds.push(Hold {
                        rule_id: rule(RULE_INSPECTION_UNSURE),
                        approvers: ApproverSpec::Subject,
                        min_approvers: 1,
                        source: HoldSource::Floor,
                    });
                    break (v, holds, InspectionDepth::FastPathOnly);
                }
                FastVerdict::Modified(new_body) => {
                    run.trail.fast_verdict = Some("modified".into());
                    if modified_once {
                        return Err(fail(self.err(
                            call,
                            Reason::InspectionDenied,
                            Stage::InspectRequest,
                        )));
                    }
                    modified_once = true;
                    body = new_body;
                }
                FastVerdict::Unavailable => {
                    run.trail.fast_verdict = Some("unavailable".into());
                    if v.entry.high_impact() || !self.config.pass_tainted {
                        return Err(fail(self.err(
                            call,
                            Reason::DependencyUnavailable,
                            Stage::InspectRequest,
                        )));
                    }
                    if let Some(tree) = self.trees.get_mut(&call.caller.txn) {
                        tree.taint.untrusted_content = true;
                    }
                    break (v, holds, InspectionDepth::Skipped);
                }
            }
        };
        run.trail.depth = Some(depth);

        // Gate 7: approvals.
        let mut holds = holds;
        holds.sort();
        holds.dedup();
        let accepted = if holds.is_empty() {
            None
        } else {
            Some(self.check_approval(call, &validated, holds, ports, now_ms, run)?)
        };

        // Gate 7: dispatch, in order.
        let (bytes, outcome) =
            self.dispatch(call, &validated, accepted.as_ref(), ports, now_ms, run)?;

        // Gate 8: inspect response.
        self.inspect_response(call, &validated, bytes, outcome, ports)
    }

    fn validate(
        &self,
        call: &ToolCall<'_>,
        body: &[u8],
        now_secs: u64,
    ) -> Result<Validated, CallerError> {
        let e = |r: Reason| self.err(call, r, Stage::Validate);
        let value = parse(body, &Limits::MCP_REQUEST).map_err(|p| {
            if p.is_size_limit() {
                e(Reason::OverLimit)
            } else {
                e(Reason::MalformedRequest)
            }
        })?;
        let obj = value
            .as_object()
            .ok_or_else(|| e(Reason::MalformedRequest))?;
        let id = obj.get("id").cloned();
        let well_formed = str_member(&value, "jsonrpc") == Some("2.0")
            && matches!(id, Some(Value::String(_) | Value::Number(_)));
        let method = str_member(&value, "method").ok_or_else(|| e(Reason::MalformedRequest))?;
        if !well_formed || method != "tools/call" {
            return Err(e(Reason::MalformedRequest));
        }
        let params = obj
            .get("params")
            .ok_or_else(|| e(Reason::MalformedRequest))?;
        let name = str_member(params, "name").ok_or_else(|| e(Reason::MalformedRequest))?;
        if !matches!(
            params.as_object().and_then(|p| p.get("arguments")),
            None | Some(Value::Object(_))
        ) {
            return Err(e(Reason::MalformedRequest));
        }
        if call.header_method.is_some_and(|h| h != method)
            || call.header_name.is_some_and(|h| h != name)
        {
            return Err(e(Reason::HeaderBodyMismatch));
        }
        let entry = self
            .registry
            .get(call.server, name)
            .ok_or_else(|| e(Reason::ToolNotApproved))?
            .clone();
        match self
            .pins
            .may_call(&ItemKey::tool(call.server, name), now_secs)
        {
            Ok(()) => {}
            Err(CallRefusal::Stale) => return Err(e(Reason::PinStale)),
            Err(CallRefusal::NotApproved | CallRefusal::Drifted) => {
                return Err(e(Reason::ToolNotVerified));
            }
        }
        let canonical = canonical_bytes(&value).map_err(|_| e(Reason::OverLimit))?;
        let arguments = forwarded_arguments(&canonical).map_err(e)?;
        let spending = match self
            .spend_rules
            .get(&(call.server.to_owned(), name.to_owned()))
        {
            None => None,
            // An amount that is missing, does not convert exactly, or is
            // zero or less is an error, and an error denies.
            Some(rule) => Some(spend::read(rule, &arguments).map_err(|_| e(Reason::PolicyError))?),
        };
        Ok(Validated {
            id,
            entry,
            arguments,
            canonical,
            spending,
        })
    }

    /// Gate 5. Returns the holds (policy and taint) or the final answer.
    fn authorize(
        &mut self,
        call: &ToolCall<'_>,
        v: &Validated,
        ports: &mut Ports<'_>,
        trail: &mut Trail,
    ) -> Result<Vec<Hold>, Answer> {
        let e = |r: Reason| Answer::Fail(self.err(call, r, Stage::Authorize));

        // The autonomy floor (specification, *High-impact actions*): L1 and
        // L2 may use read-only tools, L3 may also write, and only L4 and L5
        // may ask for a destructive call. A refusal, so it comes before the
        // freshness check and is never turned into a 503.
        let needed = match v.entry.effect {
            Effect::Destructive => Autonomy::L4,
            Effect::Additive => Autonomy::L3,
            Effect::ReadOnly if v.entry.classes.contains(&ActionClass::CodeExecution) => {
                Autonomy::L3
            }
            Effect::ReadOnly => Autonomy::L1,
        };
        if call.caller.autonomy < needed {
            trail.deciding_rule = Some(RULE_AUTONOMY_FLOOR.to_owned());
            return Err(e(Reason::PolicyDenied));
        }

        // The freshness ladder. A node that cannot hear the Revocation
        // service gives up capability in steps; a refused step is an outage
        // (503 with Retry-After), never a refusal.
        let live = self.trees.contains_key(&call.caller.txn);
        if !permits(call.security.freshness, ladder_class(&v.entry, live)) {
            trail.deciding_rule = Some(RULE_FRESHNESS_LADDER.to_owned());
            return Err(e(Reason::DependencyUnavailable));
        }

        let bundle = self
            .policy
            .current()
            .ok_or_else(|| e(Reason::DependencyUnavailable))?;
        trail.bundle_version = Some(bundle.version());

        let taint = self.taint(&call.caller.txn);
        let fallback = if taint.untrusted_content {
            Zone::Z3
        } else {
            Zone::Z2
        };
        let mut arg_zones = Object::new();
        trail.argument_zones.clear();
        if let Some(args) = v.arguments.as_object() {
            for (name, value) in args.iter() {
                let zone = match (value.as_str(), self.trees.get(&call.caller.txn)) {
                    (Some(s), Some(tree)) => tree.provenance.arg_zone(s, fallback),
                    (_, None) => Zone::Z3,
                    (None, Some(_)) => fallback,
                };
                let _ = arg_zones.insert(name, Value::String(zone.label().to_owned()));
                trail
                    .argument_zones
                    .insert(name.to_owned(), zone.label().to_owned());
            }
        }

        let input = PolicyInput {
            principal: tatarus_policy::EntityRef::new("User", call.caller.sub.clone()),
            action: tatarus_policy::EntityRef::new("Action", "call_tool"),
            resource: tatarus_policy::EntityRef::new("Tool", v.entry.name.clone()),
            context: policy_context(&v.entry, &v.arguments, arg_zones, &taint),
            entities: Vec::new(),
        };
        let mut holds =
            match policy_evaluate(&bundle, &input, &VerifiedApprovals::none(), ports.advisor) {
                Decision::Allow { deciding_rule } => {
                    trail.deciding_rule = Some(deciding_rule.to_string());
                    Vec::new()
                }
                Decision::RequireApproval { holds } => holds,
                Decision::Deny { reason, rule, .. } => {
                    trail.deciding_rule = rule.map(|r| r.to_string());
                    return Err(e(match reason {
                        DenyReason::PolicyError => Reason::PolicyError,
                        _ => Reason::PolicyDenied,
                    }));
                }
                Decision::Unavailable { .. } => return Err(e(Reason::DependencyUnavailable)),
            };

        let facts = CallFacts {
            classes: v.entry.classes.clone(),
            effect: v.entry.effect,
            // Task-scope checks need the relationship service; until it is
            // wired, no record counts as in scope (the restrictive reading).
            record_in_task_scope: false,
            internal_record: v.entry.classes.is_empty(),
            autonomy: call.caller.autonomy,
        };
        if let TaintVerdict::RequireApproval(rules) = taint_rules(&taint, &facts) {
            for r in rules {
                let id = match r {
                    TaintRule::Exfiltration => RULE_TAINT_EXFILTRATION,
                    TaintRule::Mutation | TaintRule::StaticFloor => RULE_TAINT_MUTATION,
                };
                holds.push(Hold {
                    rule_id: rule(id),
                    approvers: ApproverSpec::Subject,
                    min_approvers: 1,
                    source: HoldSource::Floor,
                });
            }
        }
        // Destructive calls always need approval, whatever team policy says.
        if v.entry.effect == Effect::Destructive {
            holds.push(Hold {
                rule_id: rule(RULE_EFFECT_DESTRUCTIVE),
                approvers: ApproverSpec::Subject,
                min_approvers: 1,
                source: HoldSource::Floor,
            });
        }
        Ok(holds)
    }

    fn check_approval(
        &mut self,
        call: &ToolCall<'_>,
        v: &Validated,
        holds: Vec<Hold>,
        ports: &mut Ports<'_>,
        now_ms: u64,
        run: &mut Run,
    ) -> Result<Accepted, Answer> {
        let request = HoldRequest {
            holds,
            tool_name: v.entry.name.clone(),
            tool_pin: v.entry.tool_pin,
            arguments: v.arguments.clone(),
            target: v.entry.target.clone(),
            sub: call.caller.sub.clone(),
            actor_chain: call.caller.actor_chain.clone(),
            txn: call.caller.txn.clone(),
            bundle_version: run.trail.bundle_version.unwrap_or(0),
        };
        let e = |r: Reason| caller_error(call, r, Stage::Dispatch);
        let Some(evidence) = &call.approval else {
            let group = request
                .holds
                .iter()
                .any(|h| matches!(h.approvers, ApproverSpec::Group(_)));
            let reason = if group {
                Reason::ApprovalPendingGroup
            } else {
                Reason::ApprovalRequired
            };
            return Err(Answer::Hold {
                error: e(reason),
                request: Box::new(request),
            });
        };
        if now_ms >= evidence.ticket_expires_at_ms {
            return Err(Answer::Fail(e(Reason::ApprovalExpired)));
        }
        let h = request
            .subject(
                evidence.ticket_nonce,
                evidence.ticket_expires_at_ms,
                evidence.preview_digest,
            )
            .digest()
            .map_err(|_| Answer::Fail(e(Reason::ApprovalVoid)))?;
        run.trail.approval_digest = Some(h.prefixed());
        let covers_all = request
            .holds
            .iter()
            .all(|hold| evidence.rules.contains(&hold.rule_id));
        if !constant_time_eq(&h.0, &evidence.approved_h.0) || !covers_all {
            return Err(Answer::Fail(e(Reason::ApprovalVoid)));
        }
        // Single use: an approval already spent on a mint is void. Expired
        // entries go first; the expiry check above already refuses those.
        self.redeemed.retain(|_, expires| *expires > now_ms);
        if self.redeemed.contains_key(&evidence.ticket_nonce) {
            return Err(Answer::Fail(e(Reason::ApprovalVoid)));
        }
        // Re-run policy with the approvals: it must now allow outright.
        let bundle = self
            .policy
            .current()
            .ok_or_else(|| Answer::Fail(e(Reason::DependencyUnavailable)))?;
        let taint = self.taint(&call.caller.txn);
        let zones: Object = Object::from_pairs(
            run.trail
                .argument_zones
                .iter()
                .map(|(k, z)| (k.clone(), Value::String(z.clone()))),
        )
        .map_err(|_| Answer::Fail(e(Reason::PolicyError)))?;
        let input = PolicyInput {
            principal: tatarus_policy::EntityRef::new("User", call.caller.sub.clone()),
            action: tatarus_policy::EntityRef::new("Action", "call_tool"),
            resource: tatarus_policy::EntityRef::new("Tool", v.entry.name.clone()),
            context: policy_context(&v.entry, &v.arguments, zones, &taint),
            entities: Vec::new(),
        };
        let approvals = VerifiedApprovals::from_verified(evidence.rules.iter().cloned());
        match policy_evaluate(&bundle, &input, &approvals, ports.advisor) {
            Decision::Allow { deciding_rule } => {
                run.trail.deciding_rule = Some(deciding_rule.to_string());
            }
            Decision::Unavailable { .. } => {
                return Err(Answer::Fail(e(Reason::DependencyUnavailable)));
            }
            Decision::Deny {
                reason: DenyReason::PolicyError,
                ..
            } => return Err(Answer::Fail(e(Reason::PolicyError))),
            Decision::Deny { .. } | Decision::RequireApproval { .. } => {
                return Err(Answer::Fail(e(Reason::PolicyDenied)));
            }
        }
        Ok(Accepted {
            rules: request
                .holds
                .iter()
                .map(|h| h.rule_id.to_string())
                .collect(),
            h,
            nonce: evidence.ticket_nonce,
            expires_at_ms: evidence.ticket_expires_at_ms,
        })
    }

    fn dispatch(
        &mut self,
        call: &ToolCall<'_>,
        v: &Validated,
        accepted: Option<&Accepted>,
        ports: &mut Ports<'_>,
        now_ms: u64,
        run: &mut Run,
    ) -> Result<(Vec<u8>, Outcome), Answer> {
        let e = |r: Reason| caller_error(call, r, Stage::Dispatch);
        let op_bytes: [u8; 16] =
            random_array().map_err(|_| Answer::Fail(e(Reason::DependencyUnavailable)))?;
        let op_id = format!("op_{}", hex(&op_bytes));
        run.trail.op_id = Some(op_id.clone());
        // The Token Service compares this digest with the arguments stored on
        // the approval ticket, so it uses the same function.
        let shape = shape_digest(&v.arguments).map_err(|_| Answer::Fail(e(Reason::PolicyError)))?;
        let intent = DispatchIntent {
            op_id: op_id.clone(),
            txn: call.caller.txn.clone(),
            target: v.entry.target.clone(),
            tool_name: v.entry.name.clone(),
            tool_pin: v.entry.tool_pin.prefixed(),
            request_digest: sha256(&v.canonical).prefixed(),
            shape_digest: shape.prefixed(),
            idempotency_key: idempotency_key(&v.arguments),
            registry_entry_version: v.entry.entry_version,
            bundle_version: run.trail.bundle_version.unwrap_or(0),
            revocation_list_seq: call.security.revocation_list_seq,
            deadline_ms: call.deadline_ms,
        };
        // No record, no action covers "a high-impact call, an approved action
        // and a token mint" (specification, No record, no action), so an
        // approved call is recorded whatever the Registry says of the tool.
        // So is a call that spends: its reservation is kept or released by
        // the outcome recorded against its intent.
        let recorded = v.entry.high_impact() || accepted.is_some() || v.spending.is_some();
        let time = rfc3339_millis(now_ms);
        if recorded {
            // The intent is durable before anything leaves.
            let fields =
                intent.receipt_fields(time.clone(), self.config.node_id.clone(), self.config.mode);
            match ports.wal.append(&fields) {
                Ok(hash) => run.receipts.push(hash),
                Err(_) => return Err(Answer::Fail(e(Reason::AuditUnavailable))),
            }
        }
        let close = |ports: &mut Ports<'_>, run: &mut Run, outcome: Outcome| {
            run.trail.outcome = Some(outcome);
            if recorded {
                let mut f = intent.receipt_fields(
                    time.clone(),
                    self.config.node_id.clone(),
                    self.config.mode,
                );
                f.event = Event::DispatchOutcome;
                f.decision = "dispatch".into();
                f.reason = "dispatch_outcome".into();
                f.outcome = Some(outcome);
                match ports.wal.append(&f) {
                    Ok(hash) => run.receipts.push(hash),
                    Err(_) => run.gaps = run.gaps.saturating_add(1),
                }
            }
        };
        let approval = accepted.map(|a| MintApproval {
            ticket_nonce: &a.nonce,
            h: &a.h,
            rules: &a.rules,
        });
        let handle =
            match ports
                .tokens
                .mint_spending(&intent, approval.as_ref(), v.spending.as_ref())
            {
                MintAnswer::Minted(h) => {
                    // Spent at the mint, so an outage before it does not burn
                    // the approval. The Token Service's ticket store is the
                    // authority across nodes; this set only stops a replay on
                    // this node before it reaches the Token Service.
                    if let Some(a) = accepted {
                        self.redeemed.insert(a.nonce, a.expires_at_ms);
                    }
                    h
                }
                MintAnswer::Held(
                    MintHold::PossibleDuplicate { op_id: open }
                    | MintHold::UnresolvedUnknown { op_id: open },
                ) => {
                    close(ports, run, Outcome::NotSent);
                    return Err(Answer::Fail(e(Reason::OutcomeUnknown).with_op(open)));
                }
                MintAnswer::Refused => {
                    close(ports, run, Outcome::NotSent);
                    return Err(Answer::Fail(e(Reason::TokenRefused)));
                }
                MintAnswer::Unavailable => {
                    close(ports, run, Outcome::NotSent);
                    return Err(Answer::Fail(e(Reason::DependencyUnavailable)));
                }
            };
        let answer = ports.backend.send(&v.entry.target, &v.canonical, &handle);
        let (outcome, result) = match answer {
            BackendAnswer::Response(b) => (Outcome::Committed, Ok(b)),
            BackendAnswer::Rejected(b) => (Outcome::Rejected, Ok(b)),
            BackendAnswer::NotSent => (
                Outcome::NotSent,
                Err(Answer::Fail(e(Reason::DependencyUnavailable))),
            ),
            BackendAnswer::NoAnswer => (
                Outcome::Unknown,
                Err(Answer::Fail(
                    e(Reason::OutcomeUnknown).with_op(op_id.clone()),
                )),
            ),
        };
        ports.tokens.report(&op_id, outcome);
        close(ports, run, outcome);
        // A tainted tree's write that may have reached a record puts the
        // values whose zone in the tree is Zone 3 on the tenant's list, so a
        // later tree that reads them back from the record still sees Zone 3
        // (specification, *It follows a value into a record*). Unknown
        // counts: it may have landed. Each argument string is scanned
        // decoded, so an escaped newline beside a value cannot hide it. With
        // no tree nothing was found in trusted content, so every value counts.
        if v.entry.effect != Effect::ReadOnly
            && matches!(outcome, Outcome::Committed | Outcome::Unknown)
            && self.taint(&call.caller.txn).untrusted_content
        {
            let blank;
            let provenance = if let Some(tree) = self.trees.get(&call.caller.txn) {
                &tree.provenance
            } else {
                blank = ProvenanceIndex::new(KeyedHasher::from_bytes(&self.index_key));
                &blank
            };
            for text in texts_in(&v.arguments) {
                run.tenant_z3.extend(provenance.z3_values_in(&text));
            }
        }
        result.map(|b| (b, outcome))
    }

    fn inspect_response(
        &mut self,
        call: &ToolCall<'_>,
        v: &Validated,
        bytes: Vec<u8>,
        outcome: Outcome,
        ports: &mut Ports<'_>,
    ) -> Result<Answer, Answer> {
        let withheld =
            || Answer::Fail(self.err(call, Reason::ResponseWithheld, Stage::InspectResponse));
        let Ok(value) = parse(&bytes, &Limits::MCP_RESPONSE) else {
            return Err(withheld());
        };
        let Ok(canonical) = canonical_bytes(&value) else {
            return Err(withheld());
        };
        let mut zone = v.entry.result_zone;
        let body = match ports
            .fast_path
            .scan(Direction::Response, &v.entry.name, &canonical)
        {
            FastVerdict::Clean => canonical,
            FastVerdict::Modified(b) => b,
            FastVerdict::Block => return Err(withheld()),
            FastVerdict::Unsure => {
                zone = Zone::Z3;
                canonical
            }
            FastVerdict::Unavailable => {
                if !self.config.pass_tainted {
                    return Err(withheld());
                }
                zone = Zone::Z3;
                canonical
            }
        };
        if let Some(tree) = self.trees.get_mut(&call.caller.txn) {
            tree.provenance.index(&String::from_utf8_lossy(&body), zone);
            raise(&mut tree.taint, zone, v.entry.sensitive_source);
        }
        Ok(Answer::Forward { body, outcome })
    }

    fn decision_fields(
        &self,
        call: &ToolCall<'_>,
        answer: &Answer,
        trail: &Trail,
        now_ms: u64,
    ) -> ReceiptFields {
        let (decision, reason) = match answer {
            Answer::Forward { .. } => ("allow", "allowed"),
            Answer::Hold { error, .. } => ("require_approval", error.reason.code()),
            Answer::Fail(e) => match e.reason.kind() {
                crate::error::FailureKind::Refusal => ("deny", e.reason.code()),
                crate::error::FailureKind::Outage => ("unavailable", e.reason.code()),
                crate::error::FailureKind::OutcomeUnknown => ("allow", e.reason.code()),
            },
        };
        let mut f = ReceiptFields::new(
            rfc3339_millis(now_ms),
            self.config.node_id.clone(),
            Event::Decision,
            self.config.mode,
            decision,
            reason,
        );
        f.stage = Some(Stage::InspectResponse.number());
        f.trace_id.clone_from(&call.caller.trace_id);
        f.txn = Some(call.caller.txn.clone());
        f.sub = Some(call.caller.sub.clone());
        f.tenant = Some(call.caller.tenant.clone());
        f.actor = call.caller.actor_chain.last().cloned();
        f.actor_chain.clone_from(&call.caller.actor_chain);
        if let Some(entry) = &trail.entry {
            f.target = Some(entry.target.clone());
            f.tool_name = Some(entry.name.clone());
            f.tool_pin = Some(entry.tool_pin.prefixed());
            f.registry_entry_version = Some(entry.entry_version);
        }
        f.arguments_hash.clone_from(&trail.arguments_hash);
        f.arguments_key_epoch = trail
            .arguments_hash
            .as_ref()
            .map(|_| self.arguments_key_epoch);
        f.argument_zones.clone_from(&trail.argument_zones);
        f.zones_taken_in = zones_taken_in(&self.taint(&call.caller.txn));
        f.bundle_version = trail.bundle_version;
        f.deciding_rule.clone_from(&trail.deciding_rule);
        f.fast_path_verdict.clone_from(&trail.fast_verdict);
        f.inspection_depth = trail.depth;
        f.approval_digest.clone_from(&trail.approval_digest);
        f.op_id.clone_from(&trail.op_id);
        f.request_digest.clone_from(&trail.request_digest);
        f.outcome = trail.outcome;
        f
    }
}

/// Every member name, string and integer in a JSON value, as text: what a
/// write can carry an identifier in.
fn texts_in(value: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut stack = vec![value];
    while let Some(v) = stack.pop() {
        match v {
            Value::String(s) => out.push(s.clone()),
            Value::Number(n) => out.extend(n.as_i64().map(|i| i.to_string())),
            Value::Array(items) => stack.extend(items.iter()),
            Value::Object(members) => {
                for (name, member) in members.iter() {
                    out.push(name.to_owned());
                    stack.push(member);
                }
            }
            Value::Null | Value::Bool(_) => {}
        }
    }
    out
}

struct Run {
    receipts: Vec<String>,
    gaps: usize,
    trail: Trail,
    tenant_z3: BTreeSet<[u8; 32]>,
}

fn raise(taint: &mut Taint, zone: Zone, sensitive: bool) {
    if zone == Zone::Z3 {
        taint.untrusted_content = true;
    }
    if sensitive {
        taint.sensitive_data = true;
    }
}

fn zones_taken_in(taint: &Taint) -> Vec<String> {
    if taint.untrusted_content {
        vec!["Z3".to_owned()]
    } else {
        Vec::new()
    }
}

fn policy_context(
    entry: &ToolEntry,
    arguments: &Value,
    arg_zones: Object,
    taint: &Taint,
) -> Object {
    let classes = entry
        .classes
        .iter()
        .map(|c| Value::String(class_name(*c).to_owned()))
        .collect();
    let mut t = Object::new();
    let _ = t.insert("untrusted_content", Value::Bool(taint.untrusted_content));
    let _ = t.insert("sensitive_data", Value::Bool(taint.sensitive_data));
    let mut ctx = Object::new();
    let _ = ctx.insert("effect", Value::String(entry.effect_name().to_owned()));
    let _ = ctx.insert("action_classes", Value::Array(classes));
    let _ = ctx.insert("high_impact", Value::Bool(entry.high_impact()));
    let _ = ctx.insert("input", arguments.clone());
    let _ = ctx.insert("arg_zones", Value::Object(arg_zones));
    let _ = ctx.insert("taint", Value::Object(t));
    ctx
}

/// Rule ids built from constants above; they are valid by construction.
/// Where a call sits on the freshness ladder. Every tool with an action
/// class or a destructive effect is high-impact. A call on a tree this
/// Engine has not opened counts as starting a new tree.
fn ladder_class(entry: &ToolEntry, live_tree: bool) -> LadderClass {
    if entry.high_impact() {
        LadderClass::HighImpact
    } else if !live_tree {
        LadderClass::NewDelegation
    } else {
        match entry.effect {
            Effect::ReadOnly => LadderClass::ReadOnlyTool,
            // No action class: an additive write to an internal record.
            Effect::Additive => LadderClass::AdditiveInternalWrite,
            Effect::Destructive => LadderClass::Write,
        }
    }
}

fn rule(id: &str) -> RuleId {
    #[allow(clippy::expect_used)]
    RuleId::new(id).expect("constant rule id is valid")
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
