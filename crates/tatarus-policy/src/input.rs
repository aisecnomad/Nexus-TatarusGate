//! The typed input of a decision, and its translation into a Cedar request.
//!
//! The caller fills [`DecisionInput`] from values it has verified: the
//! actor's SPIFFE ID from the connection, the tool's classes from the
//! Registry, the taint flags from the tree's record. Nothing here is read
//! from a header or from what a tool server says about itself. This module
//! derives the facts that follow from others (`sub_is_user`, `boundary`,
//! `high_impact`, the principal's namespace), so a caller cannot supply two
//! facts that contradict each other.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fmt;

use cedar_policy::{Context, Entities, Entity, EntityId, EntityUid, Request, RestrictedExpression};
use serde_json::{Map, Value, json};
use tatarus_core::limits::implementation::{JSON_MAX_DEPTH, JSON_MAX_NODES};
use tatarus_core::{
    ActionClasses, AutonomyLevel, BackendName, DataZone, Effect, EnforcementMode, KeyCustody,
    Namespace, OperationId, ResourceUri, RuleId, ScopeName, Sha256Digest, SpiffeId, Subject,
    TaintView, ToolName, TrustTier, Txn,
};

use crate::approval::VerifiedApprovals;
use crate::decision::{BoundsFault, DenialDetail, RequestFault};
use crate::schema::{ACTION_TOOLS_CALL, ACTION_TOOLS_LIST, PolicySchema};

/// The actor that makes the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// The SPIFFE ID of the current actor, as verified on the connection. Its
    /// namespace decides which team's policy applies. An ID without the form
    /// `/ns/<namespace>/sa/<service-account>` is denied, and so is an ID
    /// whose trust domain is not the one the [`PolicyStore`](crate::PolicyStore)
    /// was built for. The trust domain is also an attribute of the Cedar
    /// `Agent` entity (`principal.trust_domain`).
    pub id: SpiffeId,
    /// The actor's Registry entry.
    pub entry: BackendName,
    /// The trust tier the Registry records for the actor.
    pub trust_tier: TrustTier,
    /// The autonomy level the Registry records for the actor.
    pub autonomy_level: AutonomyLevel,
}

/// What the actor asks to do.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyAction {
    /// Call a tool: `Tatarus::Action::"tools/call"`.
    ToolsCall,
    /// See a tool in a listing: `Tatarus::Action::"tools/list"`.
    ToolsList,
}

/// The tool the call is for, as the Registry records it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tool {
    /// The namespace that owns the tool's backend. Its team must permit the
    /// call, in addition to the team of the principal.
    pub namespace: Namespace,
    /// The Registry entry of the tool server.
    pub backend: BackendName,
    /// The tool's name.
    pub name: ToolName,
    /// The action classes the Registry records, never a hint from the tool
    /// server.
    pub classes: ActionClasses,
    /// The effect the Registry records.
    pub effect: Effect,
    /// The trust tier of the tool server.
    pub server_trust_tier: TrustTier,
    /// Whether the backend is registered as an agent.
    pub agentic: bool,
}

/// Binding supplied by the Engine for a call that may be dispatched. Policy
/// simulations can omit it. A simulation permit cannot cover a real dispatch.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DispatchBinding {
    /// The tree whose grant and budgets apply.
    pub txn: Txn,
    /// Unique operation reserved by the Engine.
    pub operation: OperationId,
    /// Exact audience from the signed Registry.
    pub audience: ResourceUri,
    /// Version of the signed Registry that resolved this audience.
    pub registry_version: u64,
    /// Exact signed snapshot. Identical version numbers in different deployments
    /// must not make the decisions interchangeable.
    pub registry_digest: Sha256Digest,
    /// Digest of the platform and applicable team version map.
    pub policy_version: Sha256Digest,
    /// Digest of the final transport bytes.
    pub request_digest: Sha256Digest,
}

/// The Engine's verified grant facts. Clauses are canonical JSON, never
/// strings copied from a model or a tool result.
#[derive(Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct GrantContext {
    /// The signed statement digest, absent when the task has no valid grant.
    pub digest: Option<Sha256Digest>,
    /// Matching clauses for this backend and tool, including class matches.
    pub clauses: BTreeSet<String>,
    /// All applicable bounds and the required record membership hold.
    pub covered: bool,
}

impl GrantContext {
    /// An empty or missing grant never authorizes a write.
    #[must_use]
    pub fn covers_call(&self) -> bool {
        self.digest.is_some() && !self.clauses.is_empty() && self.covered
    }
}

/// The facts about one request that policy may read.
///
/// The `Debug` output names the arguments and their types and never shows a
/// value: tool arguments can carry credentials and personal data, and a
/// `{:?}` of this type is an easy thing to put into a log line.
#[derive(Clone, PartialEq)]
pub struct CallContext {
    /// Who the delegation tree acts for.
    pub sub: Subject,
    /// The scopes of the token presented for this backend.
    pub scope: BTreeSet<ScopeName>,
    /// The taint of the delegation tree. An unknown view is read as fully
    /// tainted.
    pub tree: TaintView,
    /// The tool arguments, as a JSON object whose members have the types the
    /// schema declares. A decimal is written in Cedar's extension form,
    /// `{"__extn": {"fn": "decimal", "arg": "499.9900"}}`. The caller has
    /// validated the arguments against the tool's input schema; this library
    /// checks them against the policy schema again and denies on any
    /// mismatch.
    pub input: Value,
    /// The data zone of each argument, as a JSON object from argument name to
    /// the zone number 1, 2 or 3. An entry for an argument that `input` does
    /// not carry, or any other number, is a deny. An argument that `input`
    /// carries and that has no entry is read as Zone 3, the zone of content
    /// whose origin is not known ([`DataZone::from_recorded`]).
    pub arg_zones: Value,
    /// The verified task grant and result of checking its clauses.
    pub task_grant: GrantContext,
    /// The result of the relationship check: whether the record the call
    /// names is in the scope of the task.
    pub record_in_task_scope: bool,
    /// The mode of the enforcement point that asks.
    pub mode: EnforcementMode,
    /// Whether the route runs in high-assurance mode.
    pub high_assurance: bool,
    /// How many more delegations to an agent the tree may make.
    pub hops_left: u8,
    /// The custody of the keys behind the request's tokens.
    pub key_custody: KeyCustody,
    /// The rules for which a verified approval of this exact request exists.
    pub approved_rules: VerifiedApprovals,
}

/// The most argument names that `Debug` output lists, and the longest name it
/// shows in full. An argument name comes from the caller, so the output is
/// bounded and `Debug` for `str` escapes control characters in it.
const DEBUG_MAX_NAMES: usize = 16;
const DEBUG_MAX_NAME_CHARS: usize = 48;

impl fmt::Debug for CallContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CallContext")
            .field("sub", &self.sub)
            .field("scope", &self.scope)
            .field("tree", &self.tree)
            .field("input", &Shape(&self.input))
            .field("arg_zones", &Shape(&self.arg_zones))
            .field("task_grant_digest", &self.task_grant.digest)
            .field("record_in_task_scope", &self.record_in_task_scope)
            .field("mode", &self.mode)
            .field("high_assurance", &self.high_assurance)
            .field("hops_left", &self.hops_left)
            .field("key_custody", &self.key_custody)
            .field("approved_rules", &self.approved_rules)
            .finish()
    }
}

/// A JSON value shown by its shape: the names and kinds of an object's
/// members, never the values.
struct Shape<'a>(&'a Value);

/// A kind name printed without quotes.
struct Kind(&'static str);

impl fmt::Debug for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

fn kind_of(value: &Value) -> Kind {
    Kind(match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    })
}

impl fmt::Debug for Shape<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Value::Object(members) = self.0 else {
            return kind_of(self.0).fmt(f);
        };
        let mut map = f.debug_map();
        for (name, value) in members.iter().take(DEBUG_MAX_NAMES) {
            let shown: String = name.chars().take(DEBUG_MAX_NAME_CHARS).collect();
            map.entry(&shown, &kind_of(value));
        }
        if members.len() > DEBUG_MAX_NAMES {
            map.finish_non_exhaustive()
        } else {
            map.finish()
        }
    }
}

/// Everything one decision is made from.
#[derive(Debug, Clone, PartialEq)]
pub struct DecisionInput {
    /// The final request and destination, present on every Engine dispatch.
    pub dispatch: Option<DispatchBinding>,
    /// The actor.
    pub principal: Principal,
    /// What the actor asks to do.
    pub action: PolicyAction,
    /// The tool.
    pub resource: Tool,
    /// The facts about the request.
    pub context: CallContext,
}

/// The input has no canonical form, so no [`Permit`](crate::Permit) can be
/// bound to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct NotCanonical;

/// Names the layout of the document that is hashed. A change to the layout
/// takes a new name, so a digest of one layout is never taken for another.
const DIGEST_FORMAT: &str = "tatarus-policy/decision-input/2";

impl DecisionInput {
    /// The SHA-256 digest of the RFC 8785 canonical form of every fact that
    /// policy may read, which is every field of this value.
    ///
    /// Object members are ordered by the canonical form, so the order in
    /// which a caller listed the members of `input` does not matter. Sets
    /// (`scope`, `classes`, `approved_rules`) are written in sorted order.
    ///
    /// The result is an error for an input that has no canonical form: a
    /// non-object, an object beyond the request limits, a number that is not
    /// an integer (Cedar has no such value, so `evaluate` denies it as well),
    /// or an integer beyond 2^53 - 1 in magnitude, which canonical JSON
    /// refuses so that no two parsers can read it differently.
    pub(crate) fn digest(&self) -> Result<Sha256Digest, NotCanonical> {
        Ok(tatarus_crypto::sha256(&self.canonical_bytes()?))
    }

    /// The decision input as one document: the RFC 8785 canonical JSON of
    /// every fact that policy may read, in the layout named by its `format`
    /// member (`tatarus-policy/decision-input/2`).
    ///
    /// These are the bytes whose SHA-256 is [`Permit::input_digest`], so a
    /// party that is sent them (the external policy advisor, `POL-029`) is
    /// sent what the Engine evaluated and nothing else. The layout is a
    /// contract: a change to it takes a new `format` name.
    ///
    /// `None` for an input that has no canonical form, which
    /// [`evaluate`](crate::evaluate) denies.
    ///
    /// [`Permit::input_digest`]: crate::Permit::input_digest
    #[must_use]
    pub fn canonical_document(&self) -> Option<Vec<u8>> {
        self.canonical_bytes().ok()
    }

    fn canonical_bytes(&self) -> Result<Vec<u8>, NotCanonical> {
        let context = &self.context;
        check_bounds(&context.input, &context.arg_zones).map_err(|_| NotCanonical)?;
        if has_float(&context.input) || has_float(&context.arg_zones) {
            return Err(NotCanonical);
        }
        let tree = context.tree.effective();
        let document = json!({
            "format": DIGEST_FORMAT,
            "dispatch": self.dispatch,
            "principal": {
                "id": self.principal.id.as_str(),
                "entry": self.principal.entry.as_str(),
                "trust_tier": self.principal.trust_tier.get(),
                "autonomy_level": self.principal.autonomy_level.as_number(),
            },
            "action": match self.action {
                PolicyAction::ToolsCall => ACTION_TOOLS_CALL,
                PolicyAction::ToolsList => ACTION_TOOLS_LIST,
            },
            "resource": {
                "namespace": self.resource.namespace.as_str(),
                "backend": self.resource.backend.as_str(),
                "name": self.resource.name.as_str(),
                "classes": self.resource.classes.iter().map(|class| class.as_str()).collect::<Vec<_>>(),
                "effect": self.resource.effect.as_str(),
                "server_trust_tier": self.resource.server_trust_tier.get(),
                "agentic": self.resource.agentic,
            },
            "context": {
                "sub": context.sub.as_str(),
                "scope": context.scope.iter().map(ScopeName::as_str).collect::<Vec<_>>(),
                "tree": {
                    "untrusted_content": tree.untrusted_content,
                    "sensitive_data": tree.sensitive_data,
                    "assumed": context.tree.is_assumed(),
                },
                "input": context.input,
                "arg_zones": context.arg_zones,
                "record_in_task_scope": context.record_in_task_scope,
                "task_grant": context.task_grant,
                "mode": context.mode.as_str(),
                "high_assurance": context.high_assurance,
                "hops_left": context.hops_left,
                "key_custody": context.key_custody.as_str(),
                "approved_rules": context.approved_rules.iter().map(RuleId::as_str).collect::<Vec<_>>(),
            },
        });
        let value = tatarus_canon::from_serde_json(&document).map_err(|_| NotCanonical)?;
        Ok(tatarus_canon::to_canonical_bytes(&value))
    }
}

/// Whether a number that is not an integer occurs anywhere in the value.
/// The canonical form writes `1.0` and `1` alike, so a float must not reach
/// it: two requests that a backend could tell apart would share a digest.
/// The caller has applied [`check_bounds`], and the stack is explicit.
fn has_float(value: &Value) -> bool {
    let mut pending = vec![value];
    while let Some(value) = pending.pop() {
        match value {
            Value::Number(number) if number.is_f64() => return true,
            Value::Object(members) => pending.extend(members.values()),
            Value::Array(items) => pending.extend(items.iter()),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    false
}

/// A request translated for Cedar, apart from the approvals, which differ
/// between the two evaluations of one decision.
pub(crate) struct Prepared<'a> {
    entities: Entities,
    principal: EntityUid,
    action: EntityUid,
    resource: EntityUid,
    context: &'a CallContext,
    /// The zones the Cedar request carries, from [`effective_zones`], in place
    /// of `context.arg_zones`.
    arg_zones: Value,
}

impl<'a> Prepared<'a> {
    /// Translates the input and checks the entities against the schema.
    pub(crate) fn build(
        schema: &PolicySchema,
        input: &'a DecisionInput,
        principal_namespace: &Namespace,
    ) -> Result<Self, DenialDetail> {
        // The bounds are checked before any copy is made. Cedar converts the
        // context recursively, so the depth limit is also what keeps that
        // conversion off a deep call stack.
        check_bounds(&input.context.input, &input.context.arg_zones)
            .map_err(DenialDetail::ArgumentsOutOfBounds)?;

        let entities_fault = |_| DenialDetail::RequestInvalid(RequestFault::Entities);

        let principal = EntityUid::from_type_name_and_id(
            schema.agent_type().clone(),
            EntityId::new(input.principal.id.as_str()),
        );
        let agent = Entity::new(
            principal.clone(),
            HashMap::from([
                text("namespace", principal_namespace.as_str()),
                text("trust_domain", input.principal.id.trust_domain()),
                text("entry", input.principal.entry.as_str()),
                long("trust_tier", input.principal.trust_tier.get()),
                long("autonomy_level", input.principal.autonomy_level.as_number()),
            ]),
            HashSet::new(),
        )
        .map_err(entities_fault)?;

        let tool = &input.resource;
        let resource = EntityUid::from_type_name_and_id(
            schema.tool_type().clone(),
            EntityId::new(format!("{}/{}", tool.backend, tool.name)),
        );
        let classes = tool
            .classes
            .iter()
            .map(|class| RestrictedExpression::new_string(class.as_str().to_owned()));
        let tool_entity = Entity::new(
            resource.clone(),
            HashMap::from([
                text("namespace", tool.namespace.as_str()),
                text("backend", tool.backend.as_str()),
                text(
                    "audience",
                    input
                        .dispatch
                        .as_ref()
                        .map_or("", |binding| binding.audience.as_str()),
                ),
                text("name", tool.name.as_str()),
                ("classes".to_owned(), RestrictedExpression::new_set(classes)),
                text("effect", tool.effect.as_str()),
                flag("high_impact", tool.classes.is_high_impact()),
                long("server_trust_tier", tool.server_trust_tier.get()),
                flag("agentic", tool.agentic),
            ]),
            HashSet::new(),
        )
        .map_err(entities_fault)?;

        // Passing the schema makes Cedar check both entities against their
        // declared types, and adds the action entities.
        let entities = Entities::from_entities([agent, tool_entity], Some(schema.cedar()))
            .map_err(|_| DenialDetail::RequestInvalid(RequestFault::Entities))?;

        let action = match input.action {
            PolicyAction::ToolsCall => schema.tools_call().clone(),
            PolicyAction::ToolsList => {
                // `ListContext` marks every tool argument optional solely
                // because `tools/list` carries none. Reject non-empty
                // `input` or `arg_zones` here so optional-member rules checked
                // against `CallContext` can never be dodged on `tools/list`.
                let empty = |value: &Value| matches!(value, Value::Object(map) if map.is_empty());
                if !empty(&input.context.input) || !empty(&input.context.arg_zones) {
                    return Err(DenialDetail::RequestInvalid(RequestFault::Schema));
                }
                schema.tools_list().clone()
            }
        };

        // Checked and filled before Cedar sees them: see `effective_zones`.
        let arg_zones = effective_zones(schema, &input.context.input, &input.context.arg_zones)
            .map_err(DenialDetail::RequestInvalid)?;

        Ok(Self {
            entities,
            principal,
            action,
            resource,
            context: &input.context,
            arg_zones,
        })
    }

    /// Builds the Cedar request for one set of approvals.
    ///
    /// The context is parsed without the schema and then checked against it.
    /// Parsed with the schema, Cedar would convert a plain JSON string in a
    /// decimal slot into a decimal; parsed without, a string stays a string
    /// and the check refuses it. An argument of the wrong type is therefore a
    /// deny and never a silent conversion.
    pub(crate) fn request(
        &self,
        schema: &PolicySchema,
        approved: &BTreeSet<RuleId>,
    ) -> Result<Request, DenialDetail> {
        let facts = self.context;
        let tree = facts.tree.effective();
        let invalid = || DenialDetail::RequestInvalid(RequestFault::Context);
        // Only these two records use Cedar's JSON representation, including
        // explicit decimal escapes. Plain strings retain their original type.
        let arguments = Value::Object(Map::from_iter([
            ("input".into(), facts.input.clone()),
            ("arg_zones".into(), self.arg_zones.clone()),
        ]));
        let arguments = Context::from_json_value(arguments, None).map_err(|_| invalid())?;
        let tree = RestrictedExpression::new_record([
            flag("untrusted_content", tree.untrusted_content),
            flag("sensitive_data", tree.sensitive_data),
            flag("assumed", facts.tree.is_assumed()),
        ])
        .map_err(|_| invalid())?;
        let scope = RestrictedExpression::new_set(
            facts
                .scope
                .iter()
                .map(|s| RestrictedExpression::new_string(s.as_str().to_owned())),
        );
        let approvals = RestrictedExpression::new_set(
            approved
                .iter()
                .map(|rule| RestrictedExpression::new_string(rule.as_str().to_owned())),
        );
        let context = Context::from_pairs(
            arguments.into_iter().chain([
                text("sub", facts.sub.as_str()),
                flag("sub_is_user", facts.sub.as_user().is_some()),
                ("scope".into(), scope),
                ("tree".into(), tree),
                flag("record_in_task_scope", facts.record_in_task_scope),
                flag("task_grant_covered", facts.task_grant.covers_call()),
                text(
                    "task_grant_digest",
                    &facts
                        .task_grant
                        .digest
                        .map_or_else(String::new, |h| h.to_hex()),
                ),
                (
                    "task_grant_clauses".into(),
                    RestrictedExpression::new_set(
                        facts
                            .task_grant
                            .clauses
                            .iter()
                            .cloned()
                            .map(RestrictedExpression::new_string),
                    ),
                ),
                text("mode", facts.mode.as_str()),
                flag("boundary", facts.mode.is_boundary()),
                flag("high_assurance", facts.high_assurance),
                long("hops_left", facts.hops_left),
                text("key_custody", facts.key_custody.as_str()),
                ("approved_rules".into(), approvals),
            ]),
        )
        .map_err(|_| invalid())?;
        Request::new(
            self.principal.clone(),
            self.action.clone(),
            self.resource.clone(),
            context,
            Some(schema.cedar()),
        )
        .map_err(|_| DenialDetail::RequestInvalid(RequestFault::Schema))
    }

    pub(crate) fn entities(&self) -> &Entities {
        &self.entities
    }
}

fn text(name: &str, value: &str) -> (String, RestrictedExpression) {
    (
        name.to_owned(),
        RestrictedExpression::new_string(value.to_owned()),
    )
}

fn long(name: &str, value: u8) -> (String, RestrictedExpression) {
    (
        name.to_owned(),
        RestrictedExpression::new_long(i64::from(value)),
    )
}

/// The zones that the Cedar request carries: one for each argument that
/// `input` carries.
///
/// A zone is 1, 2 or 3. The schema types it as a `Long`, which would let a
/// policy that reads `arg_zones.x >= 3` take 0 and -7 as less than 3, so as
/// more trusted than Zone 1, and an entry for an argument that is not in the
/// request would decide a rule about a value that is not there. Both are
/// refused, as a gateway that sent them has a bug.
///
/// An argument with no entry gets Zone 3, as `DataZone::from_recorded` reads
/// "not recorded", but only where the schema declares a zone for that name: a
/// policy cannot read one that is not declared, and an undeclared zone that the
/// caller did send stays in the request, so that the schema check refuses it
/// as it always has.
fn effective_zones(
    schema: &PolicySchema,
    input: &Value,
    recorded: &Value,
) -> Result<Value, RequestFault> {
    // `check_bounds` has shown that both are objects. If that ever changed,
    // the request is not one that this function can read.
    let (Value::Object(arguments), Value::Object(recorded)) = (input, recorded) else {
        return Err(RequestFault::Context);
    };
    if recorded.keys().any(|name| !arguments.contains_key(name)) {
        return Err(RequestFault::Zones);
    }
    let mut zones = Map::new();
    for name in arguments.keys() {
        let zone = match recorded.get(name) {
            Some(Value::Number(number)) => number
                .as_u64()
                .and_then(|number| u8::try_from(number).ok())
                .and_then(|number| DataZone::try_from(number).ok())
                .ok_or(RequestFault::Zones)?,
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::String(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => {
                return Err(RequestFault::Zones);
            }
            None => {
                let declared = ["context", "arg_zones", name.as_str()].map(str::to_owned);
                if !schema.declares(&declared) {
                    continue;
                }
                DataZone::from_recorded(None)
            }
        };
        zones.insert(name.clone(), Value::from(zone.as_number()));
    }
    Ok(Value::Object(zones))
}

fn flag(name: &str, value: bool) -> (String, RestrictedExpression) {
    (name.to_owned(), RestrictedExpression::new_bool(value))
}

/// Checks that `input` and `arg_zones` are objects within the request limits
/// for nesting and for the number of values.
///
/// The caller has normally applied the same limits when it parsed the
/// request. They are applied again because this function is the last point
/// before a recursive conversion, and because a caller that forgot must not
/// be able to make a decision arbitrarily expensive.
fn check_bounds(input: &Value, arg_zones: &Value) -> Result<(), BoundsFault> {
    if !input.is_object() || !arg_zones.is_object() {
        return Err(BoundsFault::NotAnObject);
    }
    let mut values: usize = 0;
    // The stack is explicit so that the check itself cannot be driven deep
    // into the call stack by the value it is checking.
    let mut pending: Vec<(&Value, usize)> = vec![(input, 1), (arg_zones, 1)];
    while let Some((value, depth)) = pending.pop() {
        values = values.saturating_add(1);
        if values > JSON_MAX_NODES {
            return Err(BoundsFault::TooManyValues);
        }
        if depth > JSON_MAX_DEPTH {
            return Err(BoundsFault::TooDeep);
        }
        let below = depth.saturating_add(1);
        match value {
            Value::Object(members) => pending.extend(members.values().map(|v| (v, below))),
            Value::Array(items) => pending.extend(items.iter().map(|v| (v, below))),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nested(depth: usize) -> Value {
        let mut value = json!({});
        for _ in 1..depth {
            value = json!({ "a": value });
        }
        value
    }

    fn context_with(input: Value, arg_zones: Value) -> CallContext {
        CallContext {
            sub: Subject::parse("usr_3f9a1c2b7d4e5f60").unwrap(),
            scope: BTreeSet::new(),
            tree: TaintView::Unknown,
            input,
            arg_zones,
            task_grant: Default::default(),
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
        }
    }

    fn decision_input() -> DecisionInput {
        DecisionInput {
            dispatch: None,
            principal: Principal {
                id: SpiffeId::parse("spiffe://prod.example/ns/finance/sa/refund-bot").unwrap(),
                entry: BackendName::parse("refund-bot").unwrap(),
                trust_tier: TrustTier::new(1).unwrap(),
                autonomy_level: AutonomyLevel::L3,
            },
            action: PolicyAction::ToolsCall,
            resource: Tool {
                namespace: Namespace::parse("finance").unwrap(),
                backend: BackendName::parse("erp").unwrap(),
                name: ToolName::parse("issue_refund").unwrap(),
                classes: ActionClasses::from_recorded(Some(&[
                    tatarus_core::ActionClass::InternalRecord,
                ])),
                effect: Effect::Additive,
                server_trust_tier: TrustTier::new(1).unwrap(),
                agentic: false,
            },
            context: context_with(
                json!({ "note": "b", "dry_run": false }),
                json!({ "note": 2 }),
            ),
        }
    }

    #[test]
    fn prepared_context_matches_cedars_json_form_on_both_approval_passes() {
        let schema = PolicySchema::parse(
            &crate::BASE_SCHEMA
                .replace(
                    "input: {}",
                    "input: {amount: decimal, meta: {numbers: Set<Long>}, note: String}",
                )
                .replace("arg_zones: {}", "arg_zones: {note: Long}"),
        )
        .unwrap();
        let mut call = decision_input();
        let amount = json!({"__extn": {"fn": "decimal", "arg": "19.2500"}});
        call.context.input = json!({
            "amount": amount, "meta": {"numbers": [i64::MIN, 1, 1]}, "note": "value"
        });
        call.context.scope.insert(ScopeName::parse("read").unwrap());
        call.context.high_assurance = true;
        let namespace = call.principal.id.namespace().unwrap();
        let prepared = Prepared::build(&schema, &call, &namespace).unwrap();
        for approved in [
            BTreeSet::new(),
            BTreeSet::from([RuleId::parse("finance::refund").unwrap()]),
        ] {
            let expected = Context::from_json_value(
                json!({
                    "sub": "usr_3f9a1c2b7d4e5f60", "sub_is_user": true,
                    "scope": ["read"],
                    "tree": {"untrusted_content": true, "sensitive_data": true, "assumed": false},
                    "input": {"amount": amount, "meta": {"numbers": [1, i64::MIN]}, "note": "value"},
                    "arg_zones": {"note": 2},
                    "task_grant_covered": false, "task_grant_digest": "", "task_grant_clauses": [],
                    "record_in_task_scope": true, "mode": EnforcementMode::Gateway.as_str(),
                    "boundary": EnforcementMode::Gateway.is_boundary(), "high_assurance": true,
                    "hops_left": 2, "key_custody": KeyCustody::Hardware.as_str(),
                    "approved_rules": approved.iter().map(RuleId::as_str).collect::<Vec<_>>()
                }),
                None,
            )
            .unwrap();
            let actual = prepared.request(&schema, &approved).unwrap();
            assert_eq!(actual.context(), Some(&expected));
        }
    }

    #[test]
    fn the_digest_is_the_hash_of_the_canonical_document_in_this_layout() {
        // Pins the layout that `Permit::covers` compares. A change to a name,
        // to the nesting or to what is included changes every digest that was
        // ever recorded in a receipt, so it must be a deliberate change, with
        // a new `format` value.
        let input = decision_input();
        let effect = Effect::Additive.as_str();
        let class = tatarus_core::ActionClass::InternalRecord.as_str();
        let mode = EnforcementMode::Gateway.as_str();
        let custody = KeyCustody::Hardware.as_str();
        let expected = format!(
            concat!(
                r#"{{"action":"tools/call","#,
                r#""context":{{"approved_rules":[],"arg_zones":{{"note":2}},"#,
                r#""high_assurance":false,"hops_left":2,"#,
                r#""input":{{"dry_run":false,"note":"b"}},"#,
                r#""key_custody":"{custody}","mode":"{mode}","#,
                r#""record_in_task_scope":true,"scope":[],"#,
                r#""sub":"usr_3f9a1c2b7d4e5f60","#,
                r#""task_grant":{{"clauses":[],"covered":false,"digest":null}},"#,
                r#""tree":{{"assumed":false,"sensitive_data":true,"untrusted_content":true}}}},"#,
                r#""dispatch":null,"format":"tatarus-policy/decision-input/2","#,
                r#""principal":{{"autonomy_level":3,"entry":"refund-bot","#,
                r#""id":"spiffe://prod.example/ns/finance/sa/refund-bot","trust_tier":1}},"#,
                r#""resource":{{"agentic":false,"backend":"erp","classes":["{class}"],"#,
                r#""effect":"{effect}","name":"issue_refund","namespace":"finance","#,
                r#""server_trust_tier":1}}}}"#,
            ),
            custody = custody,
            mode = mode,
            class = class,
            effect = effect,
        );
        assert_eq!(
            input.digest().unwrap(),
            tatarus_crypto::sha256(expected.as_bytes())
        );
        // The document a party outside the Engine is sent is those bytes.
        assert_eq!(input.canonical_document().unwrap(), expected.as_bytes());
    }

    #[test]
    fn an_input_without_a_canonical_form_has_no_document() {
        let mut input = decision_input();
        input.context.input = json!({ "amount": 1.5 });
        assert_eq!(input.digest(), Err(NotCanonical));
        assert_eq!(input.canonical_document(), None);
    }

    #[test]
    fn the_digest_does_not_depend_on_the_order_of_members_and_does_depend_on_values() {
        let one = decision_input();
        let mut other = decision_input();
        other.context.input = json!({ "dry_run": false, "note": "b" });
        assert_eq!(one.digest(), other.digest());
        other.context.input = json!({ "dry_run": false, "note": "c" });
        assert_ne!(one.digest(), other.digest());
    }

    #[test]
    fn an_input_that_canonical_json_cannot_write_exactly_has_no_digest() {
        for bad in [
            json!({ "n": 1.5 }),
            json!({ "n": 1.0 }),
            json!({ "a": [{ "n": 2.5e-3 }] }),
            json!({ "n": 9_007_199_254_740_993_i64 }),
            json!({ "n": -9_007_199_254_740_993_i64 }),
            json!({ "n": 18_446_744_073_709_551_615_u64 }),
        ] {
            let mut input = decision_input();
            input.context.input = bad.clone();
            assert_eq!(input.digest(), Err(NotCanonical), "{bad}");
        }
        let mut exact = decision_input();
        exact.context.input =
            json!({ "n": 9_007_199_254_740_991_i64, "m": -9_007_199_254_740_991_i64 });
        assert!(exact.digest().is_ok());
        let mut deep = decision_input();
        deep.context.input = nested(JSON_MAX_DEPTH + 1);
        assert_eq!(deep.digest(), Err(NotCanonical));
        let mut not_an_object = decision_input();
        not_an_object.context.arg_zones = json!([]);
        assert_eq!(not_an_object.digest(), Err(NotCanonical));
        // The zones are part of what the digest commits to, so a zone that is
        // written as a float has no digest either, as an input that does is.
        for bad in [json!({ "n": 3.0 }), json!({ "n": 2.5 })] {
            let mut input = decision_input();
            input.context.arg_zones = bad.clone();
            assert_eq!(input.digest(), Err(NotCanonical), "arg_zones {bad}");
        }
    }

    #[test]
    fn debug_output_names_the_arguments_but_never_shows_their_values() {
        // Tool arguments can carry credentials and personal data, and a
        // `{:?}` of a decision input is an easy thing to put in a log line.
        let secret = "sk-live-0123456789abcdef";
        let context = context_with(
            json!({
                "api_key": secret,
                "nested": { "token": secret },
                "list": [secret],
                "amount": 5,
            }),
            json!({ "api_key": 3 }),
        );
        let shown = format!("{context:?}");
        assert!(!shown.contains(secret), "{shown}");
        assert!(!shown.contains("sk-live"), "{shown}");
        // The names are what an operator needs to see which call this was.
        for name in ["api_key", "nested", "list", "amount"] {
            assert!(shown.contains(name), "{name} missing from {shown}");
        }
    }

    #[test]
    fn debug_output_is_bounded_and_escapes_hostile_argument_names() {
        let mut members = Map::new();
        for i in 0..1_000 {
            members.insert(format!("name{i}\u{1b}[31m{}", "x".repeat(500)), json!(i));
        }
        let context = context_with(Value::Object(members), json!({}));
        let shown = format!("{context:?}");
        assert!(shown.len() < 4_096, "{} bytes", shown.len());
        assert!(!shown.contains('\u{1b}'), "raw escape character in output");
    }

    #[test]
    fn empty_objects_are_within_bounds() {
        assert_eq!(check_bounds(&json!({}), &json!({})), Ok(()));
    }

    #[test]
    fn a_value_that_is_not_an_object_is_refused() {
        for bad in [json!(null), json!([]), json!("x"), json!(1), json!(true)] {
            assert_eq!(
                check_bounds(&bad, &json!({})),
                Err(BoundsFault::NotAnObject)
            );
            assert_eq!(
                check_bounds(&json!({}), &bad),
                Err(BoundsFault::NotAnObject)
            );
        }
    }

    #[test]
    fn nesting_is_accepted_at_the_limit_and_refused_one_level_below_it() {
        assert_eq!(check_bounds(&nested(JSON_MAX_DEPTH), &json!({})), Ok(()));
        assert_eq!(
            check_bounds(&nested(JSON_MAX_DEPTH + 1), &json!({})),
            Err(BoundsFault::TooDeep)
        );
        assert_eq!(
            check_bounds(&json!({}), &nested(JSON_MAX_DEPTH + 1)),
            Err(BoundsFault::TooDeep)
        );
    }

    #[test]
    fn the_number_of_values_is_counted_over_both_objects() {
        // The two objects count as two values. The array and its items make
        // up the rest.
        let items = |n: usize| json!({ "a": vec![0; n] });
        let fits = JSON_MAX_NODES - 3;
        assert_eq!(check_bounds(&items(fits), &json!({})), Ok(()));
        assert_eq!(
            check_bounds(&items(fits + 1), &json!({})),
            Err(BoundsFault::TooManyValues)
        );
        assert_eq!(
            check_bounds(&items(fits / 2 + 1), &items(fits / 2 + 1)),
            Err(BoundsFault::TooManyValues)
        );
    }

    /// A schema that declares a zone for `a` but not for `b`, and an argument
    /// for each.
    fn zone_schema() -> PolicySchema {
        PolicySchema::parse(
            &crate::schema::BASE_SCHEMA
                .replace("input: {},", "input: { a?: String, b?: Long },")
                .replace("arg_zones: {},", "arg_zones: { a?: Long },"),
        )
        .unwrap()
    }

    #[test]
    fn a_zone_is_1_2_or_3_and_nothing_else() {
        let schema = zone_schema();
        let input = json!({ "a": "x" });
        for zone in [1, 2, 3] {
            assert_eq!(
                effective_zones(&schema, &input, &json!({ "a": zone })),
                Ok(json!({ "a": zone }))
            );
        }
        for bad in [
            json!(0),
            json!(4),
            json!(256),
            // 257 is 1 in the low eight bits, and u64::MAX is 255.
            json!(257),
            json!(u64::MAX),
            json!(-1),
            json!(2.0),
            json!(2.5),
            json!("2"),
            json!(true),
            json!(null),
            json!([2]),
            json!({ "zone": 2 }),
        ] {
            assert_eq!(
                effective_zones(&schema, &input, &json!({ "a": bad })),
                Err(RequestFault::Zones),
                "{bad}"
            );
        }
    }

    #[test]
    fn an_entry_for_an_argument_that_the_input_does_not_carry_is_refused() {
        let schema = zone_schema();
        assert_eq!(
            effective_zones(&schema, &json!({ "a": "x" }), &json!({ "a": 2, "b": 3 })),
            Err(RequestFault::Zones)
        );
        assert_eq!(
            effective_zones(&schema, &json!({}), &json!({ "a": 2 })),
            Err(RequestFault::Zones)
        );
    }

    #[test]
    fn an_argument_with_no_entry_is_read_as_zone_3_where_the_schema_declares_a_zone() {
        let schema = zone_schema();
        assert_eq!(
            effective_zones(&schema, &json!({ "a": "x" }), &json!({})),
            Ok(json!({ "a": 3 }))
        );
        // `b` has no zone in the schema, so none is made up for it: a policy
        // cannot read one that is not declared.
        assert_eq!(
            effective_zones(&schema, &json!({ "a": "x", "b": 1 }), &json!({})),
            Ok(json!({ "a": 3 }))
        );
    }

    #[test]
    fn a_zone_that_the_schema_does_not_declare_stays_so_that_the_schema_check_refuses_it() {
        let schema = zone_schema();
        assert_eq!(
            effective_zones(&schema, &json!({ "a": "x", "b": 1 }), &json!({ "b": 2 })),
            Ok(json!({ "a": 3, "b": 2 }))
        );
    }

    #[test]
    fn zones_are_not_read_from_something_that_is_not_an_object() {
        let schema = zone_schema();
        assert_eq!(
            effective_zones(&schema, &json!([]), &json!({})),
            Err(RequestFault::Context)
        );
        assert_eq!(
            effective_zones(&schema, &json!({}), &json!([])),
            Err(RequestFault::Context)
        );
    }
}
