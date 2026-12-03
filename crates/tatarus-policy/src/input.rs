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
    ActionClasses, AutonomyLevel, BackendName, Effect, EnforcementMode, KeyCustody, Namespace,
    RuleId, ScopeName, SpiffeId, Subject, TaintView, ToolName, TrustTier,
};

use crate::approval::VerifiedApprovals;
use crate::decision::{BoundsFault, DenialDetail, RequestFault};
use crate::schema::PolicySchema;

/// The actor that makes the call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Principal {
    /// The SPIFFE ID of the current actor, as verified on the connection. Its
    /// namespace decides which team's policy applies. An ID without the form
    /// `/ns/<namespace>/sa/<service-account>` is denied.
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
    /// the zone number 1, 2 or 3.
    pub arg_zones: Value,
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
    /// The actor.
    pub principal: Principal,
    /// What the actor asks to do.
    pub action: PolicyAction,
    /// The tool.
    pub resource: Tool,
    /// The facts about the request.
    pub context: CallContext,
}

/// A request translated for Cedar, apart from the approvals, which differ
/// between the two evaluations of one decision.
pub(crate) struct Prepared {
    entities: Entities,
    principal: EntityUid,
    action: EntityUid,
    resource: EntityUid,
    /// Every context attribute except `approved_rules`.
    context: Map<String, Value>,
}

impl Prepared {
    /// Translates the input and checks the entities against the schema.
    pub(crate) fn build(
        schema: &PolicySchema,
        input: &DecisionInput,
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
            PolicyAction::ToolsList => schema.tools_list().clone(),
        };

        let context = &input.context;
        let tree = context.tree.effective();
        let scope: Vec<&str> = context.scope.iter().map(ScopeName::as_str).collect();
        let fixed = json!({
            "sub": context.sub.as_str(),
            "sub_is_user": context.sub.as_user().is_some(),
            "scope": scope,
            "tree": {
                "untrusted_content": tree.untrusted_content,
                "sensitive_data": tree.sensitive_data,
            },
            "input": context.input,
            "arg_zones": context.arg_zones,
            "record_in_task_scope": context.record_in_task_scope,
            "mode": context.mode.as_str(),
            "boundary": context.mode.is_boundary(),
            "high_assurance": context.high_assurance,
            "hops_left": context.hops_left,
            "key_custody": context.key_custody.as_str(),
        });
        let Value::Object(context) = fixed else {
            return Err(DenialDetail::RequestInvalid(RequestFault::Context));
        };

        Ok(Self {
            entities,
            principal,
            action,
            resource,
            context,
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
        let mut context = self.context.clone();
        let approved: Vec<Value> = approved
            .iter()
            .map(|rule| Value::String(rule.as_str().to_owned()))
            .collect();
        context.insert("approved_rules".to_owned(), Value::Array(approved));
        let context = Context::from_json_value(Value::Object(context), None)
            .map_err(|_| DenialDetail::RequestInvalid(RequestFault::Context))?;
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
            record_in_task_scope: true,
            mode: EnforcementMode::Gateway,
            high_assurance: false,
            hops_left: 2,
            key_custody: KeyCustody::Hardware,
            approved_rules: VerifiedApprovals::none(),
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
}
