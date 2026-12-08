//! The Cedar schema that every policy and every request is checked against.
//!
//! The schema is what turns two classes of mistake into load-time refusals
//! instead of run-time surprises. A policy that reads an attribute the schema
//! does not declare, or reads an optional one without a `has` guard, fails
//! strict validation and its bundle is refused. A request whose context does
//! not have exactly the declared shape is refused before any policy runs.
//!
//! Architecture specification, "Rules that hold everywhere": "Policies are
//! validated against a strict schema".

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use cedar_policy::{
    EntityId, EntityTypeName, EntityUid, PolicySet, Schema, SchemaFragment, ValidationMode,
    Validator,
};
use serde_json::Value as JsonValue;
use tatarus_core::limits::MIB;

use crate::text::sanitize;

/// The Cedar namespace of every entity type and action this library uses.
pub const CEDAR_NAMESPACE: &str = "Tatarus";

/// The name of the action that calls a tool, without its entity type.
pub const ACTION_TOOLS_CALL: &str = "tools/call";

/// The name of the action that lists a tool, without its entity type.
pub const ACTION_TOOLS_LIST: &str = "tools/list";

/// The largest schema text accepted, in bytes. The architecture specification
/// gives no figure. A schema generated from every approved tool definition of
/// a large deployment stays far below this.
pub const MAX_SCHEMA_BYTES: usize = 4 * MIB;

const AGENT_TYPE: &str = "Tatarus::Agent";
const TOOL_TYPE: &str = "Tatarus::Tool";
const ACTION_TYPE: &str = "Tatarus::Action";

/// The base schema: the entities, actions and context attributes this library
/// fills on every request, with an empty `input` record and an empty
/// `arg_zones` record.
///
/// Under this schema no policy can read a tool argument, and a request that
/// carries any argument does not validate. A deployment whose policies read
/// arguments supplies a richer schema through [`PolicySchema::parse`], in
/// which `input` and `arg_zones` declare the arguments of the approved tools.
pub const BASE_SCHEMA: &str = r#"namespace Tatarus {
  entity Agent = {
    namespace: String,
    trust_domain: String,
    entry: String,
    trust_tier: Long,
    autonomy_level: Long,
  };

  entity Tool = {
    namespace: String,
    backend: String,
    name: String,
    classes: Set<String>,
    effect: String,
    high_impact: Bool,
    server_trust_tier: Long,
    agentic: Bool,
  };

  type Tree = {
    untrusted_content: Bool,
    sensitive_data: Bool,
  };

  type CallContext = {
    sub: String,
    sub_is_user: Bool,
    scope: Set<String>,
    tree: Tree,
    input: {},
    arg_zones: {},
    record_in_task_scope: Bool,
    mode: String,
    boundary: Bool,
    high_assurance: Bool,
    hops_left: Long,
    key_custody: String,
    approved_rules: Set<String>,
  };

  action "tools/call", "tools/list" appliesTo {
    principal: [Agent],
    resource: [Tool],
    context: CallContext,
  };
}
"#;

/// A policy that reads every fixed attribute at the type this library writes
/// it. It is never evaluated. It is validated in strict mode against a
/// supplied schema: if it passes, the schema declares each of these attributes
/// as required and with the expected type, for both actions.
///
/// The last two terms check that `input` and `arg_zones` are required and are
/// records: `has` on anything else is a type error.
const CONFORMANCE_PROBE: &str = r#"
permit (
  principal is Tatarus::Agent,
  action in [Tatarus::Action::"tools/call", Tatarus::Action::"tools/list"],
  resource is Tatarus::Tool
)
when {
  principal.namespace == "" &&
  principal.trust_domain == "" &&
  principal.entry == "" &&
  principal.trust_tier == 0 &&
  principal.autonomy_level == 0 &&
  resource.namespace == "" &&
  resource.backend == "" &&
  resource.name == "" &&
  resource.classes.contains("") &&
  resource.effect == "" &&
  resource.high_impact &&
  resource.server_trust_tier == 0 &&
  resource.agentic &&
  context.sub == "" &&
  context.sub_is_user &&
  context.scope.contains("") &&
  context.tree.untrusted_content &&
  context.tree.sensitive_data &&
  context.record_in_task_scope &&
  context.mode == "" &&
  context.boundary &&
  context.high_assurance &&
  context.hops_left == 0 &&
  context.key_custody == "" &&
  context.approved_rules.contains("") &&
  (context.input has tatarus_probe || true) &&
  (context.arg_zones has tatarus_probe || true)
};
"#;

/// Why a schema was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaError {
    /// The schema text is larger than [`MAX_SCHEMA_BYTES`].
    #[error("schema text is {bytes} bytes; the limit is {max}")]
    TooLarge {
        /// The size that was found.
        bytes: usize,
        /// The largest size accepted.
        max: usize,
    },
    /// The text is not a Cedar schema.
    #[error("schema does not parse: {0}")]
    Parse(String),
    /// The schema parses with a warning, such as a declaration that shadows a
    /// built-in type. A schema in which `String` might not mean a string is
    /// refused.
    #[error("schema raises a warning and is refused: {0}")]
    Warning(String),
    /// The schema declares an action other than `tools/call` and
    /// `tools/list`, or lacks one of them.
    #[error("schema must declare exactly the actions tools/call and tools/list in Tatarus")]
    Actions,
    /// The schema lacks a fixed entity type or attribute, declares one as
    /// optional, or gives one another type.
    #[error("schema does not cover the fixed entities and context attributes: {0}")]
    DoesNotCoverBase(String),
    /// A name or policy text built into this library did not parse. This
    /// cannot happen for a correct build and is reported instead of panicking.
    #[error("internal error while preparing the schema: {0}")]
    Internal(&'static str),
}

struct Inner {
    text: String,
    validator: Validator,
    agent_type: EntityTypeName,
    tool_type: EntityTypeName,
    tools_call: EntityUid,
    tools_list: EntityUid,
}

/// A Cedar schema that has been checked to cover the fixed entities, actions
/// and context attributes.
///
/// A value of this type can only be built by [`PolicySchema::parse`] or
/// [`base_schema`], so code that holds one may rely on those checks. Cloning
/// is cheap: clones share one parsed schema.
#[derive(Clone)]
pub struct PolicySchema {
    inner: Arc<Inner>,
}

impl PolicySchema {
    /// Parses a schema in the Cedar schema syntax and checks that it covers
    /// the base schema.
    ///
    /// A richer schema keeps every declaration of [`BASE_SCHEMA`] and replaces
    /// the empty `input` and `arg_zones` records with records that declare
    /// tool arguments. Declare an argument that a call may omit as optional
    /// (`amount_usd?: decimal`): strict validation then forces every policy
    /// that reads it to guard the read.
    ///
    /// # Errors
    /// Returns [`SchemaError`] when the text is too large, does not parse,
    /// raises a warning, declares other actions, or does not declare every
    /// fixed attribute as required and at its expected type.
    pub fn parse(text: &str) -> Result<Self, SchemaError> {
        if text.len() > MAX_SCHEMA_BYTES {
            return Err(SchemaError::TooLarge {
                bytes: text.len(),
                max: MAX_SCHEMA_BYTES,
            });
        }
        prescan_schema_text(text)?;

        let (fragment, warnings) = SchemaFragment::from_cedarschema_str(text)
            .map_err(|e| SchemaError::Parse(sanitize(&e.to_string())))?;
        if let Some(warning) = warnings.into_iter().next() {
            return Err(SchemaError::Warning(sanitize(&warning.to_string())));
        }

        let json = fragment
            .clone()
            .to_json_value()
            .map_err(|e| SchemaError::Parse(sanitize(&e.to_string())))?;
        validate_schema_surface(&json)?;

        let schema = Schema::from_schema_fragments([fragment])
            .map_err(|e| SchemaError::Parse(sanitize(&e.to_string())))?;

        let action_type = EntityTypeName::from_str(ACTION_TYPE)
            .map_err(|_| SchemaError::Internal("action type name"))?;
        let tools_call =
            EntityUid::from_type_name_and_id(action_type.clone(), EntityId::new(ACTION_TOOLS_CALL));
        let tools_list =
            EntityUid::from_type_name_and_id(action_type, EntityId::new(ACTION_TOOLS_LIST));

        // This version of the library knows two actions. A schema that
        // declares a third describes requests this library cannot build, and
        // every policy with an unconstrained action would be validated
        // against a context shape that is not checked here.
        let declared: BTreeSet<&EntityUid> = schema.actions().collect();
        let expected: BTreeSet<&EntityUid> = [&tools_call, &tools_list].into_iter().collect();
        if declared != expected {
            return Err(SchemaError::Actions);
        }

        let probe = PolicySet::from_str(CONFORMANCE_PROBE)
            .map_err(|_| SchemaError::Internal("conformance probe"))?;
        let validator = Validator::new(schema);
        let result = validator.validate(&probe, ValidationMode::Strict);
        if let Some(error) = result.validation_errors().next() {
            return Err(SchemaError::DoesNotCoverBase(sanitize(&error.to_string())));
        }

        Ok(Self {
            inner: Arc::new(Inner {
                text: text.to_owned(),
                validator,
                agent_type: EntityTypeName::from_str(AGENT_TYPE)
                    .map_err(|_| SchemaError::Internal("agent type name"))?,
                tool_type: EntityTypeName::from_str(TOOL_TYPE)
                    .map_err(|_| SchemaError::Internal("tool type name"))?,
                tools_call,
                tools_list,
            }),
        })
    }

    /// The schema text this value was parsed from.
    #[must_use]
    pub fn text(&self) -> &str {
        &self.inner.text
    }

    /// Whether two values hold the same schema. Two schemas are the same when
    /// their text is identical: no attempt is made to compare meanings.
    #[must_use]
    pub fn same_as(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) || self.inner.text == other.inner.text
    }

    pub(crate) fn cedar(&self) -> &Schema {
        self.inner.validator.schema()
    }

    pub(crate) fn validator(&self) -> &Validator {
        &self.inner.validator
    }

    pub(crate) fn agent_type(&self) -> &EntityTypeName {
        &self.inner.agent_type
    }

    pub(crate) fn tool_type(&self) -> &EntityTypeName {
        &self.inner.tool_type
    }

    pub(crate) fn tools_call(&self) -> &EntityUid {
        &self.inner.tools_call
    }

    pub(crate) fn tools_list(&self) -> &EntityUid {
        &self.inner.tools_list
    }
}

impl fmt::Debug for PolicySchema {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PolicySchema")
            .field("bytes", &self.inner.text.len())
            .finish_non_exhaustive()
    }
}

/// Maximum delimiter nesting depth (`{}`, `()`, `[]`, `<>`) permitted in a
/// Cedar schema before invoking the Cedar parser, preventing stack exhaustion
/// on deeply nested `Set<Set<...>>` or record types (`CC-SWARM-018`).
pub const MAX_SCHEMA_NESTING: usize = 32;

const BASE_AGENT_ATTRS: [&str; 5] = [
    "autonomy_level",
    "entry",
    "namespace",
    "trust_domain",
    "trust_tier",
];

const BASE_TOOL_ATTRS: [&str; 8] = [
    "agentic",
    "backend",
    "classes",
    "effect",
    "high_impact",
    "name",
    "namespace",
    "server_trust_tier",
];

const BASE_TREE_ATTRS: [&str; 2] = ["sensitive_data", "untrusted_content"];

const BASE_CONTEXT_ATTRS: [&str; 13] = [
    "approved_rules",
    "arg_zones",
    "boundary",
    "high_assurance",
    "hops_left",
    "input",
    "key_custody",
    "mode",
    "record_in_task_scope",
    "scope",
    "sub",
    "sub_is_user",
    "tree",
];

/// Pre-scans raw Cedar schema text before calling the Cedar parser (`CC-SWARM-018`):
/// - rejects characters outside printable ASCII (`0x20..=0x7E`), `\t`, `\n`, `\r`;
/// - enforces `MAX_SCHEMA_NESTING` across `{}` / `()` / `[]` / `<>` outside
///   quoted string literals and `//` line comments so deeply nested `Set<Set<...>>`
///   cannot trigger a stack-overflow abort inside `cedar-policy`.
fn prescan_schema_text(text: &str) -> Result<(), SchemaError> {
    let bytes = text.as_bytes();
    let mut i = 0usize;
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    let mut in_line_comment = false;

    while let Some(&b) = bytes.get(i) {
        if !matches!(b, 0x20..=0x7E | b'\t' | b'\n' | b'\r') {
            return Err(SchemaError::Parse(
                "schema text must contain printable ASCII, tab, or newline characters only"
                    .to_owned(),
            ));
        }
        if in_line_comment {
            if b == b'\n' {
                in_line_comment = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            i = i.saturating_add(1);
            continue;
        }
        if b == b'/' && bytes.get(i.saturating_add(1)) == Some(&b'/') {
            in_line_comment = true;
            i = i.saturating_add(2);
            continue;
        }
        match b {
            b'"' => in_string = true,
            b'{' | b'(' | b'[' | b'<' => {
                depth = depth.saturating_add(1);
                if depth > MAX_SCHEMA_NESTING {
                    return Err(SchemaError::Parse(format!(
                        "schema nesting depth exceeds maximum of {MAX_SCHEMA_NESTING}"
                    )));
                }
            }
            b'}' | b')' | b']' | b'>' => {
                depth = depth.saturating_sub(1);
            }
            _ => {}
        }
        i = i.saturating_add(1);
    }
    Ok(())
}

/// Validates that the parsed Cedar schema JSON strictly conforms to
/// [`BASE_SCHEMA`]'s entity/action/context surface (`CC-SWARM-040`):
/// - only the `Tatarus` namespace is declared;
/// - `entityTypes` is strictly `{"Agent", "Tool"}` with no `memberOfTypes`,
///   `enum`, or `tags`, and only the fixed `BASE_SCHEMA` attributes;
/// - `actions` is strictly `{"tools/call", "tools/list"}` applying only to
///   `principalTypes: ["Agent"]`, `resourceTypes: ["Tool"]`, with no `memberOf`
///   and only the fixed `BASE_SCHEMA` context attributes;
/// - every type inside `input`, `arg_zones`, and `commonTypes` uses only
///   `String`, `Long`, `Boolean`, `Extension("decimal")`, `Set`, `Record`
///   (with `additionalAttributes != true`), or `commonTypes` aliases (never
///   entity references or other extension types).
fn validate_schema_surface(json: &JsonValue) -> Result<(), SchemaError> {
    let Some(root_map) = json.as_object() else {
        return Err(SchemaError::DoesNotCoverBase(
            "schema root is not a JSON object".to_owned(),
        ));
    };
    if root_map.len() != 1 || !root_map.contains_key(CEDAR_NAMESPACE) {
        return Err(SchemaError::DoesNotCoverBase(
            "schema must declare only the Tatarus namespace".to_owned(),
        ));
    }
    let Some(ns) = root_map.get(CEDAR_NAMESPACE).and_then(JsonValue::as_object) else {
        return Err(SchemaError::DoesNotCoverBase(
            "Tatarus namespace declaration is malformed".to_owned(),
        ));
    };

    let empty_map = serde_json::Map::new();
    let common_types = ns
        .get("commonTypes")
        .and_then(JsonValue::as_object)
        .unwrap_or(&empty_map);
    let Some(entity_types) = ns.get("entityTypes").and_then(JsonValue::as_object) else {
        return Err(SchemaError::DoesNotCoverBase(
            "schema must declare Agent and Tool entityTypes".to_owned(),
        ));
    };
    let entity_keys: BTreeSet<&str> = entity_types.keys().map(String::as_str).collect();
    let expected_entities: BTreeSet<&str> = ["Agent", "Tool"].into_iter().collect();
    if entity_keys != expected_entities {
        return Err(SchemaError::DoesNotCoverBase(
            "schema must declare only the Agent and Tool entity types".to_owned(),
        ));
    }

    for (entity_name, expected_attrs) in [
        ("Agent", &BASE_AGENT_ATTRS[..]),
        ("Tool", &BASE_TOOL_ATTRS[..]),
    ] {
        let Some(entity_def) = entity_types.get(entity_name).and_then(JsonValue::as_object) else {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "entity {entity_name} declaration is malformed"
            )));
        };
        if entity_def
            .get("memberOfTypes")
            .and_then(JsonValue::as_array)
            .is_some_and(|arr| !arr.is_empty())
        {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "entity {entity_name} must not declare memberOfTypes"
            )));
        }
        if entity_def.contains_key("tags") {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "entity {entity_name} must not declare tags"
            )));
        }
        if entity_def.contains_key("enum") {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "entity {entity_name} must not be an enum entity"
            )));
        }
        let shape = entity_def.get("shape").ok_or_else(|| {
            SchemaError::DoesNotCoverBase(format!("entity {entity_name} is missing a shape"))
        })?;
        validate_exact_record_keys(shape, common_types, expected_attrs, entity_name)?;
    }

    let Some(actions) = ns.get("actions").and_then(JsonValue::as_object) else {
        return Err(SchemaError::Actions);
    };
    let action_keys: BTreeSet<&str> = actions.keys().map(String::as_str).collect();
    let expected_actions: BTreeSet<&str> =
        [ACTION_TOOLS_CALL, ACTION_TOOLS_LIST].into_iter().collect();
    if action_keys != expected_actions {
        return Err(SchemaError::Actions);
    }

    for action_name in [ACTION_TOOLS_CALL, ACTION_TOOLS_LIST] {
        let Some(act_def) = actions.get(action_name).and_then(JsonValue::as_object) else {
            return Err(SchemaError::Actions);
        };
        if act_def
            .get("memberOf")
            .and_then(JsonValue::as_array)
            .is_some_and(|arr| !arr.is_empty())
        {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "action {action_name} must not declare memberOf groups"
            )));
        }
        let Some(applies) = act_def.get("appliesTo").and_then(JsonValue::as_object) else {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "action {action_name} is missing appliesTo"
            )));
        };
        let principals: Option<Vec<&str>> = applies
            .get("principalTypes")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect());
        let resources: Option<Vec<&str>> = applies
            .get("resourceTypes")
            .and_then(JsonValue::as_array)
            .map(|a| a.iter().filter_map(JsonValue::as_str).collect());
        if principals.as_deref() != Some(&["Agent"]) || resources.as_deref() != Some(&["Tool"]) {
            return Err(SchemaError::DoesNotCoverBase(format!(
                "action {action_name} must apply exclusively to Agent -> Tool"
            )));
        }
        let context = applies.get("context").ok_or_else(|| {
            SchemaError::DoesNotCoverBase(format!("action {action_name} is missing context"))
        })?;
        let ctx_attrs =
            validate_exact_record_keys(context, common_types, &BASE_CONTEXT_ATTRS, "context")?;
        if let Some(tree_ty) = ctx_attrs.get("tree") {
            validate_exact_record_keys(tree_ty, common_types, &BASE_TREE_ATTRS, "context.tree")?;
        }
        if let Some(input_ty) = ctx_attrs.get("input") {
            validate_safe_value_type(input_ty, common_types, 0)?;
        }
        if let Some(arg_zones_ty) = ctx_attrs.get("arg_zones") {
            validate_safe_value_type(arg_zones_ty, common_types, 0)?;
        }
    }

    for (name, ty) in common_types {
        validate_safe_value_type(ty, common_types, 0).map_err(|_| {
            SchemaError::DoesNotCoverBase(format!(
                "commonType `{}` uses a disallowed entity or extension type",
                sanitize(name)
            ))
        })?;
    }

    Ok(())
}

fn resolve_type_ref<'a>(
    mut ty: &'a JsonValue,
    common_types: &'a serde_json::Map<String, JsonValue>,
) -> Result<&'a serde_json::Map<String, JsonValue>, SchemaError> {
    for _ in 0..=MAX_SCHEMA_NESTING {
        let Some(obj) = ty.as_object() else {
            return Err(SchemaError::DoesNotCoverBase(
                "type definition is not a JSON object".to_owned(),
            ));
        };
        if let Some(kind) = obj.get("type").and_then(JsonValue::as_str) {
            if kind == "EntityOrCommon"
                && let Some(name) = obj.get("name").and_then(JsonValue::as_str)
                && let Some(target) = common_types.get(name)
            {
                ty = target;
                continue;
            }
            if let Some(target) = common_types.get(kind) {
                ty = target;
                continue;
            }
        }
        return Ok(obj);
    }
    Err(SchemaError::Parse(
        "commonType reference cycle or excessive depth".to_owned(),
    ))
}

fn validate_exact_record_keys<'a>(
    ty: &'a JsonValue,
    common_types: &'a serde_json::Map<String, JsonValue>,
    expected_sorted: &[&str],
    label: &str,
) -> Result<&'a serde_json::Map<String, JsonValue>, SchemaError> {
    let obj = resolve_type_ref(ty, common_types)?;
    if obj.get("type").and_then(JsonValue::as_str) != Some("Record") {
        return Err(SchemaError::DoesNotCoverBase(format!(
            "{label} must be a Record"
        )));
    }
    if obj.get("additionalAttributes").and_then(JsonValue::as_bool) == Some(true) {
        return Err(SchemaError::DoesNotCoverBase(format!(
            "{label} must not permit additionalAttributes"
        )));
    }
    let Some(attrs) = obj.get("attributes").and_then(JsonValue::as_object) else {
        return Err(SchemaError::DoesNotCoverBase(format!(
            "{label} is missing attributes"
        )));
    };
    let actual: BTreeSet<&str> = attrs.keys().map(String::as_str).collect();
    let expected: BTreeSet<&str> = expected_sorted.iter().copied().collect();
    if actual != expected {
        return Err(SchemaError::DoesNotCoverBase(format!(
            "{label} attributes do not match BASE_SCHEMA"
        )));
    }
    Ok(attrs)
}

fn validate_safe_value_type(
    ty: &JsonValue,
    common_types: &serde_json::Map<String, JsonValue>,
    depth: usize,
) -> Result<(), SchemaError> {
    if depth > MAX_SCHEMA_NESTING {
        return Err(SchemaError::Parse(format!(
            "schema type nesting depth exceeds maximum of {MAX_SCHEMA_NESTING}"
        )));
    }
    let Some(obj) = ty.as_object() else {
        return Err(SchemaError::DoesNotCoverBase(
            "schema type entry is malformed".to_owned(),
        ));
    };
    let Some(kind) = obj.get("type").and_then(JsonValue::as_str) else {
        return Err(SchemaError::DoesNotCoverBase(
            "schema type entry is missing `type`".to_owned(),
        ));
    };
    match kind {
        "String" | "Long" | "Boolean" | "decimal" => Ok(()),
        "Extension" => {
            if obj.get("name").and_then(JsonValue::as_str) == Some("decimal") {
                Ok(())
            } else {
                Err(SchemaError::DoesNotCoverBase(
                    "only the `decimal` extension type is permitted in policy schemas".to_owned(),
                ))
            }
        }
        "Set" => {
            let elem = obj.get("element").ok_or_else(|| {
                SchemaError::DoesNotCoverBase("Set type is missing `element`".to_owned())
            })?;
            validate_safe_value_type(elem, common_types, depth.saturating_add(1))
        }
        "Record" => {
            if obj.get("additionalAttributes").and_then(JsonValue::as_bool) == Some(true) {
                return Err(SchemaError::DoesNotCoverBase(
                    "Record types must not enable additionalAttributes".to_owned(),
                ));
            }
            if let Some(attrs) = obj.get("attributes").and_then(JsonValue::as_object) {
                for attr_ty in attrs.values() {
                    validate_safe_value_type(attr_ty, common_types, depth.saturating_add(1))?;
                }
            }
            Ok(())
        }
        "EntityOrCommon" => {
            let Some(name) = obj.get("name").and_then(JsonValue::as_str) else {
                return Err(SchemaError::DoesNotCoverBase(
                    "EntityOrCommon reference is missing `name`".to_owned(),
                ));
            };
            if matches!(
                name,
                "String"
                    | "Long"
                    | "Bool"
                    | "Boolean"
                    | "decimal"
                    | "__cedar::String"
                    | "__cedar::Long"
                    | "__cedar::Bool"
                    | "__cedar::decimal"
            ) {
                Ok(())
            } else if let Some(target) = common_types.get(name) {
                validate_safe_value_type(target, common_types, depth.saturating_add(1))
            } else {
                Err(SchemaError::DoesNotCoverBase(format!(
                    "entity or extension reference `{}` is not permitted in value positions",
                    sanitize(name)
                )))
            }
        }
        other => {
            if matches!(
                other,
                "Bool" | "__cedar::String" | "__cedar::Long" | "__cedar::Bool" | "__cedar::decimal"
            ) {
                Ok(())
            } else if let Some(target) = common_types.get(other) {
                validate_safe_value_type(target, common_types, depth.saturating_add(1))
            } else {
                Err(SchemaError::DoesNotCoverBase(format!(
                    "disallowed schema type `{}`",
                    sanitize(other)
                )))
            }
        }
    }
}

/// The base schema, parsed and checked. See [`BASE_SCHEMA`].
///
/// # Errors
/// The built-in text always parses, and a unit test of this crate proves it.
/// The `Result` exists because this library never panics: a caller treats an
/// error here as a broken build and refuses to start.
pub fn base_schema() -> Result<PolicySchema, SchemaError> {
    PolicySchema::parse(BASE_SCHEMA)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_base_schema_parses_and_covers_itself() {
        let schema = base_schema().unwrap();
        assert_eq!(schema.text(), BASE_SCHEMA);
        assert!(schema.same_as(&base_schema().unwrap()));
    }

    #[test]
    fn a_richer_schema_with_typed_arguments_is_accepted() {
        let rich = BASE_SCHEMA
            .replace("input: {},", "input: { amount_usd?: decimal },")
            .replace("arg_zones: {},", "arg_zones: { amount_usd?: Long },");
        let schema = PolicySchema::parse(&rich).unwrap();
        assert!(!schema.same_as(&base_schema().unwrap()));
    }

    #[test]
    fn text_that_is_not_a_schema_is_refused() {
        assert!(matches!(
            PolicySchema::parse("entity {"),
            Err(SchemaError::Parse(_))
        ));
    }

    #[test]
    fn an_oversized_schema_is_refused_before_parsing() {
        let big = " ".repeat(MAX_SCHEMA_BYTES + 1);
        assert_eq!(
            PolicySchema::parse(&big).unwrap_err(),
            SchemaError::TooLarge {
                bytes: MAX_SCHEMA_BYTES + 1,
                max: MAX_SCHEMA_BYTES
            }
        );
    }

    #[test]
    fn a_schema_without_a_fixed_attribute_is_refused() {
        for removed in [
            "    approved_rules: Set<String>,\n",
            "    sub_is_user: Bool,\n",
            "    high_impact: Bool,\n",
            "    trust_tier: Long,\n",
            "    input: {},\n",
        ] {
            assert!(BASE_SCHEMA.contains(removed), "{removed:?}");
            let text = BASE_SCHEMA.replace(removed, "");
            assert!(
                matches!(
                    PolicySchema::parse(&text),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema without {removed:?} must be refused"
            );
        }
    }

    #[test]
    fn a_schema_that_retypes_or_weakens_a_fixed_attribute_is_refused() {
        for (from, to) in [
            // Another type.
            ("hops_left: Long,", "hops_left: String,"),
            ("approved_rules: Set<String>,", "approved_rules: Set<Long>,"),
            ("boundary: Bool,", "boundary: String,"),
            ("input: {},", "input: String,"),
            ("arg_zones: {},", "arg_zones: Long,"),
            // Optional where this library always writes it. A policy could
            // then be forced to guard it, and a guard has an else branch.
            (
                "approved_rules: Set<String>,",
                "approved_rules?: Set<String>,",
            ),
            ("untrusted_content: Bool,", "untrusted_content?: Bool,"),
        ] {
            assert!(BASE_SCHEMA.contains(from), "{from:?}");
            let text = BASE_SCHEMA.replace(from, to);
            assert!(
                matches!(
                    PolicySchema::parse(&text),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema with {to:?} must be refused"
            );
        }
    }

    /// The attribute lines of the entities, the context and the types it uses,
    /// as they stand in [`BASE_SCHEMA`], before the action declaration.
    fn attribute_lines() -> Vec<&'static str> {
        let declarations = BASE_SCHEMA.split("  action ").next().unwrap_or_default();
        declarations
            .lines()
            .filter(|line| line.starts_with("    ") && line.trim_end().ends_with(','))
            .collect()
    }

    #[test]
    fn every_fixed_attribute_is_required_and_cannot_be_dropped_or_made_optional() {
        // The conformance probe is the only thing that stops a richer schema
        // from omitting an attribute that requests always carry, or from
        // declaring it optional, which would let a policy read it behind a
        // `has` guard whose else branch the request never exercises. Each
        // attribute is removed and relaxed on its own, so that a term deleted
        // from the probe fails here.
        let lines = attribute_lines();
        // Two entities, the tree type and the context type declare 8 + 5 + 2 +
        // 13 attributes.
        assert_eq!(lines.len(), 28, "{lines:?}");
        for line in lines {
            let dropped = BASE_SCHEMA.replacen(&format!("{line}\n"), "", 1);
            assert_ne!(dropped, BASE_SCHEMA, "{line:?}");
            assert!(
                matches!(
                    PolicySchema::parse(&dropped),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema without {line:?} must be refused"
            );

            let (name, rest) = line.split_once(':').unwrap();
            let relaxed = BASE_SCHEMA.replacen(line, &format!("{name}?:{rest}"), 1);
            assert_ne!(relaxed, BASE_SCHEMA, "{line:?}");
            assert!(
                matches!(
                    PolicySchema::parse(&relaxed),
                    Err(SchemaError::DoesNotCoverBase(_))
                ),
                "schema with {line:?} made optional must be refused"
            );
        }
    }

    #[test]
    fn a_schema_that_raises_only_a_warning_is_refused() {
        // `decimal` is not used by the base schema, so the shadowing
        // declaration changes no fixed attribute. Cedar accepts the text and
        // warns that the name now hides a built-in type.
        let shadow = BASE_SCHEMA.replace(
            "  type Tree = {",
            "  type decimal = String;\n  type Tree = {",
        );
        assert!(
            matches!(PolicySchema::parse(&shadow), Err(SchemaError::Warning(_))),
            "{:?}",
            PolicySchema::parse(&shadow).map(|_| ())
        );
    }

    #[test]
    fn a_schema_with_another_action_or_a_missing_action_is_refused() {
        let extra = BASE_SCHEMA.replace(
            r#"action "tools/call", "tools/list""#,
            r#"action "tools/call", "tools/list", "resources/read""#,
        );
        assert_eq!(
            PolicySchema::parse(&extra).unwrap_err(),
            SchemaError::Actions
        );
        let missing = BASE_SCHEMA.replace(
            r#"action "tools/call", "tools/list""#,
            r#"action "tools/call""#,
        );
        assert_eq!(
            PolicySchema::parse(&missing).unwrap_err(),
            SchemaError::Actions
        );
    }

    #[test]
    fn a_schema_that_shadows_a_builtin_type_is_refused() {
        let shadow =
            BASE_SCHEMA.replace("  type Tree = {", "  type String = Long;\n  type Tree = {");
        let err = PolicySchema::parse(&shadow).unwrap_err();
        assert!(
            matches!(
                err,
                SchemaError::Warning(_) | SchemaError::Parse(_) | SchemaError::DoesNotCoverBase(_)
            ),
            "{err:?}"
        );
    }

    #[test]
    fn debug_does_not_print_the_schema_text() {
        let text = format!("{:?}", base_schema().unwrap());
        assert!(text.starts_with("PolicySchema"));
        assert!(!text.contains("approved_rules"));
    }

    #[test]
    fn deeply_nested_and_non_ascii_schemas_are_refused_before_cedar_parse() {
        // CC-SWARM-018: 25 KB deeply nested Set<Set<...>> must return Err(Parse), never SIGABRT.
        let deep = BASE_SCHEMA.replace(
            "input: {},",
            &format!(
                "input: {{ x?: {}String{} }},",
                "Set<".repeat(6_000),
                ">".repeat(6_000)
            ),
        );
        assert!(matches!(
            PolicySchema::parse(&deep),
            Err(SchemaError::Parse(_))
        ));

        let bidi = BASE_SCHEMA.replace("namespace Tatarus {", "namespace Tatarus { // \u{202E}");
        assert!(matches!(
            PolicySchema::parse(&bidi),
            Err(SchemaError::Parse(_))
        ));
    }

    #[test]
    fn extra_entities_parents_tags_and_disallowed_extensions_are_refused() {
        // CC-SWARM-040: extra entity types, `in` parents, tags, and non-decimal extensions fail closed.
        let extra_entity = BASE_SCHEMA.replace(
            "  entity Tool = {",
            "  entity Phantom = {};\n  entity Tool = {",
        );
        assert!(matches!(
            PolicySchema::parse(&extra_entity),
            Err(SchemaError::DoesNotCoverBase(_))
        ));

        let entity_parent =
            BASE_SCHEMA.replace("  entity Agent = {", "  entity Agent in [Tool] = {");
        assert!(matches!(
            PolicySchema::parse(&entity_parent),
            Err(SchemaError::DoesNotCoverBase(_))
        ));

        let entity_tags = BASE_SCHEMA.replace(
            "    autonomy_level: Long,\n  };",
            "    autonomy_level: Long,\n  } tags String;",
        );
        assert!(matches!(
            PolicySchema::parse(&entity_tags),
            Err(SchemaError::DoesNotCoverBase(_))
        ));

        let ipaddr_input = BASE_SCHEMA.replace("input: {},", "input: { addr?: ipaddr },");
        assert!(matches!(
            PolicySchema::parse(&ipaddr_input),
            Err(SchemaError::DoesNotCoverBase(_))
        ));

        let entity_ref_input = BASE_SCHEMA.replace("input: {},", "input: { agent?: Agent },");
        assert!(matches!(
            PolicySchema::parse(&entity_ref_input),
            Err(SchemaError::DoesNotCoverBase(_))
        ));
    }
}
