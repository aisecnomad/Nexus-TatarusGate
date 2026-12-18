//! Cedar [`PolicySchema`] generation from approved Registry tool definitions (`POL-021`, `POL-130`).
//!
//! Every policy bundle is validated against a strict Cedar schema derived from the
//! approved tool definitions recorded in the [`Registry`], never from live tool
//! server hints (`POL-119`).

use std::collections::{BTreeMap, BTreeSet};

use tatarus_canon::{Object, Value};
use tatarus_policy::{PolicySchema, SchemaError};
use tatarus_registry::{BackendEntry, Registry, ToolEntry};

/// Maximum nesting depth permitted for nested JSON Schema object properties when
/// generating a Cedar record type (aligned with `tatarus-schema` `MAX_RECORD_NESTING`).
pub const MAX_SCHEMA_OBJECT_DEPTH: usize = 3;

/// Maximum local `$ref` hops resolved within one tool `inputSchema`.
const MAX_LOCAL_REF_HOPS: usize = 16;

/// Words reserved by Cedar's grammar that cannot appear bare as record attribute
/// identifiers after a dot in a policy (aligned with `tatarus-schema`).
const CEDAR_RESERVED_IDENTIFIERS: [&str; 17] = [
    "true",
    "false",
    "if",
    "then",
    "else",
    "in",
    "is",
    "like",
    "has",
    "permit",
    "forbid",
    "when",
    "unless",
    "principal",
    "action",
    "resource",
    "context",
];

/// A Cedar attribute type synthesized from an approved JSON Schema property.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CedarAttrType {
    /// `String` (`"type": "string"`).
    String,
    /// `Long` (`"type": "integer"`).
    Long,
    /// `Bool` (`"type": "boolean"`).
    Bool,
    /// `decimal` (`"type": "number"` — fractional/monetary quantities, `POL-068`).
    Decimal,
    /// `Set<T>` (`"type": "array"` with homogeneous scalar `items`).
    Set(Box<Self>),
    /// `{ field: T, ... }` (`"type": "object"` with declared `properties`).
    Record(BTreeMap<String, DeclaredToolArgument>),
}

impl CedarAttrType {
    /// Renders this attribute type in Cedar `.cedarschema` syntax.
    #[must_use]
    pub fn to_cedar_syntax(&self) -> String {
        match self {
            Self::String => "String".to_owned(),
            Self::Long => "Long".to_owned(),
            Self::Bool => "Bool".to_owned(),
            Self::Decimal => "decimal".to_owned(),
            Self::Set(inner) => format!("Set<{}>", inner.to_cedar_syntax()),
            Self::Record(fields) => render_record_fields(fields),
        }
    }
}

/// One synthesized tool argument declaration across the approved tool inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeclaredToolArgument {
    /// Synthesized Cedar type of the argument.
    pub attr_type: CedarAttrType,
    /// Whether every tool in the schema requires this argument.
    ///
    /// When more than one tool shares the schema or a tool omits the property from
    /// `required`, `required` is `false` (`name?: T`), forcing every restricting
    /// rule that reads it to guard the read (`POL-063`).
    pub required: bool,
}

/// Why a Cedar [`PolicySchema`] could not be generated from tool definitions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SchemaGenError {
    /// A tool's `definition` is not an object or has an invalid `inputSchema`.
    #[error("tool `{backend}/{tool}` has an invalid `inputSchema` object")]
    InvalidInputSchema {
        /// Backend owning the tool.
        backend: String,
        /// Tool name.
        tool: String,
    },
    /// An argument name is not a valid Cedar attribute identifier (`[A-Za-z_][A-Za-z0-9_]*`).
    #[error("tool `{backend}/{tool}` declares invalid Cedar argument identifier `{argument}`")]
    InvalidArgumentIdentifier {
        /// Backend owning the tool.
        backend: String,
        /// Tool name.
        tool: String,
        /// Invalid property name.
        argument: String,
    },
    /// An object property schema exceeds [`MAX_SCHEMA_OBJECT_DEPTH`].
    #[error("tool `{backend}/{tool}` argument `{argument}` exceeds maximum nesting depth")]
    ObjectTooDeep {
        /// Backend owning the tool.
        backend: String,
        /// Tool name.
        tool: String,
        /// Property name.
        argument: String,
    },
    /// A JSON Schema property lacks a supported `"type"` declaration.
    #[error("tool `{backend}/{tool}` argument `{argument}` has unsupported JSON Schema type")]
    UnsupportedPropertyType {
        /// Backend owning the tool.
        backend: String,
        /// Tool name.
        tool: String,
        /// Property name.
        argument: String,
    },
    /// Two tools declare the same argument name with incompatible Cedar types.
    #[error("argument `{argument}` has conflicting types across tools: `{first}` vs `{second}`")]
    ConflictingArgumentType {
        /// Conflicting argument name.
        argument: String,
        /// First synthesized Cedar type.
        first: String,
        /// Second synthesized Cedar type.
        second: String,
    },
    /// The synthesized `.cedarschema` failed strict [`PolicySchema::parse`] verification.
    #[error("generated Cedar schema failed strict verification: {0}")]
    CedarSchema(#[from] SchemaError),
}

/// Generates a strict [`PolicySchema`] from all approved backends, `remote_saas_mcp`
/// servers, and tools in `registry` (`POL-021`, `AG-AUD-008`).
///
/// # Errors
/// Returns [`SchemaGenError`] if any tool's `inputSchema` uses an unsupported or
/// invalid attribute declaration, if two tools give one argument conflicting types,
/// or if strict [`PolicySchema::parse`] rejects the generated schema.
pub fn generate_policy_schema(registry: &Registry) -> Result<PolicySchema, SchemaGenError> {
    let mut tool_sets: Vec<(&str, &[ToolEntry])> = Vec::with_capacity(
        registry
            .backends()
            .len()
            .saturating_add(registry.remote_saas_mcp().len()),
    );
    for backend in registry.backends() {
        tool_sets.push((backend.name.as_str(), &backend.tools));
    }
    for remote in registry.remote_saas_mcp() {
        tool_sets.push((remote.name.as_str(), &remote.tools));
    }
    generate_policy_schema_from_tool_sets(&tool_sets)
}

/// Generates a strict [`PolicySchema`] from an explicit slice of approved [`BackendEntry`] items.
///
/// # Errors
/// Returns [`SchemaGenError`] on invalid, unsupported, or conflicting tool argument schemas.
pub fn generate_policy_schema_from_backends(
    backends: &[&BackendEntry],
) -> Result<PolicySchema, SchemaGenError> {
    let tool_sets: Vec<(&str, &[ToolEntry])> = backends
        .iter()
        .map(|b| (b.name.as_str(), b.tools.as_slice()))
        .collect();
    generate_policy_schema_from_tool_sets(&tool_sets)
}

fn generate_policy_schema_from_tool_sets(
    tool_sets: &[(&str, &[ToolEntry])],
) -> Result<PolicySchema, SchemaGenError> {
    let mut tool_count: usize = 0;
    let mut merged_args: BTreeMap<String, (CedarAttrType, usize)> = BTreeMap::new();

    for (owner_name, tools) in tool_sets {
        for tool in *tools {
            tool_count = tool_count.saturating_add(1);
            let tool_args = extract_tool_arguments(owner_name, tool)?;
            for (name, decl) in tool_args {
                let req_inc = usize::from(decl.required);
                match merged_args.get_mut(&name) {
                    None => {
                        merged_args.insert(name, (decl.attr_type, req_inc));
                    }
                    Some((existing_type, required_count)) => {
                        let merged_type = merge_attr_types(&name, existing_type, &decl.attr_type)?;
                        *existing_type = merged_type;
                        *required_count = required_count.saturating_add(req_inc);
                    }
                }
            }
        }
    }

    let mut final_input = BTreeMap::new();
    let mut optional_input = BTreeMap::new();
    let mut final_zones = BTreeMap::new();
    for (name, (attr_type, required_count)) in merged_args {
        let required_everywhere = tool_count > 0 && required_count == tool_count;
        final_input.insert(
            name.clone(),
            DeclaredToolArgument {
                attr_type: attr_type.clone(),
                required: required_everywhere,
            },
        );
        optional_input.insert(
            name.clone(),
            DeclaredToolArgument {
                attr_type: make_record_fields_optional(attr_type),
                required: false,
            },
        );
        final_zones.insert(
            name,
            DeclaredToolArgument {
                attr_type: CedarAttrType::Long,
                required: false,
            },
        );
    }

    let input_record = render_record_fields(&final_input);
    let list_input_record = render_record_fields(&optional_input);
    let zones_record = render_record_fields(&final_zones);

    // AG-AUD-026: `tools/list` never carries tool call arguments (`input` and
    // `arg_zones` are `{}`), while policies with unconstrained `action` may guard
    // `context.input has <field>` across both actions. Binding `"tools/list"` to
    // `ListContext` where every `input` attribute is optional (`?`) lets both
    // `PolicyAction::ToolsList` (`input: {}`) and unconstrained guarded policies
    // validate cleanly!
    let text = format!(
        r#"namespace Tatarus {{
  entity Agent = {{
    namespace: String,
    trust_domain: String,
    entry: String,
    trust_tier: Long,
    autonomy_level: Long,
  }};

  entity Tool = {{
    namespace: String,
    backend: String,
    audience: String,
    name: String,
    classes: Set<String>,
    effect: String,
    high_impact: Bool,
    server_trust_tier: Long,
    agentic: Bool,
  }};

  type Tree = {{
    untrusted_content: Bool,
    sensitive_data: Bool,
    assumed: Bool,
  }};

  type CallContext = {{
    sub: String,
    sub_is_user: Bool,
    scope: Set<String>,
    tree: Tree,
    input: {input_record},
    arg_zones: {zones_record},
    record_in_task_scope: Bool,
    task_grant_digest: String,
    task_grant_clauses: Set<String>,
    task_grant_covered: Bool,
    mode: String,
    boundary: Bool,
    high_assurance: Bool,
    hops_left: Long,
    key_custody: String,
    approved_rules: Set<String>,
  }};

  type ListContext = {{
    sub: String,
    sub_is_user: Bool,
    scope: Set<String>,
    tree: Tree,
    input: {list_input_record},
    arg_zones: {zones_record},
    record_in_task_scope: Bool,
    task_grant_digest: String,
    task_grant_clauses: Set<String>,
    task_grant_covered: Bool,
    mode: String,
    boundary: Bool,
    high_assurance: Bool,
    hops_left: Long,
    key_custody: String,
    approved_rules: Set<String>,
  }};

  action "tools/call" appliesTo {{
    principal: [Agent],
    resource: [Tool],
    context: CallContext,
  }};

  action "tools/list" appliesTo {{
    principal: [Agent],
    resource: [Tool],
    context: ListContext,
  }};
}}
"#
    );

    PolicySchema::parse(&text).map_err(SchemaGenError::CedarSchema)
}

fn make_record_fields_optional(attr_type: CedarAttrType) -> CedarAttrType {
    match attr_type {
        CedarAttrType::Record(fields) => CedarAttrType::Record(
            fields
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        DeclaredToolArgument {
                            attr_type: make_record_fields_optional(v.attr_type),
                            required: false,
                        },
                    )
                })
                .collect(),
        ),
        other @ (CedarAttrType::String
        | CedarAttrType::Long
        | CedarAttrType::Bool
        | CedarAttrType::Decimal
        | CedarAttrType::Set(_)) => other,
    }
}

fn extract_tool_arguments(
    backend: &str,
    tool: &ToolEntry,
) -> Result<BTreeMap<String, DeclaredToolArgument>, SchemaGenError> {
    let Value::Object(def_obj) = &tool.definition else {
        return Err(SchemaGenError::InvalidInputSchema {
            backend: backend.to_owned(),
            tool: tool.name.as_str().to_owned(),
        });
    };

    let Some(input_schema_val) = def_obj
        .get("inputSchema")
        .or_else(|| def_obj.get("input_schema"))
    else {
        return Ok(BTreeMap::new());
    };

    let Value::Object(schema_obj) = input_schema_val else {
        return Err(SchemaGenError::InvalidInputSchema {
            backend: backend.to_owned(),
            tool: tool.name.as_str().to_owned(),
        });
    };

    let Some(fields) =
        parse_object_properties(backend, tool.name.as_str(), schema_obj, schema_obj, 0)?
    else {
        return Ok(BTreeMap::new());
    };
    Ok(fields)
}

fn resolve_local_ref<'a>(root: &'a Object, mut cur: &'a Object) -> Option<&'a Object> {
    for _ in 0..MAX_LOCAL_REF_HOPS {
        let Some(Value::String(target)) = cur.get("$ref") else {
            return Some(cur);
        };
        let (container, def_name) = if let Some(rest) = target.strip_prefix("#/$defs/") {
            ("$defs", rest)
        } else {
            let rest = target.strip_prefix("#/definitions/")?;
            ("definitions", rest)
        };
        if def_name.is_empty() || def_name.contains('/') {
            return None;
        }
        let Some(Value::Object(defs)) = root.get(container) else {
            return None;
        };
        let Some(Value::Object(next)) = defs.get(def_name) else {
            return None;
        };
        cur = next;
    }
    None
}

fn parse_object_properties(
    backend: &str,
    tool: &str,
    root: &Object,
    schema_obj: &Object,
    depth: usize,
) -> Result<Option<BTreeMap<String, DeclaredToolArgument>>, SchemaGenError> {
    if depth > MAX_SCHEMA_OBJECT_DEPTH {
        return Ok(None);
    }
    let Some(resolved) = resolve_local_ref(root, schema_obj) else {
        return Ok(None);
    };

    let required_names = extract_required_set(backend, tool, resolved)?;
    let Some(props_val) = resolved.get("properties") else {
        return Ok(Some(BTreeMap::new()));
    };
    let Value::Object(props_obj) = props_val else {
        return Err(SchemaGenError::InvalidInputSchema {
            backend: backend.to_owned(),
            tool: tool.to_owned(),
        });
    };

    let mut out = BTreeMap::new();
    for (prop_name, prop_schema) in props_obj {
        // Properties whose names are not valid Cedar identifiers or are reserved
        // (e.g. `"dry-run"`, `"context"`, `"__extn"`) are opaque to `tatarus-schema`
        // projection and omitted from Cedar's view rather than failing schema build.
        if !is_valid_cedar_identifier(prop_name) {
            continue;
        }
        let Some((attr_type, nullable)) =
            parse_property_type(backend, tool, root, prop_schema, depth)?
        else {
            continue;
        };
        out.insert(
            prop_name.to_owned(),
            DeclaredToolArgument {
                attr_type,
                required: required_names.contains(prop_name) && !nullable,
            },
        );
    }
    Ok(Some(out))
}

fn extract_required_set(
    backend: &str,
    tool: &str,
    schema_obj: &Object,
) -> Result<BTreeSet<String>, SchemaGenError> {
    let Some(req_val) = schema_obj.get("required") else {
        return Ok(BTreeSet::new());
    };
    let Value::Array(items) = req_val else {
        return Err(SchemaGenError::InvalidInputSchema {
            backend: backend.to_owned(),
            tool: tool.to_owned(),
        });
    };
    let mut set = BTreeSet::new();
    for item in items {
        let Value::String(s) = item else {
            return Err(SchemaGenError::InvalidInputSchema {
                backend: backend.to_owned(),
                tool: tool.to_owned(),
            });
        };
        set.insert(s.clone());
    }
    Ok(set)
}

fn extract_type_and_nullable(obj: &Object) -> Option<(&str, bool)> {
    match obj.get("type")? {
        Value::String(kind) => Some((kind.as_str(), false)),
        Value::Array(items) => {
            let mut non_null: Option<&str> = None;
            let mut saw_null = false;
            for item in items {
                let Value::String(s) = item else {
                    return None;
                };
                if s == "null" {
                    saw_null = true;
                } else if non_null.is_none() {
                    non_null = Some(s.as_str());
                } else if non_null != Some(s.as_str()) {
                    return None;
                }
            }
            non_null.map(|kind| (kind, saw_null))
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::Object(_) => None,
    }
}

fn is_null_only_branch(root: &Object, schema: &Value) -> bool {
    let Value::Object(raw) = schema else {
        return false;
    };
    let Some(obj) = resolve_local_ref(root, raw) else {
        return false;
    };
    matches!(obj.get("type"), Some(Value::String(s)) if s == "null")
}

fn nullable_any_of_branch<'a>(root: &'a Object, obj: &'a Object) -> Option<&'a Value> {
    if obj.contains_key("properties")
        || obj.contains_key("allOf")
        || obj.contains_key("oneOf")
        || obj.contains_key("$ref")
    {
        return None;
    }
    let Value::Array(branches) = obj.get("anyOf")? else {
        return None;
    };
    let [first, second] = branches.as_slice() else {
        return None;
    };
    let first_null = is_null_only_branch(root, first);
    let second_null = is_null_only_branch(root, second);
    match (first_null, second_null) {
        (true, false) => Some(second),
        (false, true) => Some(first),
        _ => None,
    }
}

fn all_string_enum(obj: &Object) -> bool {
    matches!(
        obj.get("enum"),
        Some(Value::Array(items)) if !items.is_empty() && items.iter().all(|v| matches!(v, Value::String(_)))
    )
}

fn parse_property_type(
    backend: &str,
    tool: &str,
    root: &Object,
    prop_schema: &Value,
    depth: usize,
) -> Result<Option<(CedarAttrType, bool)>, SchemaGenError> {
    if depth > MAX_SCHEMA_OBJECT_DEPTH {
        return Ok(None);
    }
    let Value::Object(raw_obj) = prop_schema else {
        return Ok(None);
    };
    let Some(obj) = resolve_local_ref(root, raw_obj) else {
        return Ok(None);
    };
    // Mirror `tatarus-schema/src/policy.rs`: explicit `type` is enforced on
    // every value (other keywords only narrow it); otherwise check string-only
    // `enum` or `anyOf: [T, {"type": "null"}]`.
    let Some((kind, nullable)) = extract_type_and_nullable(obj) else {
        if all_string_enum(obj) {
            return Ok(Some((CedarAttrType::String, false)));
        }
        if let Some(inner) = nullable_any_of_branch(root, obj) {
            return Ok(
                parse_property_type(backend, tool, root, inner, depth)?.map(|(ty, _)| (ty, true))
            );
        }
        return Ok(None);
    };

    let parsed = match kind {
        "string" => CedarAttrType::String,
        "integer" => CedarAttrType::Long,
        "boolean" => CedarAttrType::Bool,
        "number" => CedarAttrType::Decimal,
        "array" => {
            if obj
                .get("prefixItems")
                .is_some_and(|v| matches!(v, Value::Array(items) if !items.is_empty()))
            {
                return Ok(None);
            }
            let Some(items_val) = obj.get("items") else {
                return Ok(None);
            };
            let Some((item_type, item_nullable)) =
                parse_property_type(backend, tool, root, items_val, depth)?
            else {
                return Ok(None);
            };
            if item_nullable {
                return Ok(None);
            }
            match item_type {
                CedarAttrType::String
                | CedarAttrType::Long
                | CedarAttrType::Bool
                | CedarAttrType::Decimal => CedarAttrType::Set(Box::new(item_type)),
                CedarAttrType::Set(_) | CedarAttrType::Record(_) => return Ok(None),
            }
        }
        "object" => {
            if depth >= MAX_SCHEMA_OBJECT_DEPTH {
                return Ok(None);
            }
            let Some(fields) =
                parse_object_properties(backend, tool, root, obj, depth.saturating_add(1))?
            else {
                return Ok(None);
            };
            if fields.is_empty() {
                return Ok(None);
            }
            CedarAttrType::Record(fields)
        }
        _ => return Ok(None),
    };
    Ok(Some((parsed, nullable)))
}

fn merge_attr_types(
    argument: &str,
    left: &CedarAttrType,
    right: &CedarAttrType,
) -> Result<CedarAttrType, SchemaGenError> {
    match (left, right) {
        (CedarAttrType::String, CedarAttrType::String) => Ok(CedarAttrType::String),
        (CedarAttrType::Long, CedarAttrType::Long) => Ok(CedarAttrType::Long),
        (CedarAttrType::Bool, CedarAttrType::Bool) => Ok(CedarAttrType::Bool),
        (CedarAttrType::Decimal, CedarAttrType::Decimal) => Ok(CedarAttrType::Decimal),
        (CedarAttrType::Set(a), CedarAttrType::Set(b)) => {
            let inner = merge_attr_types(argument, a, b)?;
            Ok(CedarAttrType::Set(Box::new(inner)))
        }
        (CedarAttrType::Record(a), CedarAttrType::Record(b)) => {
            let mut merged = BTreeMap::new();
            let all_keys: BTreeSet<&String> = a.keys().chain(b.keys()).collect();
            for key in all_keys {
                let nested_name = format!("{argument}.{key}");
                match (a.get(key), b.get(key)) {
                    (Some(da), Some(db)) => {
                        let ty = merge_attr_types(&nested_name, &da.attr_type, &db.attr_type)?;
                        merged.insert(
                            key.clone(),
                            DeclaredToolArgument {
                                attr_type: ty,
                                required: da.required && db.required,
                            },
                        );
                    }
                    (Some(da), None) => {
                        merged.insert(
                            key.clone(),
                            DeclaredToolArgument {
                                attr_type: da.attr_type.clone(),
                                required: false,
                            },
                        );
                    }
                    (None, Some(db)) => {
                        merged.insert(
                            key.clone(),
                            DeclaredToolArgument {
                                attr_type: db.attr_type.clone(),
                                required: false,
                            },
                        );
                    }
                    (None, None) => {}
                }
            }
            Ok(CedarAttrType::Record(merged))
        }
        _ => Err(SchemaGenError::ConflictingArgumentType {
            argument: argument.to_owned(),
            first: left.to_cedar_syntax(),
            second: right.to_cedar_syntax(),
        }),
    }
}

fn is_valid_cedar_identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    if name.len() > 128 || name.starts_with("__") || CEDAR_RESERVED_IDENTIFIERS.contains(&name) {
        return false;
    }
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn render_record_fields(fields: &BTreeMap<String, DeclaredToolArgument>) -> String {
    if fields.is_empty() {
        return "{}".to_owned();
    }
    let mut buf = String::from("{ ");
    for (idx, (name, decl)) in fields.iter().enumerate() {
        if idx > 0 {
            buf.push_str(", ");
        }
        buf.push_str(name);
        if !decl.required {
            buf.push('?');
        }
        buf.push_str(": ");
        buf.push_str(&decl.attr_type.to_cedar_syntax());
    }
    buf.push_str(" }");
    buf
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_policy::BASE_SCHEMA;

    #[test]
    fn schema_gen_handles_local_refs_nullable_opaque_reserved_and_depth_cap() {
        let raw_schema: tatarus_canon::Value = tatarus_canon::parse(
            br##"{
                "type": "object",
                "required": ["order_id", "nullable_note", "opaque_union", "context", "__extn"],
                "$defs": {
                    "OrderId": { "type": "string" }
                },
                "properties": {
                    "order_id": { "$ref": "#/$defs/OrderId" },
                    "nullable_note": { "type": ["string", "null"] },
                    "opaque_union": { "oneOf": [{ "type": "string" }, { "type": "integer" }] },
                    "context": { "type": "string" },
                    "__extn": { "type": "string" },
                    "d1": {
                        "type": "object",
                        "properties": {
                            "d2": {
                                "type": "object",
                                "properties": {
                                    "d3": {
                                        "type": "object",
                                        "properties": {
                                            "d4": {
                                                "type": "object",
                                                "properties": {
                                                    "too_deep": { "type": "string" }
                                                }
                                            },
                                            "leaf": { "type": "integer" }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }"##,
            &tatarus_canon::Limits::DEFAULT,
        )
        .unwrap();

        let Value::Object(schema_obj) = &raw_schema else {
            panic!("expected object");
        };
        let args = parse_object_properties("orders", "create_order", schema_obj, schema_obj, 0)
            .unwrap()
            .unwrap();
        assert_eq!(
            args.get("order_id"),
            Some(&DeclaredToolArgument {
                attr_type: CedarAttrType::String,
                required: true,
            })
        );
        // Required but nullable in JSON Schema must be optional in Cedar because null is omitted.
        assert_eq!(
            args.get("nullable_note"),
            Some(&DeclaredToolArgument {
                attr_type: CedarAttrType::String,
                required: false,
            })
        );
        // Opaque and reserved identifiers are omitted cleanly instead of failing schema generation.
        assert!(!args.contains_key("opaque_union"));
        assert!(!args.contains_key("context"));
        assert!(!args.contains_key("__extn"));
        // Depth 3 (`d1.d2.d3.leaf`) is projected while depth 4 (`d1.d2.d3.d4`) is omitted cleanly.
        let Some(DeclaredToolArgument {
            attr_type: CedarAttrType::Record(d1),
            ..
        }) = args.get("d1")
        else {
            panic!("expected d1 record");
        };
        let Some(DeclaredToolArgument {
            attr_type: CedarAttrType::Record(d2),
            ..
        }) = d1.get("d2")
        else {
            panic!("expected d2 record");
        };
        let Some(DeclaredToolArgument {
            attr_type: CedarAttrType::Record(d3),
            ..
        }) = d2.get("d3")
        else {
            panic!("expected d3 record");
        };
        assert!(d3.contains_key("leaf"));
        assert!(!d3.contains_key("d4"));

        let rendered = render_record_fields(&args);
        let schema_text = BASE_SCHEMA.replace("input: {},", &format!("input: {rendered},"));
        assert!(PolicySchema::parse(&schema_text).is_ok());
    }
}
