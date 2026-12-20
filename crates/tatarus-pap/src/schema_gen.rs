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
    /// A tool's `inputSchema` exceeds the maximum number of projected properties (`MAX_SCHEMA_PROPERTIES`).
    #[error("tool `{backend}/{tool}` `inputSchema` exceeds maximum projected properties")]
    SchemaTooLarge {
        /// Backend owning the tool.
        backend: String,
        /// Tool name.
        tool: String,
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

const MAX_SCHEMA_PROPERTIES: usize = 4_096;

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

    let mut property_budget = 0usize;
    let Some(fields) = parse_object_properties(
        backend,
        tool.name.as_str(),
        schema_obj,
        schema_obj,
        0,
        0,
        true,
        &mut property_budget,
    )?
    else {
        return Ok(BTreeMap::new());
    };
    Ok(fields)
}

/// Resolves one local JSON Pointer `$ref` (`#`, `#/$defs/<name>`, or
/// `#/definitions/<name>` with RFC 6901 §6 percent-decoding before `/` splitting),
/// matching `tatarus-schema/src/compile.rs`.
fn resolve_single_local_ref<'a>(root: &'a Object, target: &str) -> Option<&'a Object> {
    let fragment = target.strip_prefix('#')?;
    if fragment.is_empty() {
        return Some(root);
    }
    let decoded = percent_decode(fragment)?;
    let pointer = decoded.strip_prefix('/')?;
    let mut tokens = pointer.split('/');
    let (Some(table), Some(raw_name), None) = (tokens.next(), tokens.next(), tokens.next()) else {
        return None;
    };
    if table != "$defs" && table != "definitions" {
        return None;
    }
    let name = unescape_pointer_token(raw_name)?;
    let Value::Object(defs) = root.get(table)? else {
        return None;
    };
    match defs.get(&name) {
        Some(Value::Object(obj)) => Some(obj),
        _ => None,
    }
}

fn percent_decode(raw: &str) -> Option<String> {
    let mut bytes = raw.as_bytes().iter().copied();
    let mut decoded = Vec::with_capacity(raw.len());
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            let hi = hex_nibble(bytes.next()?)?;
            let lo = hex_nibble(bytes.next()?)?;
            decoded.push((hi << 4) | lo);
        } else {
            decoded.push(byte);
        }
    }
    String::from_utf8(decoded).ok()
}

fn unescape_pointer_token(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                _ => return None,
            }
        } else {
            out.push(ch);
        }
    }
    Some(out)
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn parse_object_properties(
    backend: &str,
    tool: &str,
    root: &Object,
    schema_obj: &Object,
    depth: usize,
    hops: usize,
    follow_ref: bool,
    property_budget: &mut usize,
) -> Result<Option<BTreeMap<String, DeclaredToolArgument>>, SchemaGenError> {
    if depth > MAX_SCHEMA_OBJECT_DEPTH {
        return Ok(None);
    }
    // Mirror `tatarus-schema/src/policy.rs::root_rules`: a root `$ref` is
    // followed only when no non-empty sibling `properties`, `required`, `allOf`,
    // `anyOf` or `oneOf` declares members beside it (an empty `"properties": {}` does
    // not block it); nested `{"type": "object", "$ref": ...}` is read from its
    // own `properties` only (`follow_ref == false`), like `tatarus-schema`.
    let resolved = if follow_ref
        && !declares_beside_reference(schema_obj)
        && let Some(Value::String(target)) = schema_obj.get("$ref")
    {
        if hops >= MAX_LOCAL_REF_HOPS {
            return Ok(None);
        }
        let Some(next) = resolve_single_local_ref(root, target) else {
            return Ok(None);
        };
        return parse_object_properties(
            backend,
            tool,
            root,
            next,
            depth,
            hops.saturating_add(1),
            true,
            property_budget,
        );
    } else {
        schema_obj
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
        if *property_budget >= MAX_SCHEMA_PROPERTIES {
            return Err(SchemaGenError::SchemaTooLarge {
                backend: backend.to_owned(),
                tool: tool.to_owned(),
            });
        }
        *property_budget = property_budget.saturating_add(1);
        // Properties whose names are not valid Cedar identifiers or are reserved
        // (e.g. `"dry-run"`, `"context"`, `"__extn"`) are opaque to `tatarus-schema`
        // projection and omitted from Cedar's view rather than failing schema build.
        if !is_valid_cedar_identifier(prop_name) {
            continue;
        }
        let Some((attr_type, nullable)) =
            parse_property_type(backend, tool, root, prop_schema, depth, 0, property_budget)?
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

/// What a subschema's `type` keyword proves, mirroring how
/// `tatarus-schema/src/policy.rs::classify` and `scalar` read its `TypeSet`.
enum DeclaredType<'a> {
    /// No `type` keyword: `enum`, the nullable `anyOf` form, or `$ref` decide.
    Absent,
    /// `type` is present but proves no single readable kind besides `null`
    /// (`"null"`, `["null"]`, a union, or a malformed value). Final, like
    /// `tatarus-schema`: never falls back to `enum` or `$ref`.
    Unreadable,
    /// Exactly one non-null kind, and whether `null` is also allowed.
    Kind(&'a str, bool),
}

const JSON_SCHEMA_TYPE_NAMES: [&str; 7] = [
    "null", "boolean", "object", "array", "number", "integer", "string",
];

fn extract_type_and_nullable(obj: &Object) -> DeclaredType<'_> {
    let names: Vec<&str> = match obj.get("type") {
        None => return DeclaredType::Absent,
        Some(Value::String(kind)) => vec![kind.as_str()],
        Some(Value::Array(items)) if !items.is_empty() => {
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                let Value::String(kind) = item else {
                    return DeclaredType::Unreadable;
                };
                // `tatarus-schema` refuses a repeated type name.
                if names.contains(&kind.as_str()) {
                    return DeclaredType::Unreadable;
                }
                names.push(kind.as_str());
            }
            names
        }
        Some(_) => return DeclaredType::Unreadable,
    };
    if names
        .iter()
        .any(|kind| !JSON_SCHEMA_TYPE_NAMES.contains(kind))
    {
        return DeclaredType::Unreadable;
    }
    let nullable = names.contains(&"null");
    let mut non_null = names.into_iter().filter(|kind| *kind != "null");
    match (non_null.next(), non_null.next()) {
        (Some(kind), None) => DeclaredType::Kind(kind, nullable),
        _ => DeclaredType::Unreadable,
    }
}

/// Mirror `tatarus-schema/src/policy.rs::is_null_only`, which compares the
/// compiled rules of the branch with those of `{"type": "null"}`: `type` must
/// be `"null"` or `["null"]`, and every other member must compile to nothing
/// (see [`compiles_to_no_rule`]). A `$ref`, `const`, `enum` or any constraint
/// keeps the branch from being the null half of the nullable form.
fn is_null_only_branch(schema: &Value) -> bool {
    let Value::Object(obj) = schema else {
        return false;
    };
    let null_type = match obj.get("type") {
        Some(Value::String(kind)) => kind == "null",
        Some(Value::Array(items)) => {
            matches!(items.as_slice(), [Value::String(kind)] if kind == "null")
        }
        _ => false,
    };
    null_type
        && obj
            .iter()
            .all(|(name, value)| name == "type" || compiles_to_no_rule(name, value))
}

/// Whether a member leaves `tatarus-schema`'s compiled `Rules` at their
/// default: annotations, `format`, `x-` extensions, nested `$defs` or
/// `definitions` (compiled as separate nodes), an empty `properties` or
/// `required`, and `"uniqueItems": false`.
fn compiles_to_no_rule(name: &str, value: &Value) -> bool {
    match name {
        "$comment" | "title" | "description" | "default" | "examples" | "deprecated"
        | "readOnly" | "writeOnly" | "format" | "$defs" | "definitions" => true,
        "properties" => matches!(value, Value::Object(members) if members.is_empty()),
        "required" => matches!(value, Value::Array(items) if items.is_empty()),
        "uniqueItems" => matches!(value, Value::Bool(false)),
        other => other.starts_with("x-"),
    }
}

/// Whether `keyword` is present and not an empty object or array, matching
/// the `.is_empty()` checks `tatarus-schema` applies to compiled `Rules`. A
/// malformed value counts as present (conservative: `tatarus-schema` refuses
/// such a schema outright).
fn non_empty_keyword(obj: &Object, keyword: &str) -> bool {
    match obj.get(keyword) {
        None => false,
        Some(Value::Object(members)) if keyword == "properties" => !members.is_empty(),
        Some(Value::Array(items)) if keyword != "properties" => !items.is_empty(),
        Some(_) => true,
    }
}

/// Maximum same-value schema chain depth (e.g., nested `anyOf: [T, null]`
/// wrappers), aligned with `tatarus-schema::Limits::DEFAULT.max_schema_depth`.
const MAX_SCHEMA_CHAIN_DEPTH: usize = 32;

/// Mirror `tatarus-schema/src/policy.rs::declares_beside_reference`: whether
/// non-empty `properties`, `required`, `allOf`, `anyOf` or `oneOf` declare
/// members beside a `$ref`, so the subschema is not read as the `$ref` target.
fn declares_beside_reference(obj: &Object) -> bool {
    non_empty_keyword(obj, "properties")
        || non_empty_keyword(obj, "required")
        || non_empty_keyword(obj, "allOf")
        || non_empty_keyword(obj, "anyOf")
        || non_empty_keyword(obj, "oneOf")
}

/// Mirror `tatarus-schema/src/policy.rs::nullable_branch`.
fn nullable_any_of_branch(obj: &Object) -> Option<&Value> {
    if non_empty_keyword(obj, "properties")
        || non_empty_keyword(obj, "required")
        || non_empty_keyword(obj, "allOf")
        || non_empty_keyword(obj, "oneOf")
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
    let first_null = is_null_only_branch(first);
    let second_null = is_null_only_branch(second);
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

/// Non-recursive scalar type classifier for array `items`, mirroring
/// `tatarus-schema/src/policy.rs::scalar` (cannot recurse into arrays, objects, or `anyOf`).
fn parse_scalar_type(root: &Object, schema: &Value, hops: usize) -> Option<CedarAttrType> {
    let Value::Object(obj) = schema else {
        return None;
    };
    parse_scalar_object(root, obj, hops)
}

fn parse_scalar_object(root: &Object, obj: &Object, hops: usize) -> Option<CedarAttrType> {
    match extract_type_and_nullable(obj) {
        DeclaredType::Kind(_, true) | DeclaredType::Unreadable => return None,
        DeclaredType::Kind(kind, false) => {
            return match kind {
                "string" => Some(CedarAttrType::String),
                "integer" => Some(CedarAttrType::Long),
                "boolean" => Some(CedarAttrType::Bool),
                "number" => Some(CedarAttrType::Decimal),
                _ => None,
            };
        }
        DeclaredType::Absent => {}
    }
    if all_string_enum(obj) {
        return Some(CedarAttrType::String);
    }
    if let Some(Value::String(target)) = obj.get("$ref")
        && hops < MAX_LOCAL_REF_HOPS
    {
        let next = resolve_single_local_ref(root, target)?;
        return parse_scalar_object(root, next, hops.saturating_add(1));
    }
    None
}

fn parse_property_type(
    backend: &str,
    tool: &str,
    root: &Object,
    prop_schema: &Value,
    depth: usize,
    hops: usize,
    property_budget: &mut usize,
) -> Result<Option<(CedarAttrType, bool)>, SchemaGenError> {
    // The runtime compiler counts the property's own schema as the first
    // node in the same-value chain, even before following any references.
    parse_property_type_inner(
        backend,
        tool,
        root,
        prop_schema,
        depth,
        hops,
        1,
        property_budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_property_type_inner(
    backend: &str,
    tool: &str,
    root: &Object,
    prop_schema: &Value,
    depth: usize,
    hops: usize,
    chain_depth: usize,
    property_budget: &mut usize,
) -> Result<Option<(CedarAttrType, bool)>, SchemaGenError> {
    let Value::Object(obj) = prop_schema else {
        return Ok(None);
    };
    parse_property_object(
        backend,
        tool,
        root,
        obj,
        depth,
        hops,
        chain_depth,
        property_budget,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_property_object(
    backend: &str,
    tool: &str,
    root: &Object,
    obj: &Object,
    depth: usize,
    hops: usize,
    chain_depth: usize,
    property_budget: &mut usize,
) -> Result<Option<(CedarAttrType, bool)>, SchemaGenError> {
    if depth > MAX_SCHEMA_OBJECT_DEPTH || chain_depth > MAX_SCHEMA_CHAIN_DEPTH {
        return Ok(None);
    }
    // Mirror `tatarus-schema/src/policy.rs::classify`:
    // 1. A `type` on the referencing object decides alone, readable or not.
    // 2. String-only `enum` wins over `$ref`.
    // 3. `anyOf: [T, {"type": "null"}]` (bounded by `MAX_SCHEMA_CHAIN_DEPTH`,
    //    preserving the `$ref` hop budget to match `tatarus-schema`).
    // 4. Local `$ref` fallback bounded by `MAX_LOCAL_REF_HOPS`, unless sibling
    //    `properties`/`required`/`allOf`/`anyOf`/`oneOf` declare members beside it.
    let (kind, nullable) = match extract_type_and_nullable(obj) {
        DeclaredType::Kind(kind, nullable) => (kind, nullable),
        DeclaredType::Unreadable => return Ok(None),
        DeclaredType::Absent => {
            if all_string_enum(obj) {
                return Ok(Some((CedarAttrType::String, false)));
            }
            if let Some(inner) = nullable_any_of_branch(obj) {
                if chain_depth >= MAX_SCHEMA_CHAIN_DEPTH {
                    return Ok(None);
                }
                return Ok(parse_property_type_inner(
                    backend,
                    tool,
                    root,
                    inner,
                    depth,
                    hops,
                    chain_depth.saturating_add(1),
                    property_budget,
                )?
                .map(|(ty, _)| (ty, true)));
            }
            if let Some(Value::String(target)) = obj.get("$ref")
                && !declares_beside_reference(obj)
                && hops < MAX_LOCAL_REF_HOPS
            {
                let Some(next) = resolve_single_local_ref(root, target) else {
                    return Ok(None);
                };
                return parse_property_object(
                    backend,
                    tool,
                    root,
                    next,
                    depth,
                    hops.saturating_add(1),
                    chain_depth.saturating_add(1),
                    property_budget,
                );
            }
            return Ok(None);
        }
    };

    let parsed = match kind {
        "string" => CedarAttrType::String,
        "integer" => CedarAttrType::Long,
        "boolean" => CedarAttrType::Bool,
        "number" => CedarAttrType::Decimal,
        "array" => {
            if non_empty_keyword(obj, "prefixItems") {
                return Ok(None);
            }
            let Some(items_val) = obj.get("items") else {
                return Ok(None);
            };
            let Some(item_type) = parse_scalar_type(root, items_val, 0) else {
                return Ok(None);
            };
            CedarAttrType::Set(Box::new(item_type))
        }
        "object" => {
            if depth >= MAX_SCHEMA_OBJECT_DEPTH {
                return Ok(None);
            }
            let Some(fields) = parse_object_properties(
                backend,
                tool,
                root,
                obj,
                depth.saturating_add(1),
                0,
                false,
                property_budget,
            )?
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
    if name.starts_with("__") || CEDAR_RESERVED_IDENTIFIERS.contains(&name) {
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
        let mut budget = 0usize;
        let args = parse_object_properties(
            "orders",
            "create_order",
            schema_obj,
            schema_obj,
            0,
            0,
            true,
            &mut budget,
        )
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

    #[test]
    fn schema_gen_stops_cyclic_refs_exponential_dags_and_matches_tatarus_schema_semantics() {
        // 1. Cyclic array `$ref` and cyclic `anyOf` + `$ref` must terminate without stack overflow.
        let cyclic_raw = tatarus_canon::parse(
            br##"{
                "type": "object",
                "$defs": {
                    "RecArr": { "type": "array", "items": { "$ref": "#/$defs/RecArr" } },
                    "RecAny": { "anyOf": [{ "type": "null" }, { "$ref": "#/$defs/RecAny" }] },
                    "NullDef": { "type": "null" },
                    "Base": { "type": "object", "properties": { "from_base": { "type": "string" } } },
                    "slash/key~name": { "type": "integer" }
                },
                "properties": {
                    "rec_arr": { "$ref": "#/$defs/RecArr" },
                    "rec_any": { "$ref": "#/$defs/RecAny" },
                    "ref_null_anyof": { "anyOf": [{ "$ref": "#/$defs/NullDef" }, { "type": "string" }] },
                    "dirty_null_anyof": { "anyOf": [{ "type": "null", "const": "x" }, { "type": "string" }] },
                    "sibling_wins": { "$ref": "#/$defs/Base", "type": "object", "properties": { "amount": { "type": "integer" } } },
                    "typed_object_ref": { "type": "object", "$ref": "#/$defs/Base" },
                    "non_defs_ptr": { "$ref": "#/properties/escaped_ptr" },
                    "escaped_ptr": { "$ref": "#/$defs/slash~1key~0name" }
                }
            }"##,
            &tatarus_canon::Limits::DEFAULT,
        )
        .unwrap();
        let Value::Object(cyclic_obj) = &cyclic_raw else {
            panic!("expected object");
        };
        let mut budget = 0usize;
        let args =
            parse_object_properties("b", "t", cyclic_obj, cyclic_obj, 0, 0, true, &mut budget)
                .unwrap()
                .unwrap();
        assert!(!args.contains_key("rec_arr"));
        assert!(!args.contains_key("rec_any"));
        // Strict null-only branch matching tatarus-schema: `$ref` or sibling keywords make it opaque.
        assert!(!args.contains_key("ref_null_anyof"));
        assert!(!args.contains_key("dirty_null_anyof"));
        // Sibling `properties` win over `$ref`, matching tatarus-schema.
        let Some(DeclaredToolArgument {
            attr_type: CedarAttrType::Record(sib),
            ..
        }) = args.get("sibling_wins")
        else {
            panic!("expected sibling_wins record");
        };
        assert!(sib.contains_key("amount"));
        assert!(!sib.contains_key("from_base"));
        // `{"type": "object", "$ref": ...}` without sibling `properties` stays opaque, and
        // pointers outside `#/$defs`/`#/definitions` are not resolved (matching tatarus-schema).
        assert!(!args.contains_key("typed_object_ref"));
        assert!(!args.contains_key("non_defs_ptr"));
        // RFC 6901 `~1`/`~0` JSON Pointer resolves cleanly.
        assert_eq!(
            args.get("escaped_ptr").map(|d| &d.attr_type),
            Some(&CedarAttrType::Long)
        );

        // 2. Exponential `$ref` DAG must fail closed with `SchemaTooLarge` without OOM.
        let mut dag_props = String::new();
        for i in 0..40 {
            if i > 0 {
                dag_props.push(',');
            }
            dag_props.push_str(&format!(r##""p{i}":{{"$ref":"#/$defs/Node"}}"##));
        }
        let dag_json = format!(
            r##"{{"type":"object","$defs":{{"Node":{{"type":"object","properties":{{{dag_props}}}}}}},"properties":{{"root":{{"$ref":"#/$defs/Node"}}}}}}"##
        );
        let dag_raw =
            tatarus_canon::parse(dag_json.as_bytes(), &tatarus_canon::Limits::DEFAULT).unwrap();
        let Value::Object(dag_obj) = &dag_raw else {
            panic!("expected object");
        };
        let mut dag_budget = 0usize;
        let err =
            parse_object_properties("b", "dag", dag_obj, dag_obj, 0, 0, true, &mut dag_budget)
                .expect_err("exponential $ref DAG must fail closed with SchemaTooLarge");
        assert!(
            matches!(err, SchemaGenError::SchemaTooLarge { .. }),
            "{err:?}"
        );
        assert!(dag_budget <= MAX_SCHEMA_PROPERTIES);

        // 3. Empty `properties: {}` and empty combinators must not block root `$ref` resolution.
        let empty_combo_json = r##"{"type":"object","$defs":{"Target":{"type":"object","properties":{"id":{"type":"string"}}}},"properties":{},"allOf":[],"anyOf":[],"oneOf":[],"$ref":"#/$defs/Target"}"##;
        let empty_combo_raw =
            tatarus_canon::parse(empty_combo_json.as_bytes(), &tatarus_canon::Limits::DEFAULT)
                .unwrap();
        let Value::Object(empty_combo_obj) = &empty_combo_raw else {
            panic!("expected object");
        };
        let mut combo_budget = 0usize;
        let resolved = parse_object_properties(
            "b",
            "combo",
            empty_combo_obj,
            empty_combo_obj,
            0,
            0,
            true,
            &mut combo_budget,
        )
        .unwrap()
        .expect("resolved");
        assert!(resolved.contains_key("id"));
    }

    /// Kept byte-for-byte identical to `PARITY_SCHEMA` in
    /// `crates/tatarus-schema/tests/pap_parity.rs`, which pins the record
    /// `tatarus-schema` projects for it; both sides must agree (CA-H6).
    const PARITY_SCHEMA: &[u8] = br##"{
        "$defs": {
            "Args": {
                "type": "object",
                "required": ["memo", "note", "legacy", "target", "empty_props_ref"],
                "properties": {
                    "memo": {"anyOf": [{"type": "string"}, {"type": "null", "description": "absent", "title": "None", "x-ui": 1}]},
                    "note": {"anyOf": [{"type": ["null"]}, {"type": "integer"}]},
                    "legacy": {"anyOf": [{"type": "boolean"}, {"type": "null", "properties": {}, "required": [], "uniqueItems": false, "format": "x", "$comment": "c", "default": null, "examples": [], "deprecated": true, "readOnly": true, "writeOnly": false}]},
                    "empty_props_ref": {"$ref": "#/$defs/Str", "properties": {}},
                    "target": {"$ref": "#/$defs/Str"},
                    "tags": {"type": "array", "items": {"$ref": "#/$defs/Str"}},
                    "only_null": {"type": ["null"], "$ref": "#/$defs/Str"},
                    "union_enum": {"type": ["string", "integer"], "enum": ["a"]},
                    "union_items": {"type": "array", "items": {"type": ["string", "integer"], "enum": ["a"]}},
                    "dirty_null": {"anyOf": [{"type": "string"}, {"type": "null", "const": null}]},
                    "ref_null": {"anyOf": [{"type": "string"}, {"type": "null", "$ref": "#/$defs/Nothing"}]},
                    "payload": {"$ref": "#/$defs/Base", "properties": {"hidden_target": {"type": "string"}}},
                    "payload_all_of": {"$ref": "#/$defs/Base", "allOf": [{"properties": {"hidden_target": {"type": "string"}}}]}
                }
            },
            "Str": {"type": "string"},
            "Nothing": {"type": "null"},
            "Base": {"type": "object", "properties": {"amount": {"type": "integer"}}}
        },
        "$ref": "#/$defs/Args",
        "properties": {}
    }"##;

    fn parse_args(raw: &[u8]) -> BTreeMap<String, DeclaredToolArgument> {
        let schema = tatarus_canon::parse(raw, &tatarus_canon::Limits::DEFAULT).unwrap();
        let Value::Object(obj) = &schema else {
            panic!("expected object");
        };
        let mut budget = 0usize;
        parse_object_properties("b", "t", obj, obj, 0, 0, true, &mut budget)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn schema_gen_mirrors_tatarus_schema_null_branches_types_and_empty_keywords() {
        let args = parse_args(PARITY_SCHEMA);
        // Same record as `tatarus_schema::to_cedar_type(&policy_type(..))`:
        // `{ "empty_props_ref": String, "legacy"?: Bool, "memo"?: String,
        //    "note"?: Long, "tags"?: Set<String>, "target": String }`.
        assert_eq!(
            render_record_fields(&args),
            "{ empty_props_ref: String, legacy?: Bool, memo?: String, note?: Long, tags?: Set<String>, target: String }"
        );
        // Annotated, `["null"]`, and no-op-keyword null branches all form the
        // nullable shape; nullable arguments are optional even when required.
        assert_eq!(
            args.get("memo"),
            Some(&DeclaredToolArgument {
                attr_type: CedarAttrType::String,
                required: false,
            })
        );
        assert_eq!(
            args.get("note").map(|d| &d.attr_type),
            Some(&CedarAttrType::Long)
        );
        assert_eq!(
            args.get("legacy").map(|d| &d.attr_type),
            Some(&CedarAttrType::Bool)
        );
        // `"properties": {}` neither blocks the root `$ref` nor a property `$ref`.
        assert_eq!(
            args.get("empty_props_ref"),
            Some(&DeclaredToolArgument {
                attr_type: CedarAttrType::String,
                required: true,
            })
        );
        // Adversarial: shapes `tatarus-schema` keeps opaque are never declared.
        for opaque in [
            "only_null",
            "union_enum",
            "union_items",
            "dirty_null",
            "ref_null",
            "payload",
            "payload_all_of",
        ] {
            assert!(!args.contains_key(opaque), "{opaque} must stay opaque");
        }

        let rendered = render_record_fields(&args);
        let schema_text = BASE_SCHEMA.replace("input: {},", &format!("input: {rendered},"));
        assert!(PolicySchema::parse(&schema_text).is_ok());
    }

    #[test]
    fn nullable_ref_chains_count_schema_nodes_separately_from_ref_hops() {
        use serde_json::json;

        // 16 references + 15 nullable wrappers + 1 scalar = 32 nodes,
        // exactly at both limits. One more wrapper changes only the node count.
        let mut defs = serde_json::Map::new();
        for n in 1..16 {
            defs.insert(
                format!("d{n}"),
                json!({"anyOf": [{"$ref": format!("#/$defs/d{}", n + 1)}, {"type": "null"}]}),
            );
        }
        defs.insert("d16".into(), json!({"type": "string"}));
        let schema = json!({
            "$defs": defs,
            "required": ["memo"],
            "properties": {
                "memo": {"$ref": "#/$defs/d1"},
                "too_long": {"anyOf": [{"$ref": "#/$defs/d1"}, {"type": "null"}]}
            }
        });
        let args = parse_args(&serde_json::to_vec(&schema).unwrap());
        assert_eq!(render_record_fields(&args), "{ memo?: String }");
    }

    #[test]
    fn malformed_empty_siblings_do_not_disappear_behind_a_reference() {
        for raw in [br#"{"properties":[]}"#.as_slice(), br#"{"allOf":{}}"#] {
            let Value::Object(obj) =
                tatarus_canon::parse(raw, &tatarus_canon::Limits::DEFAULT).unwrap()
            else {
                panic!("expected object");
            };
            assert!(declares_beside_reference(&obj));
        }
    }

    #[test]
    fn root_ref_is_not_followed_past_declaring_siblings() {
        // A non-empty sibling `properties` (or composition) keeps the root
        // from being read as its `$ref` target, exactly like `root_rules`.
        let args = parse_args(
            br##"{
                "$defs": {"Args": {"type": "object", "properties": {"from_ref": {"type": "string"}}}},
                "$ref": "#/$defs/Args",
                "properties": {"own": {"type": "integer"}}
            }"##,
        );
        assert_eq!(render_record_fields(&args), "{ own?: Long }");

        let composed = parse_args(
            br##"{
                "$defs": {"Args": {"type": "object", "properties": {"from_ref": {"type": "string"}}}},
                "$ref": "#/$defs/Args",
                "anyOf": [{"required": ["from_ref"]}]
            }"##,
        );
        assert!(composed.is_empty());

        let required = parse_args(
            br##"{
                "$defs": {"Args": {"type": "object", "properties": {"from_ref": {"type": "string"}}}},
                "$ref": "#/$defs/Args",
                "required": ["memo"]
            }"##,
        );
        assert!(required.is_empty());

        // Empty `properties` and `required` let the root `$ref` be followed.
        let followed = parse_args(
            br##"{
                "$defs": {"Args": {"type": "object", "properties": {"from_ref": {"type": "string"}}}},
                "$ref": "#/$defs/Args",
                "properties": {},
                "required": []
            }"##,
        );
        assert_eq!(render_record_fields(&followed), "{ from_ref?: String }");
    }

    #[test]
    fn declared_type_reads_type_sets_like_tatarus_schema() {
        let parse =
            |raw: &[u8]| tatarus_canon::parse(raw, &tatarus_canon::Limits::DEFAULT).unwrap();
        let kind = |value: &Value| {
            let Value::Object(obj) = value else {
                panic!("expected object");
            };
            match extract_type_and_nullable(obj) {
                DeclaredType::Absent => "absent".to_owned(),
                DeclaredType::Unreadable => "unreadable".to_owned(),
                DeclaredType::Kind(kind, nullable) => format!("{kind}/{nullable}"),
            }
        };
        assert_eq!(kind(&parse(br#"{}"#)), "absent");
        assert_eq!(kind(&parse(br#"{"type":"string"}"#)), "string/false");
        assert_eq!(
            kind(&parse(br#"{"type":["null","integer"]}"#)),
            "integer/true"
        );
        assert_eq!(kind(&parse(br#"{"type":["array"]}"#)), "array/false");
        for unreadable in [
            br#"{"type":"null"}"#.as_slice(),
            br#"{"type":["null"]}"#,
            br#"{"type":[]}"#,
            br#"{"type":["string","integer"]}"#,
            br#"{"type":["string","string"]}"#,
            br#"{"type":["string","bogus"]}"#,
            br#"{"type":"bogus"}"#,
            br#"{"type":7}"#,
        ] {
            assert_eq!(kind(&parse(unreadable)), "unreadable");
        }
        assert!(is_null_only_branch(&parse(
            br#"{"type":"null","description":"d"}"#
        )));
        assert!(is_null_only_branch(&parse(
            br#"{"type":["null"],"x-note":"n"}"#
        )));
        assert!(!is_null_only_branch(&parse(br#"{"type":["null","null"]}"#)));
        assert!(!is_null_only_branch(&parse(
            br#"{"type":"null","enum":[null]}"#
        )));
        assert!(!is_null_only_branch(&parse(
            br#"{"type":"null","required":["a"]}"#
        )));
        assert!(!is_null_only_branch(&parse(
            br#"{"type":"null","uniqueItems":true}"#
        )));
        assert!(!is_null_only_branch(&parse(
            br#"{"type":"null","properties":{"a":{}}}"#
        )));
    }
}
