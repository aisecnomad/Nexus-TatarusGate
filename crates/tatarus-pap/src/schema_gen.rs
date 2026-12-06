//! Cedar policy schema generation from approved tool `inputSchema`s (`POL-021`, `POL-130`).
//!
//! Each approved tool's JSON Schema is compiled through `tatarus-schema` and
//! projected to its readable [`PolicyType`]. All tools' argument attributes are
//! merged conservatively into the `CallContext.input` and `CallContext.arg_zones`
//! records of [`BASE_SCHEMA`], keeping every fixed attribute (including
//! `record_in_task_scope: Bool` per `POL-130`) intact, and then strictly parsed
//! by [`PolicySchema::parse`].

use std::collections::{BTreeMap, BTreeSet};

use tatarus_canon::Value as CanonValue;
use tatarus_core::{BackendName, Sha256Digest, ToolName};
use tatarus_crypto::sha256;
use tatarus_policy::{BASE_SCHEMA, PolicySchema, SchemaError as PolicySchemaError};
use tatarus_schema::{
    Limits, OpaqueProperty, PolicyType, SchemaError as JsonSchemaError, compile, policy_type,
    to_cedar_type,
};
use thiserror::Error;

/// An approved tool definition's `inputSchema` fed to [`generate_policy_schema`].
#[derive(Debug, Clone)]
pub struct ToolSchemaSpec {
    /// Backend name owning the tool.
    pub backend: BackendName,
    /// Approved tool name.
    pub tool: ToolName,
    /// Approved JSON Schema (`inputSchema`) in canonical JSON form.
    pub input_schema: CanonValue,
}

/// An opaque property reported alongside the backend and tool that declared it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToolOpaqueProperty {
    /// Backend owning the tool.
    pub backend: BackendName,
    /// Tool declaring the property.
    pub tool: ToolName,
    /// The opaque property details from `tatarus-schema`.
    pub property: OpaqueProperty,
}

/// Error returned when generating a Cedar [`PolicySchema`] from approved tool schemas.
#[derive(Debug, Error)]
pub enum SchemaGenError {
    /// One tool's JSON Schema failed strict subset compilation.
    #[error("tool `{backend}/{tool}` inputSchema failed compilation: {source}")]
    ToolSchemaInvalid {
        /// Backend owning the tool.
        backend: BackendName,
        /// Tool whose schema failed.
        tool: ToolName,
        /// Underlying `tatarus-schema` error.
        #[source]
        source: JsonSchemaError,
    },
    /// Two approved tools declared the same top-level argument name with
    /// incompatible Cedar types. Failing closed prevents a policy from reading
    /// an attribute under an inconsistent type.
    #[error(
        "conflicting Cedar type for argument `{attribute}` between tools (`{existing}` vs `{incoming}`)"
    )]
    ConflictingAttributeType {
        /// Conflicting top-level argument name.
        attribute: String,
        /// Cedar type already recorded.
        existing: String,
        /// Incompatible Cedar type seen on a later tool.
        incoming: String,
    },
    /// The generated Cedar schema text failed [`PolicySchema::parse`].
    #[error("generated Cedar policy schema failed strict validation: {0}")]
    GeneratedSchemaRejected(#[from] PolicySchemaError),
}

/// A Cedar [`PolicySchema`] generated from approved tool definitions (`POL-021`).
#[derive(Debug, Clone)]
pub struct GeneratedSchema {
    /// The strictly validated Cedar policy schema.
    pub schema: PolicySchema,
    /// The exact Cedar schema source text.
    pub schema_text: String,
    /// SHA-256 digest of `schema_text` (binds signed policy bundles to the schema).
    pub digest: Sha256Digest,
    /// Every argument name included in `context.input` and `context.arg_zones`.
    pub input_attributes: BTreeSet<String>,
    /// Properties excluded as opaque, surfaced for reviewer inspection.
    pub opaque_properties: Vec<ToolOpaqueProperty>,
}

/// Generates a strict Cedar [`PolicySchema`] from a list of approved tools
/// (`POL-021`, `POL-130`).
///
/// Because every tool shares `CallContext.input` in Cedar, every generated
/// argument attribute is marked optional (`?`) in the merged record so a call
/// to tool A does not need to carry tool B's arguments, and every restricting
/// policy must guard optional reads with `has` (`POL-026`).
///
/// # Errors
/// Returns [`SchemaGenError`] if any tool schema is outside the strict subset,
/// if two tools declare the same argument name with incompatible Cedar types,
/// or if the resulting Cedar schema fails [`PolicySchema::parse`].
pub fn generate_policy_schema(tools: &[ToolSchemaSpec]) -> Result<GeneratedSchema, SchemaGenError> {
    let limits = Limits::default();
    let mut merged: BTreeMap<String, PolicyType> = BTreeMap::new();
    let mut opaque_properties = Vec::new();

    for spec in tools {
        let compiled = compile(&spec.input_schema, &limits).map_err(|source| {
            SchemaGenError::ToolSchemaInvalid {
                backend: spec.backend.clone(),
                tool: spec.tool.clone(),
                source,
            }
        })?;

        for op in compiled.opaque_properties() {
            opaque_properties.push(ToolOpaqueProperty {
                backend: spec.backend.clone(),
                tool: spec.tool.clone(),
                property: op.clone(),
            });
        }

        if let PolicyType::Record(fields) = policy_type(&compiled) {
            for (name, ty, _required) in fields {
                if let Some(existing) = merged.get(&name) {
                    if existing != &ty {
                        return Err(SchemaGenError::ConflictingAttributeType {
                            attribute: name,
                            existing: to_cedar_type(existing),
                            incoming: to_cedar_type(&ty),
                        });
                    }
                } else {
                    merged.insert(name, ty);
                }
            }
        }
    }

    let input_attributes: BTreeSet<String> = merged.keys().cloned().collect();

    // Every top-level argument in the merged schema is optional (`false`) so
    // calls to different tools do not require each other's arguments.
    let input_record = PolicyType::Record(
        merged
            .into_iter()
            .map(|(name, ty)| (name, ty, false))
            .collect(),
    );
    let arg_zones_record = PolicyType::Record(
        input_attributes
            .iter()
            .map(|name| (name.clone(), PolicyType::Long, false))
            .collect(),
    );

    let input_cedar = to_cedar_type(&input_record);
    let arg_zones_cedar = to_cedar_type(&arg_zones_record);

    // Substitute only the empty `input: {}` and `arg_zones: {}` placeholders in
    // `BASE_SCHEMA`, guaranteeing every fixed attribute (including
    // `record_in_task_scope: Bool`) remains identical to `tatarus-policy`.
    let schema_text = BASE_SCHEMA
        .replacen("    input: {},", &format!("    input: {input_cedar},"), 1)
        .replacen(
            "    arg_zones: {},",
            &format!("    arg_zones: {arg_zones_cedar},"),
            1,
        );

    let schema = PolicySchema::parse(&schema_text)?;
    let digest = sha256(schema_text.as_bytes());

    Ok(GeneratedSchema {
        schema,
        schema_text,
        digest,
        input_attributes,
        opaque_properties,
    })
}

/// Computes the canonical SHA-256 digest of a Cedar schema source string.
#[must_use]
pub fn schema_digest(schema_text: &str) -> Sha256Digest {
    sha256(schema_text.as_bytes())
}

#[cfg(test)]
mod tests {
    use tatarus_canon::{Limits as CanonLimits, parse};

    use super::*;

    #[test]
    fn generates_schema_from_approved_tools_and_preserves_record_in_task_scope() {
        let refund_schema = parse(
            br#"{
                "type": "object",
                "properties": {
                    "amount_usd": { "type": "number" },
                    "order_id": { "type": "string" }
                },
                "required": ["amount_usd", "order_id"],
                "additionalProperties": false
            }"#,
            &CanonLimits::default(),
        )
        .unwrap();

        let tools = vec![ToolSchemaSpec {
            backend: BackendName::parse("payments").unwrap(),
            tool: ToolName::parse("issue_refund").unwrap(),
            input_schema: refund_schema,
        }];

        let generated = generate_policy_schema(&tools).unwrap();
        assert!(generated.input_attributes.contains("amount_usd"));
        assert!(generated.input_attributes.contains("order_id"));
        assert!(generated.schema_text.contains("record_in_task_scope: Bool"));
        assert!(generated.schema_text.contains("\"amount_usd\"?: decimal"));
        assert!(generated.schema_text.contains("\"order_id\"?: String"));
    }

    #[test]
    fn rejects_conflicting_attribute_types_across_tools() {
        let s1 = parse(
            br#"{"type":"object","properties":{"id":{"type":"string"}},"additionalProperties":false}"#,
            &CanonLimits::default(),
        )
        .unwrap();
        let s2 = parse(
            br#"{"type":"object","properties":{"id":{"type":"integer"}},"additionalProperties":false}"#,
            &CanonLimits::default(),
        )
        .unwrap();

        let err = generate_policy_schema(&[
            ToolSchemaSpec {
                backend: BackendName::parse("svc-a").unwrap(),
                tool: ToolName::parse("get").unwrap(),
                input_schema: s1,
            },
            ToolSchemaSpec {
                backend: BackendName::parse("svc-b").unwrap(),
                tool: ToolName::parse("get").unwrap(),
                input_schema: s2,
            },
        ])
        .unwrap_err();
        assert!(matches!(
            err,
            SchemaGenError::ConflictingAttributeType { .. }
        ));
    }
}
