//! Helpers shared by the integration tests.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::json;
use tatarus_canon::{Value, from_serde_json};
use tatarus_schema::{CompiledSchema, Limits, SchemaError, compile};

/// A canonical value from the `json!` macro. Numbers outside the interoperable
/// range are an error in the test, as they are for the gateway.
pub fn val(json: serde_json::Value) -> Value {
    from_serde_json(&json).unwrap()
}

/// Compiles with the default limits.
pub fn compiled(schema: serde_json::Value) -> CompiledSchema {
    compile(&val(schema), &Limits::DEFAULT).unwrap()
}

/// The error of compiling with the default limits.
pub fn refused(schema: serde_json::Value) -> SchemaError {
    compile(&val(schema), &Limits::DEFAULT).unwrap_err()
}

/// Whether the instance passes the schema.
pub fn accepts(schema: &CompiledSchema, instance: serde_json::Value) -> bool {
    tatarus_schema::validate(schema, &val(instance)).is_ok()
}

/// `(pointer, keyword)` of each violation, for an instance that fails.
pub fn violations(
    schema: &CompiledSchema,
    instance: serde_json::Value,
) -> Vec<(String, &'static str)> {
    let error = tatarus_schema::validate(schema, &val(instance)).unwrap_err();
    error
        .iter()
        .map(|v| (v.pointer.clone(), v.keyword.as_str()))
        .collect()
}

/// A schema that nests `levels` objects deep through `properties`.
pub fn nested_properties(levels: usize) -> serde_json::Value {
    let mut schema = json!({"type": "string"});
    for _ in 0..levels {
        schema = json!({"properties": {"a": schema}});
    }
    schema
}
