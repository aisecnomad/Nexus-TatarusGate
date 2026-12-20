//! The record `tatarus-schema` projects for the CA-H6 parity fixture.
//!
//! `tatarus-pap` generates the Cedar schema that a policy bundle is validated
//! against from the same tool `inputSchema`, and the request context that
//! Cedar checks strictly is the projection pinned here. When the two
//! disagree, every call that supplies the argument is denied (an attribute
//! PAP left out) or a published rule reads an attribute that is never
//! supplied. `PARITY_SCHEMA` is kept byte-for-byte identical to the fixture in
//! `crates/tatarus-pap/src/schema_gen.rs`, whose test pins the same record.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use serde_json::json;
use tatarus_canon::{Limits as CanonLimits, from_serde_json};
use tatarus_schema::{Limits, SchemaError, compile, policy_type, to_cedar_type};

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

#[test]
fn the_pap_parity_fixture_projects_the_record_pap_declares() {
    let schema = tatarus_canon::parse(PARITY_SCHEMA, &CanonLimits::DEFAULT).unwrap();
    let compiled = compile(&schema, &Limits::DEFAULT).unwrap();
    assert_eq!(
        to_cedar_type(&policy_type(&compiled)),
        r#"{ "empty_props_ref": String, "legacy"?: Bool, "memo"?: String, "note"?: Long, "tags"?: Set<String>, "target": String }"#
    );
    let mut opaque: Vec<&str> = compiled
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    opaque.sort_unstable();
    assert_eq!(
        opaque,
        vec![
            "/dirty_null",
            "/only_null",
            "/payload",
            "/payload_all_of",
            "/ref_null",
            "/union_enum",
            "/union_items",
        ]
    );
}

#[test]
fn nullable_ref_chains_count_schema_nodes_separately_from_ref_hops() {
    // Match the PAP boundary test: 16 references + 15 nullable wrappers + 1 scalar.
    let mut defs = serde_json::Map::new();
    for n in 1..16 {
        defs.insert(
            format!("d{n}"),
            json!({"anyOf": [{"$ref": format!("#/$defs/d{}", n + 1)}, {"type": "null"}]}),
        );
    }
    defs.insert("d16".into(), json!({"type": "string"}));
    let mut schema = json!({
        "$defs": defs,
        "required": ["memo"],
        "properties": {"memo": {"$ref": "#/$defs/d1"}}
    });
    let compiled = compile(&from_serde_json(&schema).unwrap(), &Limits::DEFAULT).unwrap();
    assert_eq!(
        to_cedar_type(&policy_type(&compiled)),
        r#"{ "memo"?: String }"#
    );

    schema["properties"]["too_long"] = json!({"anyOf": [{"$ref": "#/$defs/d1"}, {"type": "null"}]});
    assert!(matches!(
        compile(&from_serde_json(&schema).unwrap(), &Limits::DEFAULT),
        Err(SchemaError::ChainTooDeep { max: 32, .. })
    ));
}
