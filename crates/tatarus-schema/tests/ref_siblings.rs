//! A `$ref` beside keywords that declare more property names (CA-H9,
//! `CCA-031`).
//!
//! In Draft 2020-12 a `$ref` applies beside its siblings. A property whose
//! subschema is `{"$ref": ..., "properties": {...}}` accepts members that the
//! target does not list. Reading the property as its target would project
//! those members away without listing them, so the property is opaque.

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

mod common;

use common::{accepts, compiled, val};
use serde_json::{Value as Json, json};
use tatarus_schema::{
    CompiledSchema, OpaqueReason, PolicyType, policy_type, project, to_cedar_type,
};

fn opaque(schema: &CompiledSchema) -> Vec<(&str, OpaqueReason)> {
    schema
        .opaque_properties()
        .iter()
        .map(|p| (p.pointer.as_str(), p.reason))
        .collect()
}

fn projected(schema: &CompiledSchema, arguments: Json) -> Json {
    project(schema, &val(arguments)).unwrap().into_json()
}

fn with_payload(payload: Json) -> CompiledSchema {
    compiled(json!({
        "$defs": {
            "Base": {
                "type": "object",
                "properties": {"amount": {"type": "integer"}}
            }
        },
        "type": "object",
        "properties": {
            "payload": payload,
            "note": {"type": "string"}
        }
    }))
}

#[test]
fn sibling_properties_beside_ref_make_the_property_opaque() {
    let schema = with_payload(json!({
        "$ref": "#/$defs/Base",
        "properties": {"hidden_target": {"type": "string"}}
    }));

    // Validation applies the sibling: `hidden_target` is checked.
    assert!(accepts(
        &schema,
        json!({"payload": {"amount": 1, "hidden_target": "acct-9"}})
    ));
    assert!(!accepts(
        &schema,
        json!({"payload": {"amount": 1, "hidden_target": 7}})
    ));

    // Policy cannot read `payload`, and the reviewer is told so.
    assert_eq!(
        opaque(&schema),
        vec![("/payload", OpaqueReason::UnreadableType)]
    );
    assert_eq!(
        policy_type(&schema),
        PolicyType::Record(vec![("note".to_owned(), PolicyType::String, false)])
    );
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "note"?: String }"#
    );
    assert_eq!(
        projected(
            &schema,
            json!({"payload": {"amount": 1, "hidden_target": "acct-9"}, "note": "n"})
        ),
        json!({"note": "n"})
    );
}

#[test]
fn composition_beside_ref_makes_the_property_opaque() {
    for keyword in ["allOf", "anyOf", "oneOf"] {
        let schema = with_payload(json!({
            "$ref": "#/$defs/Base",
            keyword: [{"properties": {"hidden_target": {"type": "string"}}}]
        }));
        assert_eq!(
            opaque(&schema),
            vec![("/payload", OpaqueReason::UnreadableType)],
            "{keyword}"
        );
    }
}

#[test]
fn a_definition_with_sibling_properties_reached_through_a_ref_chain_is_opaque() {
    let schema = compiled(json!({
        "$defs": {
            "Base": {"type": "object", "properties": {"amount": {"type": "integer"}}},
            "Extended": {
                "$ref": "#/$defs/Base",
                "properties": {"hidden_target": {"type": "string"}}
            }
        },
        "type": "object",
        "properties": {"payload": {"$ref": "#/$defs/Extended"}}
    }));
    assert_eq!(
        opaque(&schema),
        vec![("/payload", OpaqueReason::UnreadableType)]
    );
    assert_eq!(policy_type(&schema), PolicyType::Record(Vec::new()));
}

#[test]
fn a_nullable_ref_with_sibling_properties_is_opaque() {
    let schema = with_payload(json!({
        "anyOf": [
            {"$ref": "#/$defs/Base", "properties": {"hidden_target": {"type": "string"}}},
            {"type": "null"}
        ]
    }));
    assert_eq!(
        opaque(&schema),
        vec![("/payload", OpaqueReason::UnreadableType)]
    );
}

#[test]
fn a_plain_ref_or_one_with_only_narrowing_siblings_stays_readable() {
    // No sibling at all: read as the target.
    let plain = with_payload(json!({"$ref": "#/$defs/Base"}));
    assert!(plain.opaque_properties().is_empty());
    assert_eq!(
        to_cedar_type(&policy_type(&plain)),
        r#"{ "note"?: String, "payload"?: { "amount"?: Long } }"#
    );

    // Siblings that only narrow the target's values declare no member.
    let narrowed = compiled(json!({
        "$defs": {"Id": {"type": "string"}},
        "type": "object",
        "properties": {"id": {"$ref": "#/$defs/Id", "maxLength": 8, "minLength": 1}}
    }));
    assert!(narrowed.opaque_properties().is_empty());
    assert_eq!(
        to_cedar_type(&policy_type(&narrowed)),
        r#"{ "id"?: String }"#
    );
    assert_eq!(
        projected(&narrowed, json!({"id": "a1"})),
        json!({"id": "a1"})
    );

    // The nullable form of a plain `$ref` stays readable.
    let nullable = with_payload(json!({"anyOf": [{"$ref": "#/$defs/Base"}, {"type": "null"}]}));
    assert!(nullable.opaque_properties().is_empty());
}

#[test]
fn a_typed_object_beside_ref_still_lists_the_targets_properties() {
    // With `"type": "object"` the property's own `properties` are read and
    // the target's are listed as opaque, as for the root.
    let schema = with_payload(json!({
        "type": "object",
        "$ref": "#/$defs/Base",
        "properties": {"visible": {"type": "string"}}
    }));
    assert_eq!(
        opaque(&schema),
        vec![("/payload/amount", OpaqueReason::UnreadableType)]
    );
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "note"?: String, "payload"?: { "visible"?: String } }"#
    );
}

#[test]
fn root_ref_reports_required_names_even_when_the_target_has_no_properties() {
    let schema = compiled(json!({
        "$defs": {"Base": {"type": "object"}},
        "$ref": "#/$defs/Base",
        "required": ["memo"]
    }));
    assert!(!accepts(&schema, json!({})));
    assert!(accepts(&schema, json!({"memo": "ok"})));
    assert_eq!(policy_type(&schema), PolicyType::Record(Vec::new()));
    assert_eq!(
        opaque(&schema),
        vec![("/memo", OpaqueReason::UnreadableType)]
    );
}

#[test]
fn root_ref_reports_each_hidden_name_once_and_keeps_local_fields_readable() {
    let schema = compiled(json!({
        "$defs": {"Base": {"type": "object", "properties": {"memo": {"type": "string"}}}},
        "$ref": "#/$defs/Base",
        "properties": {"amount": {"type": "integer"}},
        "required": ["memo", "amount"]
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "amount": Long }"#
    );
    assert_eq!(
        opaque(&schema),
        vec![("/memo", OpaqueReason::UnreadableType)]
    );
}

#[test]
fn sibling_required_beside_ref_or_nullable_any_of_marks_property_opaque() {
    let ref_required = with_payload(json!({
        "$ref": "#/$defs/Base",
        "required": ["hidden_target"]
    }));
    assert_eq!(
        opaque(&ref_required),
        vec![("/payload", OpaqueReason::UnreadableType)]
    );
    assert_eq!(
        to_cedar_type(&policy_type(&ref_required)),
        r#"{ "note"?: String }"#
    );

    let nullable_required = with_payload(json!({
        "anyOf": [
            {"type": "object", "properties": {"amount": {"type": "integer"}}},
            {"type": "null"}
        ],
        "required": ["hidden_target"]
    }));
    assert_eq!(
        opaque(&nullable_required),
        vec![("/payload", OpaqueReason::UnreadableType)]
    );
    assert_eq!(
        to_cedar_type(&policy_type(&nullable_required)),
        r#"{ "note"?: String }"#
    );

    // An empty `required: []` declares no additional member, so `$ref` stays readable.
    let empty_required = with_payload(json!({
        "$ref": "#/$defs/Base",
        "required": []
    }));
    assert!(empty_required.opaque_properties().is_empty());
}
