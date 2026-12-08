//! The typed record that policy reads: its type, its Cedar spelling, and the
//! projection of arguments into it.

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

use common::{compiled, val};
use serde_json::{Value as Json, json};
use tatarus_canon::DecimalError;
use tatarus_core::Reason;
use tatarus_schema::{
    CompiledSchema, OpaqueReason, PolicyType, ProjectionError, policy_type, project, to_cedar_type,
};

fn projected(schema: &CompiledSchema, arguments: Json) -> Json {
    project(schema, &val(arguments)).unwrap().into_json()
}

fn projection_error(schema: &CompiledSchema, arguments: Json) -> ProjectionError {
    project(schema, &val(arguments)).unwrap_err()
}

fn payments() -> CompiledSchema {
    compiled(json!({
        "type": "object",
        "properties": {
            "account_id": {"type": "string", "minLength": 1},
            "amount_usd": {"type": "number", "minimum": 0},
            "tags": {"type": "array", "items": {"type": "string"}},
            "urgent": {"type": "boolean"},
            "count": {"type": "integer"},
            "mode": {"enum": ["fast", "slow"]}
        },
        "required": ["account_id", "mode"]
    }))
}

fn decimal(text: &str) -> Json {
    json!({"__extn": {"fn": "decimal", "arg": text}})
}

// ---- The type -----------------------------------------------------------------

#[test]
fn the_cedar_type_marks_required_and_optional_attributes_of_each_type() {
    let schema = payments();
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "account_id": String, "amount_usd"?: decimal, "count"?: Long, "mode": String, "tags"?: Set<String>, "urgent"?: Bool }"#
    );
    assert!(schema.opaque_properties().is_empty());
}

#[test]
fn the_policy_type_is_a_record_with_name_type_and_required() {
    let schema = compiled(json!({
        "properties": {"a": {"type": "string"}, "b": {"type": "integer"}},
        "required": ["b"]
    }));
    assert_eq!(
        policy_type(&schema),
        PolicyType::Record(vec![
            ("a".to_owned(), PolicyType::String, false),
            ("b".to_owned(), PolicyType::Long, true),
        ])
    );
}

#[test]
fn a_schema_without_readable_properties_has_the_empty_record_type() {
    for schema in [
        json!(true),
        json!({"type": "object"}),
        json!({"properties": {}}),
    ] {
        let schema = compiled(schema);
        assert_eq!(policy_type(&schema), PolicyType::Record(Vec::new()));
        assert_eq!(to_cedar_type(&policy_type(&schema)), "{}");
    }
}

#[test]
fn every_scalar_form_is_readable() {
    let schema = compiled(json!({
        "properties": {
            "s": {"type": "string"},
            "s_enum": {"enum": ["a", "b"]},
            "s_typed_enum": {"type": "string", "enum": ["a"]},
            "b": {"type": "boolean"},
            "i": {"type": "integer"},
            "n": {"type": "number"},
            "set_s": {"type": "array", "items": {"type": "string"}},
            "set_i": {"type": "array", "items": {"type": "integer"}},
            "set_b": {"type": "array", "items": {"type": "boolean"}},
            "set_n": {"type": "array", "items": {"type": "number"}},
            "set_e": {"type": "array", "items": {"enum": ["x", "y"]}}
        }
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "b"?: Bool, "i"?: Long, "n"?: decimal, "s"?: String, "s_enum"?: String, "s_typed_enum"?: String, "set_b"?: Set<Bool>, "set_e"?: Set<String>, "set_i"?: Set<Long>, "set_n"?: Set<decimal>, "set_s"?: Set<String> }"#
    );
    assert!(schema.opaque_properties().is_empty());
}

#[test]
fn a_local_ref_is_followed_to_find_the_type() {
    let schema = compiled(json!({
        "$defs": {
            "money": {"type": "number", "minimum": 0},
            "again": {"$ref": "#/$defs/money"},
            "ids": {"type": "array", "items": {"$ref": "#/$defs/id"}},
            "id": {"type": "string"}
        },
        "properties": {
            "a": {"$ref": "#/$defs/money"},
            "b": {"$ref": "#/$defs/again"},
            "c": {"$ref": "#/$defs/ids"}
        }
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "a"?: decimal, "b"?: decimal, "c"?: Set<String> }"#
    );
}

#[test]
fn a_root_that_is_only_a_ref_reads_the_properties_it_points_to() {
    let schema = compiled(json!({
        "$defs": {"args": {"type": "object", "properties": {"x": {"type": "integer"}}, "required": ["x"]}},
        "$ref": "#/$defs/args"
    }));
    assert_eq!(to_cedar_type(&policy_type(&schema)), r#"{ "x": Long }"#);
    assert_eq!(projected(&schema, json!({"x": 4})), json!({"x": 4}));
}

#[test]
fn the_nullable_forms_are_peeled_and_make_the_attribute_optional() {
    let schema = compiled(json!({
        "properties": {
            "a": {"anyOf": [{"type": "string"}, {"type": "null"}]},
            "b": {"anyOf": [{"type": "null"}, {"type": "integer"}]},
            "c": {"type": ["number", "null"]},
            "d": {"type": ["null", "boolean"]},
            "e": {"anyOf": [{"$ref": "#/$defs/id"}, {"type": "null"}]},
            "f": {"type": ["array", "null"], "items": {"type": "string"}}
        },
        "$defs": {"id": {"type": "string"}},
        // Required, and still optional: a null is absent.
        "required": ["a", "b", "c", "d", "e", "f"]
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "a"?: String, "b"?: Long, "c"?: decimal, "d"?: Bool, "e"?: String, "f"?: Set<String> }"#
    );
    assert!(schema.opaque_properties().is_empty());
}

#[test]
fn nested_objects_are_records_up_to_three_deep() {
    let schema = compiled(json!({
        "properties": {
            "a": {"type": "object", "required": ["b"], "properties": {
                "b": {"type": "object", "properties": {
                    "c": {"type": "object", "properties": {
                        "d": {"type": "object", "properties": {"e": {"type": "string"}}},
                        "leaf": {"type": "string"}
                    }}
                }}
            }}
        }
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "a"?: { "b": { "c"?: { "leaf"?: String } } } }"#
    );
    let opaque: Vec<_> = schema
        .opaque_properties()
        .iter()
        .map(|p| (p.pointer.as_str(), p.reason))
        .collect();
    assert_eq!(opaque, vec![("/a/b/c/d", OpaqueReason::TooDeep)]);
}

#[test]
fn a_nullable_form_with_a_third_branch_is_not_a_nullable_form() {
    // `anyOf [T, null, U]` accepts a `U` as well, so no single type is proved.
    let schema = compiled(json!({
        "properties": {
            "three": {"anyOf": [{"type": "string"}, {"type": "null"}, {"type": "integer"}]},
            "one": {"anyOf": [{"type": "string"}]},
            "plain": {"anyOf": [{"type": "string"}, {"type": "null"}]}
        }
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "plain"?: String }"#
    );
    let opaque: Vec<_> = schema
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert_eq!(opaque, vec!["/one", "/three"]);
    assert_eq!(
        projected(&schema, json!({"three": 5, "one": "x", "plain": "y"})),
        json!({"plain": "y"})
    );
}

#[test]
fn a_root_with_its_own_properties_does_not_read_the_properties_of_its_ref() {
    // Both readings are safe, because a property that is not in the record is
    // one that policy cannot see. The reading is pinned so that a change in it
    // is a decision and not an accident.
    let schema = compiled(json!({
        "$defs": {"args": {"type": "object", "properties": {"x": {"type": "integer"}}}},
        "$ref": "#/$defs/args",
        "properties": {"y": {"type": "string"}}
    }));
    assert_eq!(to_cedar_type(&policy_type(&schema)), r#"{ "y"?: String }"#);
    assert_eq!(
        projected(&schema, json!({"x": 1, "y": "a"})),
        json!({"y": "a"})
    );
}

#[test]
fn an_object_with_nothing_readable_is_opaque_as_a_whole() {
    let schema = compiled(json!({
        "properties": {
            "meta": {"type": "object", "properties": {"x": {"type": ["string", "integer"]}, "y": {}}},
            "bare": {"type": "object"},
            "ok": {"type": "string"}
        }
    }));
    assert_eq!(to_cedar_type(&policy_type(&schema)), r#"{ "ok"?: String }"#);
    let opaque: Vec<_> = schema
        .opaque_properties()
        .iter()
        .map(|p| (p.pointer.as_str(), p.reason))
        .collect();
    assert_eq!(
        opaque,
        vec![
            ("/bare", OpaqueReason::NothingReadable),
            ("/meta", OpaqueReason::NothingReadable)
        ]
    );
}

#[test]
fn what_the_schema_does_not_prove_is_opaque_and_listed() {
    let schema = compiled(json!({
        "properties": {
            "union": {"type": ["string", "integer"]},
            "untyped": {},
            "any_of": {"anyOf": [{"type": "string"}, {"type": "integer"}]},
            "one_of": {"oneOf": [{"type": "string"}]},
            "all_of": {"allOf": [{"type": "string"}]},
            "only_null": {"type": "null"},
            "not_strings": {"enum": ["a", 1]},
            "constant": {"const": "x"},
            "array_of_arrays": {"type": "array", "items": {"type": "array", "items": {"type": "string"}}},
            "array_of_objects": {"type": "array", "items": {"type": "object", "properties": {"a": {"type": "string"}}}},
            "array_any": {"type": "array"},
            "array_nullable_items": {"type": "array", "items": {"type": ["string", "null"]}},
            "array_union_items": {"type": "array", "items": {"type": ["string", "integer"]}},
            "number_or_integer": {"type": ["number", "integer"]},
            "boolean_schema": true,
            "ok": {"type": "string"}
        }
    }));
    assert_eq!(to_cedar_type(&policy_type(&schema)), r#"{ "ok"?: String }"#);
    assert_eq!(schema.opaque_properties().len(), 15);
    assert!(
        schema
            .opaque_properties()
            .iter()
            .all(|p| p.reason == OpaqueReason::UnreadableType)
    );
    let pointers: Vec<&str> = schema
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert!(pointers.contains(&"/union"));
    assert!(pointers.contains(&"/array_nullable_items"));
}

#[test]
fn an_array_with_prefix_items_is_not_a_set_of_one_type() {
    // The first element is an integer, so `Set<String>` would be a false
    // promise.
    let schema = compiled(json!({
        "properties": {
            "mixed": {"type": "array", "prefixItems": [{"type": "integer"}], "items": {"type": "string"}}
        }
    }));
    assert_eq!(to_cedar_type(&policy_type(&schema)), "{}");
    assert_eq!(schema.opaque_properties().len(), 1);
}

#[test]
fn a_name_that_cedar_cannot_read_is_opaque() {
    let schema = compiled(json!({
        "properties": {
            "if": {"type": "string"},
            "has": {"type": "string"},
            "context": {"type": "string"},
            "true": {"type": "string"},
            "__extn": {"type": "string"},
            "__entity": {"type": "string"},
            "a-b": {"type": "string"},
            "a b": {"type": "string"},
            "1a": {"type": "string"},
            "é": {"type": "string"},
            "": {"type": "string"},
            "_ok": {"type": "string"},
            "ok1": {"type": "string"},
            "Ok_2": {"type": "string"}
        }
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "Ok_2"?: String, "_ok"?: String, "ok1"?: String }"#
    );
    let reasons: std::collections::BTreeMap<&str, OpaqueReason> = schema
        .opaque_properties()
        .iter()
        .map(|p| (p.pointer.as_str(), p.reason))
        .collect();
    assert_eq!(reasons["/if"], OpaqueReason::ReservedName);
    assert_eq!(reasons["/has"], OpaqueReason::ReservedName);
    assert_eq!(reasons["/context"], OpaqueReason::ReservedName);
    assert_eq!(reasons["/true"], OpaqueReason::ReservedName);
    assert_eq!(reasons["/__extn"], OpaqueReason::ReservedName);
    assert_eq!(reasons["/__entity"], OpaqueReason::ReservedName);
    assert_eq!(reasons["/a-b"], OpaqueReason::NotAnIdentifier);
    assert_eq!(reasons["/a b"], OpaqueReason::NotAnIdentifier);
    assert_eq!(reasons["/1a"], OpaqueReason::NotAnIdentifier);
    // Pointers in lint output are escaped, so that a name cannot forge a line.
    assert_eq!(reasons["/\\u{e9}"], OpaqueReason::NotAnIdentifier);
    assert_eq!(reasons["/"], OpaqueReason::NotAnIdentifier);
    assert_eq!(reasons.len(), 11);
}

#[test]
fn a_property_named_if_is_opaque_and_absent_from_the_projection() {
    let schema = compiled(json!({
        "properties": {"if": {"type": "string"}, "then_x": {"type": "string"}}
    }));
    assert_eq!(
        to_cedar_type(&policy_type(&schema)),
        r#"{ "then_x"?: String }"#
    );
    assert_eq!(
        projected(&schema, json!({"if": "secret", "then_x": "y"})),
        json!({"then_x": "y"})
    );
}

#[test]
fn a_member_that_would_be_a_cedar_escape_never_reaches_the_record() {
    // `{"__extn": {...}}` in a context is read by Cedar as an extension value.
    let schema = compiled(json!({
        "properties": {
            "__extn": {"type": "object", "properties": {"fn": {"type": "string"}, "arg": {"type": "string"}}},
            "nested": {"type": "object", "properties": {
                "__entity": {"type": "object", "properties": {"type": {"type": "string"}, "id": {"type": "string"}}},
                "ok": {"type": "string"}
            }}
        }
    }));
    let out = projected(
        &schema,
        json!({
            "__extn": {"fn": "decimal", "arg": "1.0"},
            "nested": {"__entity": {"type": "User", "id": "root"}, "ok": "x"}
        }),
    );
    assert_eq!(out, json!({"nested": {"ok": "x"}}));
}

// ---- The projection ------------------------------------------------------------------

#[test]
fn a_decimal_is_written_in_the_form_cedar_reads_with_four_places() {
    let schema = payments();
    let out = projected(
        &schema,
        json!({"account_id": "a", "mode": "fast", "amount_usd": 500.50}),
    );
    assert_eq!(out["amount_usd"], decimal("500.5000"));
    // Compared as values, not as text: member order in a serialised object depends on whether
    // another crate in the build turns on serde_json's `preserve_order` (Cedar does), and Cedar
    // does not read it. The shape and the four-place decimal text are what must hold.
    assert_eq!(
        out,
        json!({
            "account_id": "a",
            "amount_usd": {"__extn": {"fn": "decimal", "arg": "500.5000"}},
            "mode": "fast"
        })
    );
    let numbers = compiled(json!({"properties": {"v": {"type": "number"}}}));
    for (number, text) in [
        (json!(0), "0.0000"),
        (json!(500), "500.0000"),
        (json!(0.1), "0.1000"),
        (json!(-12.34), "-12.3400"),
        (json!(-0.0001), "-0.0001"),
        (json!(0.0001), "0.0001"),
        (json!(1234.5678), "1234.5678"),
        (json!(922337203685477.0), "922337203685477.0000"),
    ] {
        assert_eq!(
            projected(&numbers, json!({"v": number.clone()}))["v"],
            decimal(text),
            "{number}"
        );
    }
}

#[test]
fn a_number_that_is_not_an_exact_four_place_decimal_is_an_error_and_never_rounded() {
    let schema = payments();
    let arguments = |amount: Json| json!({"account_id": "a", "mode": "fast", "amount_usd": amount});
    for (amount, expected) in [
        (json!(0.12345), DecimalError::TooManyFractionalDigits),
        (json!(1e-7), DecimalError::TooManyFractionalDigits),
        (
            json!(0.30000000000000004),
            DecimalError::TooManySignificantDigits,
        ),
        (json!(1e300), DecimalError::OutOfRange),
    ] {
        let error = projection_error(&schema, arguments(amount.clone()));
        assert!(
            matches!(&error, ProjectionError::Decimal { pointer, source } if pointer == "/amount_usd" && *source == expected),
            "{amount}: {error:?}"
        );
        assert_eq!(error.reason(), Reason::InvalidArguments);
    }
}

#[test]
fn an_integer_beyond_what_policy_reads_exactly_is_an_error() {
    let schema = payments();
    let arguments = |count: Json| json!({"account_id": "a", "mode": "fast", "count": count});
    // 1e300 is an integer to the schema (a zero fractional part) and cannot be
    // a `Long`.
    for count in [
        json!(1e300),
        json!(-1e300),
        json!(9_007_199_254_740_992.0),
        json!(1.152921504606847e18),
    ] {
        let error = projection_error(&schema, arguments(count.clone()));
        assert_eq!(
            error,
            ProjectionError::LongOutOfRange {
                pointer: "/count".to_owned()
            },
            "{count}"
        );
        assert_eq!(error.reason(), Reason::InvalidArguments);
    }
    // The largest safe integers are fine.
    for count in [9_007_199_254_740_991_i64, -9_007_199_254_740_991, 0, 1] {
        assert_eq!(
            projected(&schema, arguments(json!(count)))["count"],
            json!(count)
        );
    }
    // A float with a zero fractional part is the integer.
    assert_eq!(projected(&schema, arguments(json!(3.0)))["count"], json!(3));
}

#[test]
fn an_absent_optional_property_and_a_null_are_both_absent() {
    let schema = compiled(json!({
        "properties": {
            "a": {"type": "string"},
            "b": {"anyOf": [{"type": "integer"}, {"type": "null"}]},
            "c": {"type": ["boolean", "null"]},
            "d": {"type": "number"}
        },
        "required": ["b"]
    }));
    assert_eq!(projected(&schema, json!({"b": null})), json!({}));
    assert_eq!(projected(&schema, json!({"b": null, "c": null})), json!({}));
    assert_eq!(
        projected(&schema, json!({"b": 1, "a": "x"})),
        json!({"a": "x", "b": 1})
    );
    // A null where the schema does not allow one is not an argument.
    assert!(matches!(
        projection_error(&schema, json!({"b": null, "a": null})),
        ProjectionError::Invalid(_)
    ));
}

#[test]
fn a_union_typed_property_is_opaque_and_absent_from_the_output() {
    let schema = compiled(json!({
        "properties": {"u": {"type": ["string", "integer"]}, "s": {"type": "string"}}
    }));
    assert_eq!(
        projected(&schema, json!({"u": 5, "s": "x"})),
        json!({"s": "x"})
    );
    assert_eq!(projected(&schema, json!({"u": "five"})), json!({}));
    assert_eq!(schema.opaque_properties().len(), 1);
    assert_eq!(schema.opaque_properties()[0].pointer, "/u");
}

#[test]
fn members_the_schema_does_not_declare_are_dropped() {
    // Cedar refuses a record with an attribute its schema does not declare.
    let schema = compiled(json!({"properties": {"a": {"type": "string"}}}));
    assert_eq!(
        projected(
            &schema,
            json!({"a": "x", "extra": 1, "more": {"deep": [1]}})
        ),
        json!({"a": "x"})
    );
}

#[test]
fn sets_records_and_nested_decimals_are_projected_in_cedar_json() {
    let schema = compiled(json!({
        "properties": {
            "tags": {"type": "array", "items": {"type": "string"}},
            "amounts": {"type": "array", "items": {"type": "number"}},
            "who": {"type": "object", "required": ["id"], "properties": {
                "id": {"type": "integer"},
                "limit": {"type": "number"},
                "ignored": {"type": ["string", "null", "integer"]}
            }}
        }
    }));
    assert_eq!(
        projected(
            &schema,
            json!({
                "tags": ["a", "b", "a"],
                "amounts": [1, 2.50],
                "who": {"id": 7, "limit": 10.25, "ignored": 3}
            })
        ),
        json!({
            "tags": ["a", "b", "a"],
            "amounts": [decimal("1.0000"), decimal("2.5000")],
            "who": {"id": 7, "limit": decimal("10.2500")}
        })
    );
    // An inexact decimal inside a set or a record is an error with its place.
    let error = projection_error(&schema, json!({"amounts": [1, 0.12345]}));
    assert!(
        matches!(&error, ProjectionError::Decimal { pointer, .. } if pointer == "/amounts/1"),
        "{error:?}"
    );
    let error = projection_error(&schema, json!({"who": {"id": 1, "limit": 0.00001}}));
    assert!(
        matches!(&error, ProjectionError::Decimal { pointer, .. } if pointer == "/who/limit"),
        "{error:?}"
    );
}

#[test]
fn arguments_that_fail_the_schema_are_never_projected() {
    let schema = payments();
    let error = projection_error(&schema, json!({"account_id": "", "mode": "fast"}));
    assert!(
        matches!(&error, ProjectionError::Invalid(v) if v.len() == 1),
        "{error:?}"
    );
    assert_eq!(error.reason(), Reason::InvalidArguments);
    let error = projection_error(&schema, json!({"mode": "fast"}));
    assert!(matches!(error, ProjectionError::Invalid(_)));
    let error = projection_error(&schema, json!({"account_id": "a", "mode": "sideways"}));
    assert!(matches!(error, ProjectionError::Invalid(_)));
}

#[test]
fn arguments_that_are_not_an_object_are_refused() {
    let schema = compiled(json!({"properties": {"a": {"type": "string"}}}));
    for arguments in [
        json!([1]),
        json!("text"),
        json!(5),
        json!(null),
        json!(true),
    ] {
        assert_eq!(
            projection_error(&schema, arguments.clone()),
            ProjectionError::NotAnObject,
            "{arguments}"
        );
    }
}

#[test]
fn the_debug_form_of_a_projection_shows_names_and_no_values() {
    let schema = compiled(json!({"properties": {"token": {"type": "string"}}}));
    let input = project(&schema, &val(json!({"token": "sk-live-SECRET-123"}))).unwrap();
    let shown = format!("{input:?}");
    assert!(shown.contains("token"));
    assert!(!shown.contains("SECRET"));
    assert_eq!(input.as_json(), &json!({"token": "sk-live-SECRET-123"}));
}

#[test]
fn the_record_is_always_an_object_even_when_empty() {
    let schema = compiled(json!(true));
    assert_eq!(projected(&schema, json!({"x": 1})), json!({}));
}

#[test]
fn composed_properties_under_applicators_and_sibling_ref_are_listed_as_opaque() {
    // CCA-031: properties hidden under allOf, anyOf, oneOf, or sibling $ref must
    // appear in opaque_properties() so policy review never assumes zero hidden args.
    let all_of_schema = compiled(json!({
        "allOf": [
            {"type": "object", "properties": {"amount": {"type": "number"}}},
            {"type": "object", "properties": {"currency": {"type": "string"}}}
        ]
    }));
    let all_of_opaque: Vec<&str> = all_of_schema
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert!(all_of_opaque.contains(&"/amount"), "{all_of_opaque:?}");
    assert!(all_of_opaque.contains(&"/currency"), "{all_of_opaque:?}");

    let one_of_schema = compiled(json!({
        "oneOf": [
            {"type": "object", "properties": {"card": {"type": "string"}}},
            {"type": "object", "properties": {"iban": {"type": "string"}}}
        ]
    }));
    let one_of_opaque: Vec<&str> = one_of_schema
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert!(one_of_opaque.contains(&"/card"), "{one_of_opaque:?}");
    assert!(one_of_opaque.contains(&"/iban"), "{one_of_opaque:?}");

    let sibling_ref_schema = compiled(json!({
        "$defs": {"base": {"type": "object", "properties": {"hidden_arg": {"type": "integer"}}}},
        "$ref": "#/$defs/base",
        "properties": {"visible_arg": {"type": "string"}}
    }));
    let sibling_opaque: Vec<&str> = sibling_ref_schema
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert_eq!(sibling_opaque, vec!["/hidden_arg"]);

    // Nested composed property added to an existing readable object must be surfaced as opaque.
    let nested_composed = compiled(json!({
        "type": "object",
        "properties": {
            "nested": {
                "type": "object",
                "properties": {"x": {"type": "string"}}
            }
        },
        "allOf": [{
            "properties": {
                "nested": {
                    "properties": {"secret": {"type": "string"}}
                }
            }
        }]
    }));
    let nested_opaque: Vec<&str> = nested_composed
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert!(
        nested_opaque.contains(&"/nested/secret"),
        "{nested_opaque:?}"
    );

    // `required`-only composed branch must also surface hidden required property as opaque.
    let req_only = compiled(json!({
        "type": "object",
        "properties": {"visible": {"type": "string"}},
        "allOf": [{"required": ["hidden_required"]}]
    }));
    let req_opaque: Vec<&str> = req_only
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert!(req_opaque.contains(&"/hidden_required"), "{req_opaque:?}");

    // `anyOf: [object, null]` with sibling `properties` must not silently hide sibling fields.
    let nullable_sibling = compiled(json!({
        "properties": {
            "wrap": {
                "anyOf": [
                    {"type": "object", "properties": {"visible": {"type": "string"}}},
                    {"type": "null"}
                ],
                "properties": {"hidden": {"type": "string"}}
            }
        }
    }));
    let ns_opaque: Vec<&str> = nullable_sibling
        .opaque_properties()
        .iter()
        .map(|p| p.pointer.as_str())
        .collect();
    assert!(ns_opaque.contains(&"/wrap"), "{ns_opaque:?}");
}
