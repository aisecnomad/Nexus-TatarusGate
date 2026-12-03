//! What `compile` accepts and what it refuses.
//!
//! A schema that uses anything outside the supported subset must not compile,
//! because a keyword that is ignored is a constraint that is not enforced.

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

use common::{compiled, nested_properties, refused, val};
use serde_json::{Value as Json, json};
use tatarus_schema::{Dialect, Limits, SchemaError, compile};

/// A keyword from the refused list is refused by name, and the error carries
/// the JSON Pointer of the subschema that uses it: at the root and deeper.
macro_rules! keyword_is_refused {
    ($test:ident, $keyword:literal, $sample:expr) => {
        #[test]
        fn $test() {
            let sample: Json = $sample;
            let at_root = refused(json!({ $keyword: sample.clone() }));
            assert_eq!(
                at_root,
                SchemaError::UnsupportedKeyword {
                    keyword: $keyword.to_owned(),
                    pointer: String::new()
                }
            );
            let below = refused(json!({
                "type": "object",
                "properties": { "a": { "anyOf": [ { "type": "string" }, { $keyword: sample } ] } }
            }));
            assert_eq!(
                below,
                SchemaError::UnsupportedKeyword {
                    keyword: $keyword.to_owned(),
                    pointer: "/properties/a/anyOf/1".to_owned()
                }
            );
        }
    };
}

keyword_is_refused!(pattern_is_refused, "pattern", json!("^a"));
keyword_is_refused!(
    pattern_properties_is_refused,
    "patternProperties",
    json!({"^a": {"type": "string"}})
);
keyword_is_refused!(
    property_names_is_refused,
    "propertyNames",
    json!({"maxLength": 3})
);
keyword_is_refused!(if_is_refused, "if", json!({"type": "string"}));
keyword_is_refused!(then_is_refused, "then", json!({"type": "string"}));
keyword_is_refused!(else_is_refused, "else", json!({"type": "string"}));
keyword_is_refused!(contains_is_refused, "contains", json!({"type": "string"}));
keyword_is_refused!(min_contains_is_refused, "minContains", json!(1));
keyword_is_refused!(max_contains_is_refused, "maxContains", json!(1));
keyword_is_refused!(
    dependent_required_is_refused,
    "dependentRequired",
    json!({"a": ["b"]})
);
keyword_is_refused!(
    dependent_schemas_is_refused,
    "dependentSchemas",
    json!({"a": {"required": ["b"]}})
);
keyword_is_refused!(
    unevaluated_properties_is_refused,
    "unevaluatedProperties",
    json!(false)
);
keyword_is_refused!(
    unevaluated_items_is_refused,
    "unevaluatedItems",
    json!(false)
);
keyword_is_refused!(anchor_is_refused, "$anchor", json!("here"));
keyword_is_refused!(dynamic_ref_is_refused, "$dynamicRef", json!("#node"));
keyword_is_refused!(dynamic_anchor_is_refused, "$dynamicAnchor", json!("node"));
keyword_is_refused!(id_is_refused, "$id", json!("https://example.com/s"));
keyword_is_refused!(vocabulary_is_refused, "$vocabulary", json!({}));
keyword_is_refused!(
    content_encoding_is_refused,
    "contentEncoding",
    json!("base64")
);
keyword_is_refused!(
    content_media_type_is_refused,
    "contentMediaType",
    json!("application/json")
);
keyword_is_refused!(
    content_schema_is_refused,
    "contentSchema",
    json!({"type": "object"})
);

#[test]
fn a_misspelt_keyword_is_refused_and_not_ignored() {
    let error = refused(json!({
        "type": "object",
        "properties": { "a": { "type": "string" } },
        "requried": ["a"]
    }));
    assert_eq!(
        error,
        SchemaError::UnknownKeyword {
            keyword: "requried".to_owned(),
            pointer: String::new()
        }
    );
    let error = refused(json!({"properties": {"a": {"minLenght": 3}}}));
    assert_eq!(
        error,
        SchemaError::UnknownKeyword {
            keyword: "minLenght".to_owned(),
            pointer: "/properties/a".to_owned()
        }
    );
}

#[test]
fn an_unknown_member_name_in_an_error_is_escaped_and_cut() {
    let name = format!("bad\n{}", "x".repeat(1000));
    let error = refused(json!({ name: 1 }));
    let message = error.to_string();
    assert!(!message.contains('\n'));
    assert!(message.len() < 400, "{}", message.len());
    assert!(message.contains("\\u{a}"));
}

#[test]
fn a_ref_that_is_not_local_is_refused() {
    for target in [
        "https://example.com/other.json",
        "other.json#/$defs/a",
        "#/properties/a",
        "#/$defs/a/b",
        "#/$defs/a/",
        "#/$defs/a%2Fb",
        "#anchor",
        "#/$defs",
        "#/$defs/a~2",
        "#/$defs/%zz",
        "",
        "#/definitions/a/properties/b",
    ] {
        let error = refused(json!({
            "$defs": { "a": {"type": "string"} },
            "properties": { "x": { "$ref": target } }
        }));
        assert_eq!(
            error,
            SchemaError::UnsupportedRef {
                pointer: "/properties/x".to_owned()
            },
            "{target:?}"
        );
    }
}

#[test]
fn a_local_ref_to_a_definition_that_does_not_exist_is_refused() {
    for target in ["#/$defs/missing", "#/definitions/missing", "#/$defs/A"] {
        let error = refused(json!({
            "$defs": { "a": {"type": "string"} },
            "properties": { "x": { "$ref": target } }
        }));
        assert_eq!(
            error,
            SchemaError::UnresolvedRef {
                pointer: "/properties/x".to_owned()
            },
            "{target:?}"
        );
    }
}

#[test]
fn the_three_local_ref_forms_resolve() {
    let schema = compiled(json!({
        "$defs": { "a": {"type": "string"}, "a b": {"type": "integer"}, "a/b": {"type": "boolean"} },
        "definitions": { "d": {"type": "null"} },
        "type": "object",
        "properties": {
            "root": { "anyOf": [ {"type": "null"}, {"$ref": "#"} ] },
            "defs": { "$ref": "#/$defs/a" },
            "definitions": { "$ref": "#/definitions/d" },
            "encoded": { "$ref": "#/$defs/a%20b" },
            "escaped": { "$ref": "#/$defs/a~1b" }
        }
    }));
    let ok = |instance: Json| tatarus_schema::validate(&schema, &val(instance)).is_ok();
    assert!(ok(
        json!({"defs": "x", "definitions": null, "encoded": 1, "escaped": true})
    ));
    assert!(!ok(json!({"defs": 1})));
    assert!(!ok(json!({"definitions": "x"})));
    assert!(!ok(json!({"encoded": "x"})));
    assert!(!ok(json!({"escaped": 1})));
    assert!(ok(json!({"root": {"defs": "x"}})));
    assert!(!ok(json!({"root": {"defs": 1}})));
}

#[test]
fn a_ref_with_siblings_applies_them_under_draft_2020_12() {
    let schema = compiled(json!({
        "$defs": { "short": {"maxLength": 3} },
        "properties": { "a": { "$ref": "#/$defs/short", "minLength": 2, "type": "string" } }
    }));
    assert!(common::accepts(&schema, json!({"a": "ab"})));
    assert!(!common::accepts(&schema, json!({"a": "a"})));
    assert!(!common::accepts(&schema, json!({"a": "abcd"})));
}

#[test]
fn definitions_are_checked_even_when_nothing_refers_to_them() {
    let error = refused(json!({ "$defs": { "unused": { "pattern": "x" } } }));
    assert_eq!(
        error,
        SchemaError::UnsupportedKeyword {
            keyword: "pattern".to_owned(),
            pointer: "/$defs/unused".to_owned()
        }
    );
    // Nested definitions cannot be referred to, and are checked all the same.
    let error = refused(json!({ "properties": { "a": { "$defs": { "x": { "if": true } } } } }));
    assert_eq!(
        error,
        SchemaError::UnsupportedKeyword {
            keyword: "if".to_owned(),
            pointer: "/properties/a/$defs/x".to_owned()
        }
    );
}

#[test]
fn the_dialect_is_read_from_schema() {
    let default = compiled(json!({"type": "string"}));
    assert_eq!(default.dialect(), Dialect::Draft202012);
    for (uri, dialect) in [
        (
            "https://json-schema.org/draft/2020-12/schema",
            Dialect::Draft202012,
        ),
        (
            "https://json-schema.org/draft/2020-12/schema#",
            Dialect::Draft202012,
        ),
        ("http://json-schema.org/draft-07/schema#", Dialect::Draft07),
        ("http://json-schema.org/draft-07/schema", Dialect::Draft07),
    ] {
        let schema = compiled(json!({"$schema": uri, "type": "string"}));
        assert_eq!(schema.dialect(), dialect, "{uri}");
    }
    for uri in [
        json!("https://json-schema.org/draft/2019-09/schema"),
        json!("http://json-schema.org/draft-04/schema#"),
        json!("https://json-schema.org/draft-07/schema#"),
        json!("https://example.com/meta"),
        json!(7),
        json!(null),
    ] {
        assert_eq!(
            refused(json!({"$schema": uri, "type": "string"})),
            SchemaError::UnsupportedDialect {
                pointer: String::new()
            },
            "{uri}"
        );
    }
    assert_eq!(
        refused(
            json!({"properties": {"a": {"$schema": "https://json-schema.org/draft/2020-12/schema"}}})
        ),
        SchemaError::UnsupportedDialect {
            pointer: "/properties/a".to_owned()
        }
    );
}

#[test]
fn draft_07_refuses_the_array_form_of_items_and_a_ref_with_siblings() {
    const DRAFT_07: &str = "http://json-schema.org/draft-07/schema#";
    assert_eq!(
        refused(json!({"$schema": DRAFT_07, "items": [{"type": "string"}]})),
        SchemaError::Draft07ArrayItems {
            pointer: String::new()
        }
    );
    assert_eq!(
        refused(json!({
            "$schema": DRAFT_07,
            "definitions": {"a": {"type": "string"}},
            "properties": {"x": {"$ref": "#/definitions/a", "minLength": 2}}
        })),
        SchemaError::Draft07RefSiblings {
            pointer: "/properties/x".to_owned()
        }
    );
    // Annotations and definitions beside a `$ref` mean the same in both.
    let schema = compiled(json!({
        "$schema": DRAFT_07,
        "definitions": {"a": {"type": "string"}},
        "properties": {"x": {"$ref": "#/definitions/a", "description": "d", "x-note": 1}}
    }));
    assert!(common::accepts(&schema, json!({"x": "ok"})));
    assert!(!common::accepts(&schema, json!({"x": 1})));
    // Under 2020-12 the array form of `items` is invalid and not refused for
    // the Draft-07 reason.
    assert!(matches!(
        refused(json!({"items": [{"type": "string"}]})),
        SchemaError::InvalidKeyword {
            keyword: "items",
            ..
        }
    ));
}

#[test]
fn annotations_are_accepted_and_not_enforced() {
    let schema = compiled(json!({
        "$comment": "c",
        "title": "t",
        "description": "d",
        "default": {"anything": [1, 2]},
        "examples": [1, "two"],
        "deprecated": true,
        "readOnly": true,
        "writeOnly": false,
        "x-mcp-header": "Region",
        "x-anything": {"nested": true},
        "type": "object",
        "properties": {
            "region": {"type": "string", "x-mcp-header": "Region", "format": "hostname"}
        }
    }));
    assert!(common::accepts(
        &schema,
        json!({"region": "not a hostname!"})
    ));
    assert!(!common::accepts(&schema, json!({"region": 1})));
}

#[test]
fn only_a_name_that_starts_with_x_and_a_hyphen_is_an_annotation() {
    // `x-` is the extension prefix of the specification. A name that merely
    // starts with an `x`, or spells the prefix in capitals, is a keyword that
    // nobody implements, and is refused like any other.
    for name in [
        "x",
        "xrequired",
        "xminimum",
        "X-mcp-header",
        "x_mcp_header",
        "-x-a",
    ] {
        let error = refused(json!({ name: true }));
        assert_eq!(
            error,
            SchemaError::UnknownKeyword {
                keyword: name.to_owned(),
                pointer: String::new()
            },
            "{name}"
        );
    }
    compiled(json!({"x-": 1, "x-a": 2}));
}

#[test]
fn declared_formats_are_listed_with_their_places() {
    let schema = compiled(json!({
        "type": "object",
        "properties": {
            "email": {"type": "string", "format": "email"},
            "when": {"anyOf": [{"type": "string", "format": "date-time"}, {"type": "null"}]}
        },
        "format": "uri"
    }));
    let mut formats: Vec<(String, String)> = schema
        .formats_declared()
        .iter()
        .map(|f| (f.pointer.clone(), f.format.clone()))
        .collect();
    formats.sort();
    assert_eq!(
        formats,
        vec![
            (String::new(), "uri".to_owned()),
            ("/properties/email".to_owned(), "email".to_owned()),
            (
                "/properties/when/anyOf/0".to_owned(),
                "date-time".to_owned()
            ),
        ]
    );
    assert!(
        compiled(json!({"type": "string"}))
            .formats_declared()
            .is_empty()
    );
    assert!(matches!(
        refused(json!({"format": 5})),
        SchemaError::InvalidKeyword {
            keyword: "format",
            ..
        }
    ));
}

#[test]
fn boolean_schemas_compile_at_the_root_and_below() {
    let anything = compiled(json!(true));
    assert!(common::accepts(&anything, json!({"a": 1})));
    let nothing = compiled(json!(false));
    assert!(!common::accepts(&nothing, json!(1)));
    let schema = compiled(json!({"properties": {"a": true, "b": false}}));
    assert!(common::accepts(&schema, json!({"a": 1})));
    assert!(!common::accepts(&schema, json!({"b": 1})));
}

#[test]
fn a_value_that_is_not_a_schema_is_refused_with_its_place() {
    for (schema, pointer) in [
        (json!(1), ""),
        (json!("string"), ""),
        (json!(null), ""),
        (json!([true]), ""),
        (json!({"properties": {"a": 1}}), "/properties/a"),
        (json!({"allOf": [true, "x"]}), "/allOf/1"),
        (json!({"items": null}), "/items"),
        (json!({"$defs": {"a": []}}), "/$defs/a"),
        (json!({"not": 5}), "/not"),
        (
            json!({"additionalProperties": "no"}),
            "/additionalProperties",
        ),
    ] {
        assert_eq!(
            refused(schema.clone()),
            SchemaError::NotASchema {
                pointer: pointer.to_owned()
            },
            "{schema}"
        );
    }
}

#[test]
fn the_values_of_keywords_are_checked() {
    let invalid = |keyword: &'static str, schema: Json| {
        let error = refused(schema.clone());
        assert!(
            matches!(&error, SchemaError::InvalidKeyword { keyword: k, .. } if *k == keyword),
            "{schema}: {error:?}"
        );
    };
    invalid("type", json!({"type": "strng"}));
    invalid("type", json!({"type": []}));
    invalid("type", json!({"type": ["string", "string"]}));
    invalid("type", json!({"type": ["string", 1]}));
    invalid("type", json!({"type": 1}));
    invalid("enum", json!({"enum": "a"}));
    invalid("required", json!({"required": "a"}));
    invalid("required", json!({"required": ["a", "a"]}));
    invalid("required", json!({"required": [1]}));
    invalid("properties", json!({"properties": []}));
    invalid("minLength", json!({"minLength": -1}));
    invalid("minLength", json!({"minLength": 1.5}));
    invalid("minLength", json!({"minLength": "1"}));
    invalid("maxLength", json!({"maxLength": -0.5}));
    invalid("minItems", json!({"minItems": true}));
    invalid("maxItems", json!({"maxItems": -3}));
    invalid("minProperties", json!({"minProperties": -1}));
    invalid("maxProperties", json!({"maxProperties": 0.1}));
    invalid("uniqueItems", json!({"uniqueItems": "yes"}));
    invalid("minimum", json!({"minimum": "1"}));
    invalid("maximum", json!({"maximum": true}));
    invalid("exclusiveMinimum", json!({"exclusiveMinimum": true}));
    invalid("exclusiveMaximum", json!({"exclusiveMaximum": false}));
    invalid("allOf", json!({"allOf": []}));
    invalid("anyOf", json!({"anyOf": {}}));
    invalid("oneOf", json!({"oneOf": []}));
    invalid("prefixItems", json!({"prefixItems": []}));
    invalid("prefixItems", json!({"prefixItems": {"type": "string"}}));
    invalid("$ref", json!({"$ref": 1}));
    invalid("$defs", json!({"$defs": []}));
    invalid("definitions", json!({"definitions": "x"}));
    invalid("multipleOf", json!({"multipleOf": 0}));
    invalid("multipleOf", json!({"multipleOf": -2}));
    invalid("multipleOf", json!({"multipleOf": "2"}));
    invalid("multipleOf", json!({"multipleOf": -0.5}));
}

#[test]
fn counts_may_be_written_as_integral_numbers() {
    let schema = compiled(json!({"minLength": 2.0, "maxLength": 3.0, "minItems": 1e0}));
    assert!(common::accepts(&schema, json!("ab")));
    assert!(!common::accepts(&schema, json!("a")));
    assert!(!common::accepts(&schema, json!("abcd")));
    // A count too large for a double to hold exactly never refuses a `max`
    // and always refuses a `min`.
    let schema = compiled(json!({"maxLength": 1e300}));
    assert!(common::accepts(&schema, json!("anything")));
    let schema = compiled(json!({"minLength": 1e300}));
    assert!(!common::accepts(&schema, json!("anything")));
}

#[test]
fn multiple_of_with_a_divisor_that_is_not_an_integer_is_refused() {
    for divisor in [
        json!(0.1),
        json!(1.5),
        json!(1e-8),
        json!(0.123456789),
        json!(1e300),
    ] {
        assert_eq!(
            refused(json!({"multipleOf": divisor})),
            SchemaError::UnsupportedMultipleOf {
                pointer: String::new()
            },
            "{divisor}"
        );
    }
    let schema = compiled(json!({"multipleOf": 2.0}));
    assert!(common::accepts(&schema, json!(4)));
    assert!(!common::accepts(&schema, json!(5)));
}

// ---- Limits ---------------------------------------------------------------

#[test]
fn the_size_limit_is_counted_in_canonical_bytes_and_is_exact() {
    let filler = |length: usize| json!({ "description": "x".repeat(length) });
    // `{"description":"..."}` is 18 bytes of framing around the text.
    let overhead = tatarus_canon::to_canonical_bytes(&val(filler(0))).len();
    assert_eq!(overhead, 18);
    let at_limit = val(filler(64 * 1024 - overhead));
    assert!(compile(&at_limit, &Limits::DEFAULT).is_ok());
    let over = val(filler(64 * 1024 - overhead + 1));
    assert_eq!(
        compile(&over, &Limits::DEFAULT).unwrap_err(),
        SchemaError::TooLarge { max: 64 * 1024 }
    );
}

#[test]
fn a_schema_with_a_huge_number_of_values_is_refused_as_too_large() {
    let items: Vec<Json> = (0..100_000).map(|n| json!(n)).collect();
    let schema = val(json!({"enum": items}));
    assert_eq!(
        compile(&schema, &Limits::DEFAULT).unwrap_err(),
        SchemaError::TooLarge { max: 64 * 1024 }
    );
}

#[test]
fn the_depth_limit_is_exact() {
    let at_limit = val(nested_properties(32));
    assert!(compile(&at_limit, &Limits::DEFAULT).is_ok());
    let over = val(nested_properties(33));
    assert_eq!(
        compile(&over, &Limits::DEFAULT).unwrap_err(),
        SchemaError::TooDeep { max: 32 }
    );
}

#[test]
fn json_nested_deeper_than_canon_reads_is_refused_before_it_is_walked() {
    // A value built by hand can be deeper than any parsed one.
    let mut deep = Json::Null;
    for _ in 0..1000 {
        deep = json!({ "default": deep });
    }
    // `from_serde_json` itself refuses this, so the value is built by the
    // canonical type.
    assert!(tatarus_canon::from_serde_json(&deep).is_err());
    let mut value = tatarus_canon::Value::Null;
    for _ in 0..200 {
        let mut object = tatarus_canon::Object::new();
        object.insert("default", value).unwrap();
        value = tatarus_canon::Value::Object(object);
    }
    assert_eq!(
        compile(&value, &Limits::DEFAULT).unwrap_err(),
        SchemaError::TooDeep {
            max: tatarus_canon::Limits::MAX_DEPTH
        }
    );
}

#[test]
fn the_subschema_limit_is_exact() {
    let many = |count: usize| {
        let properties: serde_json::Map<String, Json> =
            (0..count).map(|n| (format!("p{n}"), json!(true))).collect();
        val(json!({ "properties": properties }))
    };
    let limits = Limits {
        max_schema_bytes: 1024 * 1024,
        ..Limits::DEFAULT
    };
    // The root counts as one.
    assert!(compile(&many(9_999), &limits).is_ok());
    assert_eq!(
        compile(&many(10_000), &limits).unwrap_err(),
        SchemaError::TooManySubschemas { max: 10_000 }
    );
}

#[test]
fn limits_cannot_be_raised_past_the_ceilings() {
    let unbounded = Limits {
        max_schema_bytes: usize::MAX,
        max_schema_depth: usize::MAX,
        max_schema_nodes: usize::MAX,
        max_ref_depth: usize::MAX,
        max_errors: usize::MAX,
    };
    // `not` adds one level of JSON per level of schema, which keeps the
    // value below the depth that the JSON reader allows.
    let mut schema = json!({"type": "string"});
    for _ in 0..40 {
        schema = json!({ "not": schema });
    }
    assert_eq!(
        compile(&val(schema), &unbounded).unwrap_err(),
        SchemaError::TooDeep { max: 32 }
    );
}

// ---- Termination ------------------------------------------------------------

#[test]
fn a_schema_that_is_a_ref_to_itself_is_refused() {
    let error = refused(json!({"$ref": "#"}));
    assert!(
        matches!(error, SchemaError::ReferenceCycle { .. }),
        "{error:?}"
    );
    let error = refused(json!({
        "$defs": {"a": {"$ref": "#/$defs/a"}},
        "$ref": "#/$defs/a"
    }));
    assert_eq!(
        error,
        SchemaError::ReferenceCycle {
            pointer: "/$defs/a".to_owned()
        }
    );
}

#[test]
fn cycles_through_the_applicators_are_refused() {
    for schema in [
        json!({"allOf": [{"$ref": "#"}]}),
        json!({"anyOf": [{"type": "string"}, {"$ref": "#"}]}),
        json!({"oneOf": [{"$ref": "#"}, {"type": "null"}]}),
        json!({"not": {"$ref": "#"}}),
        json!({
            "$defs": {"a": {"allOf": [{"$ref": "#/$defs/b"}]}, "b": {"anyOf": [{"$ref": "#/$defs/a"}]}},
            "properties": {"x": {"$ref": "#/$defs/a"}}
        }),
        // Unreachable from the root, and refused all the same.
        json!({"$defs": {"loop": {"$ref": "#/$defs/loop"}}}),
        json!({"definitions": {"loop": {"not": {"$ref": "#/definitions/loop"}}}}),
    ] {
        let error = refused(schema.clone());
        assert!(
            matches!(error, SchemaError::ReferenceCycle { .. }),
            "{schema}: {error:?}"
        );
    }
}

#[test]
fn recursion_that_reads_deeper_into_the_instance_is_accepted() {
    for schema in [
        json!({"type": "object", "properties": {"next": {"$ref": "#"}}}),
        json!({"type": "array", "items": {"$ref": "#"}}),
        json!({"type": "object", "additionalProperties": {"$ref": "#"}}),
        json!({"type": "array", "prefixItems": [{"$ref": "#"}]}),
        json!({
            "$defs": {"tree": {"type": "object", "properties": {"kids": {"type": "array", "items": {"$ref": "#/$defs/tree"}}}}},
            "$ref": "#/$defs/tree"
        }),
        json!({
            "$defs": {
                "a": {"properties": {"b": {"$ref": "#/$defs/b"}}},
                "b": {"properties": {"a": {"$ref": "#/$defs/a"}}}
            },
            "$ref": "#/$defs/a"
        }),
    ] {
        compiled(schema);
    }
}

/// A chain of definitions that each `$ref` the next, `edges` hops long.
fn ref_chain(edges: usize) -> Json {
    let mut defs = serde_json::Map::new();
    for index in 0..edges.saturating_sub(1) {
        defs.insert(
            format!("d{index}"),
            json!({ "$ref": format!("#/$defs/d{}", index + 1) }),
        );
    }
    defs.insert(
        format!("d{}", edges.saturating_sub(1)),
        json!({"type": "string"}),
    );
    json!({ "$defs": defs, "$ref": "#/$defs/d0" })
}

#[test]
fn the_ref_hop_limit_is_exact() {
    compiled(ref_chain(16));
    let error = refused(ref_chain(17));
    assert!(
        matches!(error, SchemaError::ReferenceChainTooLong { max: 16, .. }),
        "{error:?}"
    );
}

#[test]
fn a_chain_of_subschemas_for_one_value_longer_than_the_depth_limit_is_refused() {
    // Each definition wraps the next in two `allOf`s, so a chain of 16 hops,
    // which the hop limit allows, holds 47 subschemas that all apply to one
    // value.
    let mut defs = serde_json::Map::new();
    for index in 0..15 {
        defs.insert(
            format!("d{index}"),
            json!({ "allOf": [{ "allOf": [{ "$ref": format!("#/$defs/d{}", index + 1) }] }] }),
        );
    }
    defs.insert("d15".to_owned(), json!({"type": "string"}));
    let error = refused(json!({ "$defs": defs, "$ref": "#/$defs/d0" }));
    assert!(
        matches!(error, SchemaError::ChainTooDeep { max: 32, .. }),
        "{error:?}"
    );
}

#[test]
fn compiling_a_hostile_chain_does_not_recurse_without_bound() {
    // Nearly ten thousand definitions that each refer to the next. Refused for its
    // length, and the walk stops at the limit.
    let mut defs = serde_json::Map::new();
    for index in 0..9_997 {
        defs.insert(
            format!("d{index}"),
            json!({ "$ref": format!("#/$defs/d{}", index + 1) }),
        );
    }
    defs.insert("d9997".to_owned(), json!(true));
    let limits = Limits {
        max_schema_bytes: 1024 * 1024,
        ..Limits::DEFAULT
    };
    let error = compile(
        &val(json!({ "$defs": defs, "$ref": "#/$defs/d0" })),
        &limits,
    )
    .unwrap_err();
    assert!(
        matches!(
            error,
            SchemaError::ReferenceChainTooLong { .. } | SchemaError::ChainTooDeep { .. }
        ),
        "{error:?}"
    );
}
