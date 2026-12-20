//! What `validate` accepts and refuses, keyword by keyword, and what a
//! violation says.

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

use common::{accepts, compiled, val, violations};
use serde_json::{Value as Json, json};
use tatarus_core::Reason;
use tatarus_schema::{Keyword, Limits, compile, validate};

/// Checks that each instance in `good` passes and each in `bad` fails with the
/// keyword.
fn check(schema: Json, keyword: &str, good: &[Json], bad: &[Json]) {
    let compiled = compiled(schema.clone());
    for instance in good {
        assert!(
            accepts(&compiled, instance.clone()),
            "{schema} should accept {instance}"
        );
    }
    for instance in bad {
        let found = violations(&compiled, instance.clone());
        assert_eq!(
            found,
            vec![(String::new(), keyword_static(keyword))],
            "{schema} should refuse {instance} by `{keyword}`"
        );
    }
}

fn keyword_static(keyword: &str) -> &'static str {
    [
        Keyword::Type,
        Keyword::Enum,
        Keyword::Const,
        Keyword::Required,
        Keyword::AdditionalProperties,
        Keyword::MinProperties,
        Keyword::MaxProperties,
        Keyword::MinItems,
        Keyword::MaxItems,
        Keyword::UniqueItems,
        Keyword::MinLength,
        Keyword::MaxLength,
        Keyword::Minimum,
        Keyword::Maximum,
        Keyword::ExclusiveMinimum,
        Keyword::ExclusiveMaximum,
        Keyword::MultipleOf,
        Keyword::AnyOf,
        Keyword::OneOf,
        Keyword::Not,
        Keyword::FalseSchema,
    ]
    .into_iter()
    .map(Keyword::as_str)
    .find(|name| *name == keyword)
    .unwrap()
}

#[test]
fn type_accepts_the_named_types_and_refuses_the_others() {
    let every = [
        ("null", json!(null)),
        ("boolean", json!(true)),
        ("object", json!({})),
        ("array", json!([])),
        ("number", json!(1.5)),
        ("integer", json!(3)),
        ("string", json!("s")),
    ];
    for (name, matching) in &every {
        let schema = compiled(json!({ "type": name }));
        for (other, instance) in &every {
            // An integer is a number, as the standard says.
            let expected = other == name || (*name == "number" && *other == "integer");
            assert_eq!(
                accepts(&schema, instance.clone()),
                expected,
                "type {name} against {instance}"
            );
        }
        assert!(accepts(&schema, matching.clone()));
    }
}

#[test]
fn type_integer_accepts_any_number_with_a_zero_fractional_part() {
    let schema = compiled(json!({"type": "integer"}));
    for instance in [
        json!(1),
        json!(1.0),
        json!(-0.0),
        json!(1e3),
        json!(1e300),
        json!(1e21),
        json!(-1e21),
    ] {
        assert!(accepts(&schema, instance.clone()), "{instance}");
    }
    for instance in [json!(1.5), json!(0.1), json!(-2.0000001)] {
        assert!(!accepts(&schema, instance.clone()), "{instance}");
    }
}

#[test]
fn type_as_an_array_accepts_any_of_the_names() {
    check(
        json!({"type": ["string", "null"]}),
        "type",
        &[json!("a"), json!(null)],
        &[json!(1), json!([]), json!(true)],
    );
}

#[test]
fn enum_and_const_compare_by_json_equality() {
    check(
        json!({"enum": [1, "a", null, [1, 2], {"a": 1, "b": 2}]}),
        "enum",
        &[
            json!(1),
            json!(1.0),
            json!("a"),
            json!(null),
            json!([1.0, 2]),
            // The order of members does not matter.
            json!({"b": 2, "a": 1.0}),
        ],
        &[
            json!(2),
            json!("b"),
            json!(true),
            json!([2, 1]),
            json!({"a": 1}),
            json!(0),
        ],
    );
    check(
        json!({"const": {"a": [1, {"b": null}]}}),
        "const",
        &[json!({"a": [1.0, {"b": null}]})],
        &[json!({"a": [1, {"b": 0}]}), json!({"a": [1]}), json!(null)],
    );
    // `0` and `false` are different, and so are `1` and `true`.
    check(
        json!({"const": 0}),
        "const",
        &[json!(0), json!(-0.0)],
        &[json!(false), json!("0")],
    );
    check(
        json!({"enum": [false]}),
        "enum",
        &[json!(false)],
        &[json!(0), json!(null)],
    );
    check(json!({"enum": []}), "enum", &[], &[json!(1), json!(null)]);
}

#[test]
fn required_refuses_a_missing_member_once_per_object() {
    let schema = compiled(json!({
        "properties": {"o": {"required": ["a", "b"]}}
    }));
    assert!(accepts(&schema, json!({"o": {"a": 1, "b": null}})));
    assert!(accepts(&schema, json!({})));
    assert!(accepts(&schema, json!("not an object")));
    assert_eq!(
        violations(&schema, json!({"o": {"a": 1}})),
        vec![("/o".to_owned(), "required")]
    );
    assert_eq!(
        violations(&schema, json!({"o": {}})),
        vec![("/o".to_owned(), "required")]
    );
}

#[test]
fn properties_apply_their_subschema_to_the_members_that_are_there() {
    let schema = compiled(json!({
        "properties": {"a": {"type": "string"}, "b": {"type": "integer"}}
    }));
    assert!(accepts(&schema, json!({"a": "x", "b": 1, "c": [1]})));
    assert!(accepts(&schema, json!({})));
    assert!(accepts(&schema, json!([1])));
    assert_eq!(
        violations(&schema, json!({"a": 1, "b": "x"})),
        vec![("/a".to_owned(), "type"), ("/b".to_owned(), "type")]
    );
}

#[test]
fn additional_properties_applies_to_members_that_properties_does_not_name() {
    let closed = compiled(json!({
        "properties": {"a": true},
        "additionalProperties": false
    }));
    assert!(accepts(&closed, json!({"a": 1})));
    assert!(accepts(&closed, json!({})));
    assert_eq!(
        violations(&closed, json!({"a": 1, "b": 2, "c/d": 3})),
        vec![
            ("/b".to_owned(), "additionalProperties"),
            ("/c~1d".to_owned(), "additionalProperties")
        ]
    );
    let typed = compiled(json!({
        "properties": {"a": true},
        "additionalProperties": {"type": "integer"}
    }));
    assert!(accepts(&typed, json!({"a": "x", "b": 2})));
    assert_eq!(
        violations(&typed, json!({"a": "x", "b": "y"})),
        vec![("/b".to_owned(), "type")]
    );
    // Without `properties`, every member is additional.
    let only = compiled(json!({"additionalProperties": {"maxLength": 1}}));
    assert!(accepts(&only, json!({"a": "x"})));
    assert!(!accepts(&only, json!({"a": "xy"})));
}

#[test]
fn property_counts_are_bounded() {
    check(
        json!({"minProperties": 1, "maxProperties": 2}),
        "minProperties",
        &[json!({"a": 1}), json!({"a": 1, "b": 2}), json!(5)],
        &[json!({})],
    );
    check(
        json!({"minProperties": 1, "maxProperties": 2}),
        "maxProperties",
        &[],
        &[json!({"a": 1, "b": 2, "c": 3})],
    );
}

#[test]
fn item_counts_are_bounded() {
    check(
        json!({"minItems": 1, "maxItems": 2}),
        "minItems",
        &[json!([1]), json!([1, 2]), json!("abc")],
        &[json!([])],
    );
    check(
        json!({"minItems": 1, "maxItems": 2}),
        "maxItems",
        &[],
        &[json!([1, 2, 3])],
    );
}

#[test]
fn unique_items_compares_by_json_equality() {
    check(
        json!({"uniqueItems": true}),
        "uniqueItems",
        &[
            json!([]),
            json!([1]),
            json!([1, 2, 3]),
            json!([1, true, "1", null, [1], {"1": 1}]),
            json!([{"a": 1}, {"a": 2}]),
            json!([[1, 2], [2, 1]]),
        ],
        &[
            json!([1, 1]),
            json!([1, 1.0]),
            json!(["a", "b", "a"]),
            json!([{"a": 1, "b": 2}, {"b": 2, "a": 1}]),
            json!([[1, [2]], [1, [2]]]),
            json!([null, null]),
        ],
    );
    let off = compiled(json!({"uniqueItems": false}));
    assert!(accepts(&off, json!([1, 1])));
}

#[test]
fn items_and_prefix_items_apply_by_position() {
    let schema = compiled(json!({
        "prefixItems": [{"type": "integer"}, {"type": "string"}],
        "items": {"type": "boolean"}
    }));
    assert!(accepts(&schema, json!([])));
    assert!(accepts(&schema, json!([1])));
    assert!(accepts(&schema, json!([1, "a", true, false])));
    assert!(accepts(&schema, json!("not an array")));
    assert_eq!(
        violations(&schema, json!(["a", 1, 2])),
        vec![
            ("/0".to_owned(), "type"),
            ("/1".to_owned(), "type"),
            ("/2".to_owned(), "type")
        ]
    );
    let all = compiled(json!({"items": {"maxLength": 1}}));
    assert!(accepts(&all, json!(["a", "b"])));
    assert_eq!(
        violations(&all, json!(["a", "bc", "d", "ef"])),
        vec![
            ("/1".to_owned(), "maxLength"),
            ("/3".to_owned(), "maxLength")
        ]
    );
    let none = compiled(json!({"prefixItems": [true], "items": false}));
    assert!(accepts(&none, json!([1])));
    assert!(!accepts(&none, json!([1, 2])));
}

#[test]
fn string_length_is_counted_in_code_points() {
    // U+1F600 is one code point, two UTF-16 units and four UTF-8 bytes.
    check(
        json!({"minLength": 2, "maxLength": 3}),
        "minLength",
        &[
            json!("ab"),
            json!("abc"),
            json!("😀😀"),
            json!("e\u{301}"),
            json!(5),
        ],
        &[json!("a"), json!("😀"), json!("")],
    );
    check(
        json!({"minLength": 2, "maxLength": 3}),
        "maxLength",
        &[],
        &[json!("abcd"), json!("😀😀😀😀")],
    );
}

#[test]
fn numeric_bounds_are_inclusive_or_exclusive_as_named() {
    check(
        json!({"minimum": 1}),
        "minimum",
        &[json!(1), json!(1.0), json!(1.0000001), json!("text")],
        &[json!(0.9999999), json!(0), json!(-5)],
    );
    check(
        json!({"maximum": 1.5}),
        "maximum",
        &[json!(1.5), json!(1), json!(-1e300)],
        &[json!(1.5000001), json!(2), json!(1e300)],
    );
    check(
        json!({"exclusiveMinimum": 1}),
        "exclusiveMinimum",
        &[json!(1.0000001), json!(2)],
        &[json!(1), json!(1.0), json!(0)],
    );
    check(
        json!({"exclusiveMaximum": 1}),
        "exclusiveMaximum",
        &[json!(0.9999999), json!(0), json!(-1)],
        &[json!(1), json!(1.0), json!(2)],
    );
}

#[test]
fn numeric_bounds_are_exact_at_the_edge_of_the_safe_integers() {
    let max_safe = 9_007_199_254_740_991_i64;
    let schema = compiled(json!({"maximum": max_safe, "minimum": -max_safe}));
    assert!(accepts(&schema, json!(max_safe)));
    assert!(accepts(&schema, json!(max_safe - 1)));
    assert!(accepts(&schema, json!(-max_safe)));
    // The first canonical doubles above/below the safe-integer range (`>= 10^21`)
    // exceed the bounds.
    assert!(!accepts(&schema, json!(1e21)));
    assert!(!accepts(&schema, json!(-1e21)));
    let tight = compiled(json!({"exclusiveMaximum": max_safe}));
    assert!(accepts(&tight, json!(max_safe - 1)));
    assert!(!accepts(&tight, json!(max_safe)));
    // A bound that is a double is compared as the double it is.
    let fractional = compiled(json!({"minimum": 0.1}));
    assert!(accepts(&fractional, json!(0.1)));
    assert!(!accepts(&fractional, json!(0.09999999999999999)));
}

#[test]
fn multiple_of_an_integer_divisor() {
    const MAX_SAFE: i64 = 9_007_199_254_740_991;
    check(
        json!({"multipleOf": 3}),
        "multipleOf",
        &[
            json!(0),
            json!(3),
            json!(-9),
            json!(9.0),
            json!("text"),
            json!(MAX_SAFE - MAX_SAFE % 3),
        ],
        &[json!(1), json!(4), json!(-1), json!(3.5), json!(0.5)],
    );
    // 2^70 (>= 10^21) is a multiple of 2 and not of 3, and the remainder of two
    // doubles is exact.
    let two_pow_70 = json!((2.0_f64).powi(70));
    let two = compiled(json!({"multipleOf": 2}));
    assert!(accepts(&two, two_pow_70.clone()));
    // Every double of this size is an even integer.
    assert!(accepts(&two, json!(1e300)));
    let three = compiled(json!({"multipleOf": 3}));
    assert!(!accepts(&three, two_pow_70));
    assert!(accepts(&compiled(json!({"multipleOf": 1})), json!(7)));
    assert!(!accepts(&compiled(json!({"multipleOf": 1})), json!(7.5)));
}

#[test]
fn all_of_requires_every_branch() {
    let schema = compiled(json!({"allOf": [{"minimum": 1}, {"maximum": 3}, {"type": "integer"}]}));
    assert!(accepts(&schema, json!(2)));
    assert!(!accepts(&schema, json!(0)));
    assert!(!accepts(&schema, json!(4)));
    assert!(!accepts(&schema, json!(2.5)));
    // Each failing branch is listed.
    assert_eq!(
        violations(&schema, json!(5.5)),
        vec![("".to_owned(), "maximum"), ("".to_owned(), "type")]
    );
}

#[test]
fn any_of_requires_one_branch_and_says_so_without_the_branches() {
    check(
        json!({"anyOf": [{"type": "string"}, {"type": "integer"}]}),
        "anyOf",
        &[json!("a"), json!(1)],
        &[json!(1.5), json!(null), json!([])],
    );
}

#[test]
fn one_of_requires_exactly_one_branch() {
    let schema = json!({"oneOf": [{"type": "integer"}, {"minimum": 2}]});
    check(
        schema,
        "oneOf",
        &[json!(1), json!(2.5), json!("text")],
        // Both branches match, or neither.
        &[json!(2), json!(3)],
    );
    check(
        json!({"oneOf": [{"type": "string"}, {"type": "integer"}]}),
        "oneOf",
        &[json!("a"), json!(1)],
        &[json!(null), json!(1.5)],
    );
}

#[test]
fn not_refuses_a_value_the_subschema_accepts() {
    check(
        json!({"not": {"type": "string"}}),
        "not",
        &[json!(1), json!(null)],
        &[json!("a")],
    );
    check(json!({"not": true}), "not", &[], &[json!(1)]);
    check(json!({"not": false}), "not", &[json!(1), json!(null)], &[]);
}

#[test]
fn a_violation_inside_a_branch_that_is_not_taken_is_not_reported() {
    let schema = compiled(json!({
        "properties": {"v": {"anyOf": [{"type": "string", "minLength": 5}, {"type": "integer"}]}}
    }));
    assert!(accepts(&schema, json!({"v": 3})));
    // Only the `anyOf` is named, at the place of the value.
    assert_eq!(
        violations(&schema, json!({"v": "ab"})),
        vec![("/v".to_owned(), "anyOf")]
    );
}

#[test]
fn false_is_refused_with_its_own_keyword() {
    let schema = compiled(json!({"properties": {"a": false}}));
    assert_eq!(
        violations(&schema, json!({"a": 1})),
        vec![("/a".to_owned(), "false")]
    );
    assert_eq!(
        violations(&compiled(json!(false)), json!(1)),
        vec![("".to_owned(), "false")]
    );
}

#[test]
fn refs_are_followed_and_recursion_is_checked_at_every_level() {
    let schema = compiled(json!({
        "$defs": {"node": {
            "type": "object",
            "properties": {"value": {"type": "integer"}, "next": {"$ref": "#/$defs/node"}},
            "required": ["value"]
        }},
        "$ref": "#/$defs/node"
    }));
    assert!(accepts(
        &schema,
        json!({"value": 1, "next": {"value": 2, "next": {"value": 3}}})
    ));
    assert_eq!(
        violations(
            &schema,
            json!({"value": 1, "next": {"value": 2, "next": {"value": "x"}}})
        ),
        vec![("/next/next/value".to_owned(), "type")]
    );
    assert_eq!(
        violations(&schema, json!({"value": 1, "next": {}})),
        vec![("/next".to_owned(), "required")]
    );
}

// ---- What a violation says ----------------------------------------------------

#[test]
fn pointers_escape_tilde_and_slash_and_name_array_positions() {
    let schema = compiled(json!({
        "additionalProperties": {"items": {"type": "integer"}}
    }));
    assert_eq!(
        violations(&schema, json!({"a/b": [1, "x"], "m~n": ["y"]})),
        vec![
            ("/a~1b/1".to_owned(), "type"),
            ("/m~0n/0".to_owned(), "type")
        ]
    );
}

#[test]
fn a_violation_never_contains_the_value() {
    let secret = "sk-live-4f9a1c2b7d4e5f60-SECRET";
    let schema = compiled(json!({
        "type": "object",
        "properties": {
            "token": {"type": "string", "maxLength": 8, "enum": ["fixed"]},
            "n": {"type": "integer", "minimum": 100},
            "list": {"type": "array", "uniqueItems": true, "maxItems": 1},
            "choice": {"const": "other"},
            "pick": {"oneOf": [{"const": "a"}, {"const": "b"}]},
            "typed": {"type": "boolean"}
        }
    }));
    let instance = json!({
        "token": secret,
        "n": 424_242,
        "list": [secret, secret],
        "choice": secret,
        "pick": secret,
        "typed": secret
    });
    let error = validate(&schema, &val(instance)).unwrap_err();
    assert!(error.len() >= 5);
    for rendering in [error.to_string(), format!("{error:?}")] {
        assert!(!rendering.contains(secret), "{rendering}");
        assert!(!rendering.contains("424242"), "{rendering}");
        assert!(!rendering.contains("SECRET"), "{rendering}");
    }
    for violation in &error {
        assert!(!violation.pointer.contains("SECRET"));
        assert!(!format!("{violation:?}").contains("SECRET"));
    }
}

#[test]
fn a_member_name_in_a_pointer_is_escaped_and_cut_in_the_message() {
    let schema = compiled(json!({"additionalProperties": false}));
    let name = format!("evil\nname{}", "z".repeat(5000));
    let error = validate(&schema, &val(json!({ name: 1 }))).unwrap_err();
    let violation = error.iter().next().unwrap();
    assert!(violation.pointer.len() <= 256);
    let message = error.to_string();
    assert!(!message.contains('\n'));
    assert!(message.len() < 400, "{}", message.len());
}

#[test]
fn the_list_of_violations_is_bounded_and_says_when_it_was_cut() {
    let schema = compiled(json!({"items": {"type": "string"}}));
    let numbers: Vec<Json> = (0..100).map(|n| json!(n)).collect();
    let error = validate(&schema, &val(json!(numbers))).unwrap_err();
    assert_eq!(error.len(), 16);
    assert!(error.truncated());
    assert!(!error.is_empty());
    assert_eq!(error.iter().last().unwrap().pointer, "/15");

    let few = validate(&schema, &val(json!(["a", 1, 2]))).unwrap_err();
    assert_eq!(few.len(), 2);
    assert!(!few.truncated());

    let strict = compile(
        &val(json!({"items": {"type": "string"}})),
        &Limits {
            max_errors: 3,
            ..Limits::DEFAULT
        },
    )
    .unwrap();
    assert_eq!(
        validate(&strict, &val(json!(numbers))).unwrap_err().len(),
        3
    );
    let none = compile(
        &val(json!({"items": {"type": "string"}})),
        &Limits {
            max_errors: 0,
            ..Limits::DEFAULT
        },
    )
    .unwrap();
    assert_eq!(validate(&none, &val(json!(numbers))).unwrap_err().len(), 1);
}

#[test]
fn a_failed_validation_maps_to_invalid_arguments() {
    let schema = compiled(json!({"type": "string"}));
    let error = validate(&schema, &val(json!(1))).unwrap_err();
    assert_eq!(error.reason(), Reason::InvalidArguments);
}

#[test]
fn an_instance_nested_deeper_than_canon_reads_is_refused_not_evaluated() {
    let schema = compiled(json!(true));
    let mut instance = tatarus_canon::Value::Null;
    for _ in 0..200 {
        instance = tatarus_canon::Value::Array(vec![instance]);
    }
    let error = validate(&schema, &instance).unwrap_err();
    assert_eq!(error.as_slice()[0].keyword, Keyword::InstanceTooDeep);
    assert_eq!(error.as_slice()[0].pointer, "");
    // At the limit it is evaluated.
    let mut at_limit = tatarus_canon::Value::Null;
    for _ in 0..126 {
        at_limit = tatarus_canon::Value::Array(vec![at_limit]);
    }
    assert!(validate(&schema, &at_limit).is_ok());
}
