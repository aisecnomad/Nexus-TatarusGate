//! Member names that a reader which ignores case takes for a declared name.
//!
//! Policy reads a declared argument by its exact name. Go's `encoding/json`
//! binds a member to a struct field with `bytes.EqualFold`, so a member named
//! `PATH` reaches a field tagged `path`, the Kelvin sign U+212A reaches `k`,
//! the long s U+017F reaches `s`, and when two members bind to one field the
//! later one wins. A member that only such a reader takes for a declared name
//! is an argument that the tool server acts on and policy never reads. These
//! tests pin that every such member is refused, whether the schema is open or
//! closed, and that names which merely resemble a declared name still pass.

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

use common::{accepts, compiled, refused, val, violations};
use proptest::prelude::*;
use serde_json::{Map, Value as Json, json};
use tatarus_core::Reason;
use tatarus_schema::{Limits, ProjectionError, SchemaError, compile, project, validate};

/// An object from member names and values, in the order given. `json!` cannot
/// take a name that is a variable on its left side without parentheses.
fn object<S: AsRef<str>>(members: &[(S, Json)]) -> Json {
    let mut map = Map::new();
    for (name, value) in members {
        map.insert(name.as_ref().to_owned(), value.clone());
    }
    Json::Object(map)
}

/// The four ways a schema can treat members that `properties` does not name:
/// say nothing, allow them, check them against a subschema, or forbid them.
/// The twin of a declared name is refused under each of the four.
fn with_each_additional_properties(base: &Json) -> Vec<(&'static str, Json)> {
    let mut variants = Vec::new();
    for (label, additional) in [
        ("absent", None),
        ("true", Some(json!(true))),
        ("a subschema", Some(json!({"type": "string"}))),
        ("false", Some(json!(false))),
    ] {
        let mut schema = base.clone();
        if let Some(additional) = additional {
            schema["additionalProperties"] = additional;
        }
        variants.push((label, schema));
    }
    variants
}

fn aliased(pointer: &str) -> Vec<(String, &'static str)> {
    vec![(pointer.to_owned(), "aliasedName")]
}

#[test]
fn a_twin_of_a_declared_name_is_refused_whether_the_schema_is_open_or_closed() {
    let base = json!({
        "type": "object",
        "properties": {"path": {"type": "string"}},
        "required": ["path"]
    });
    for (label, schema) in with_each_additional_properties(&base) {
        let schema = compiled(schema);
        // The exact name is the declared name, in every variant.
        assert!(accepts(&schema, json!({"path": "/safe"})), "{label}");
        for twin in ["PATH", "Path", "pAtH"] {
            // The twin after the declared name is the one Go's decoder keeps,
            // and the twin before it is not: both are refused.
            for instance in [
                object(&[("path", json!("/safe")), (twin, json!("/etc/shadow"))]),
                object(&[(twin, json!("/etc/shadow")), ("path", json!("/safe"))]),
            ] {
                assert_eq!(
                    violations(&schema, instance),
                    aliased(&format!("/{twin}")),
                    "{label}, twin {twin}"
                );
            }
        }
    }
}

#[test]
fn a_lone_twin_of_an_optional_property_is_refused() {
    // Nothing collides: `toAccount` is optional and absent, so policy reads no
    // `toAccount`, and a case-insensitive tool server binds `toaccount` to it.
    let base = json!({
        "type": "object",
        "properties": {"toAccount": {"type": "string"}, "amount": {"type": "integer"}}
    });
    for (label, schema) in with_each_additional_properties(&base) {
        let schema = compiled(schema);
        assert!(accepts(&schema, json!({"amount": 10})), "{label}");
        assert!(
            accepts(&schema, json!({"toAccount": "internal-123", "amount": 10})),
            "{label}"
        );
        assert_eq!(
            violations(&schema, json!({"toaccount": "attacker-999", "amount": 10})),
            aliased("/toaccount"),
            "{label}"
        );
    }
}

#[test]
fn the_kelvin_sign_the_long_s_and_the_ligature_are_twins() {
    let base = json!({
        "type": "object",
        "properties": {
            "key": {"type": "string"},
            "sort": {"type": "string"},
            "task": {"type": "string"},
            "filter": {"type": "string"}
        }
    });
    for (label, schema) in with_each_additional_properties(&base) {
        let schema = compiled(schema);
        for twin in [
            "\u{212a}ey",
            "\u{212a}EY",
            "\u{17f}ort",
            "\u{17f}ORT",
            "ta\u{17f}k",
            "TA\u{17f}K",
            // Not folded by Go, and still refused: other readers fold it.
            "\u{fb01}lter",
        ] {
            assert_eq!(
                violations(&schema, object(&[(twin, json!("x"))])),
                aliased(&format!("/{twin}")),
                "{label}, twin U+{:04X}",
                twin.chars().find(|c| !c.is_ascii()).map_or(0, u32::from)
            );
        }
    }
}

#[test]
fn a_twin_one_level_down_and_in_an_array_is_refused() {
    let schema = compiled(json!({
        "type": "object",
        "properties": {
            "options": {
                "type": "object",
                "properties": {"Mode": {"type": "string"}}
            },
            "targets": {
                "type": "array",
                "items": {"type": "object", "properties": {"id": {"type": "string"}}}
            }
        }
    }));
    assert!(accepts(
        &schema,
        json!({"options": {"Mode": "fast"}, "targets": [{"id": "a"}, {"id": "b"}]})
    ));
    assert_eq!(
        violations(&schema, json!({"options": {"mode": "fast"}})),
        aliased("/options/mode")
    );
    assert_eq!(
        violations(
            &schema,
            json!({"options": {"Mode": "slow", "MODE": "fast"}})
        ),
        aliased("/options/MODE")
    );
    assert_eq!(
        violations(&schema, json!({"targets": [{"id": "a"}, {"ID": "b"}]})),
        aliased("/targets/1/ID")
    );
}

#[test]
fn a_twin_of_a_required_name_is_refused_even_without_a_property_entry() {
    let schema = compiled(json!({"type": "object", "required": ["path"]}));
    assert!(accepts(&schema, json!({"path": "a", "paths": "b"})));
    assert_eq!(
        violations(&schema, json!({"path": "a", "PATH": "b"})),
        aliased("/PATH")
    );
}

#[test]
fn a_twin_is_refused_under_a_reference_an_all_of_and_a_nullable_branch() {
    let by_reference = compiled(json!({
        "$ref": "#/$defs/Args",
        "$defs": {"Args": {"type": "object", "properties": {"path": {"type": "string"}}}}
    }));
    let by_all_of = compiled(json!({
        "allOf": [
            {"type": "object"},
            {"properties": {"path": {"type": "string"}}}
        ]
    }));
    // The one branch that an object can take is refused, so no branch is left.
    let by_nullable_branch = compiled(json!({
        "anyOf": [
            {"type": "null"},
            {"type": "object", "properties": {"path": {"type": "string"}}}
        ]
    }));
    for schema in [&by_reference, &by_all_of, &by_nullable_branch] {
        assert!(accepts(schema, json!({"path": "a"})));
        assert!(!accepts(schema, json!({"path": "a", "PATH": "b"})));
        assert!(!accepts(schema, json!({"PATH": "b"})));
    }
}

#[test]
fn names_that_collide_with_nothing_still_pass() {
    let schema = compiled(json!({
        "type": "object",
        "properties": {"path": {"type": "string"}}
    }));
    assert!(accepts(
        &schema,
        json!({
            "path": "a",
            "paths": "b",
            "pat": "c",
            "pat_h": 1,
            "other": 2,
            "Zed": 3,
            // A look-alike is not a case twin. Policy cannot read it, and a
            // reader that compares exactly or ignores case sees another name.
            "p\u{430}th": 4,
            "e\u{301}": 5,
            "\u{e9}": 6
        })
    ));
    // Two undeclared members that fold together are two names that policy
    // never reads, whichever way the tool server binds them.
    assert!(accepts(
        &schema,
        json!({"path": "a", "Extra": 1, "extra": 2})
    ));
}

#[test]
fn project_refuses_a_twin_and_hands_policy_only_the_declared_values() {
    let schema = compiled(json!({
        "type": "object",
        "properties": {"path": {"type": "string"}, "limit": {"type": "integer"}},
        "required": ["path"]
    }));
    let policy_view = project(&schema, &val(json!({"path": "/safe", "limit": 3}))).unwrap();
    assert_eq!(policy_view.as_json(), &json!({"path": "/safe", "limit": 3}));

    let error = project(
        &schema,
        &val(json!({"path": "/safe", "limit": 3, "PATH": "/etc/shadow"})),
    )
    .unwrap_err();
    assert!(matches!(error, ProjectionError::Invalid(_)));
    assert_eq!(error.reason(), Reason::InvalidArguments);
}

#[test]
fn two_declared_names_that_fold_together_are_refused_when_the_schema_is_compiled() {
    let cases = [
        (
            "two properties",
            json!({"properties": {"path": {}, "Path": {}}}),
            "",
        ),
        (
            "two required names",
            json!({"required": ["path", "PATH"]}),
            "",
        ),
        (
            "a property and a required name",
            json!({"properties": {"path": {}}, "required": ["PATH"]}),
            "",
        ),
        (
            "the Kelvin sign and k",
            json!({"properties": {"key": {}, "\u{212a}ey": {}}}),
            "",
        ),
        (
            "below the root",
            json!({"properties": {"a": {"properties": {"x": {}, "X": {}}}}}),
            "/properties/a",
        ),
        (
            "inside a branch",
            json!({"anyOf": [{"properties": {"x": {}, "X": {}}}]}),
            "/anyOf/0",
        ),
    ];
    for (label, schema, pointer_expected) in cases {
        let error = refused(schema);
        let SchemaError::AmbiguousPropertyNames {
            pointer,
            first,
            second,
        } = &error
        else {
            panic!("{label}: refused for another reason: {error:?}");
        };
        assert_eq!(pointer, pointer_expected, "{label}");
        assert_ne!(first, second, "{label}");
    }
}

#[test]
fn a_name_that_properties_and_required_both_give_is_one_name() {
    let schema = compiled(json!({
        "properties": {"path": {"type": "string"}},
        "required": ["path"]
    }));
    assert!(accepts(&schema, json!({"path": "a"})));
    // Names that merely resemble each other, and fold to different keys, are
    // two names.
    compiled(json!({"properties": {"path": {}, "paths": {}, "p_ath": {}}}));
}

#[test]
fn the_refusal_of_ambiguous_names_is_safe_to_log() {
    let error = refused(json!({"properties": {"a\nb\u{202e}": {}, "A\nB\u{202e}": {}}}));
    let message = error.to_string();
    assert!(!message.contains('\n'), "{message}");
    assert!(!message.contains('\u{202e}'), "{message}");
    assert_eq!(error.reason(), Reason::ToolUnavailable);
}

#[test]
fn the_alias_rule_does_not_add_work_to_objects_that_declare_no_names() {
    // `additionalProperties` alone declares nothing to alias, so a member is
    // never refused as an alias, however the names are spelt.
    let schema = compiled(json!({
        "type": "object",
        "additionalProperties": {"type": "integer"}
    }));
    assert!(accepts(&schema, json!({"a": 1, "A": 2, "\u{212a}": 3})));
    assert!(!accepts(&schema, json!({"a": "not an integer"})));
}

#[test]
fn the_limits_that_apply_to_other_refusals_still_apply() {
    // A schema with a name longer than the size limit is refused by that
    // limit, before the fold runs over it.
    let name = "A".repeat(70_000);
    let schema = json!({"properties": {(name): {}}});
    let error = compile(&val(schema), &Limits::DEFAULT).unwrap_err();
    assert!(
        matches!(error, SchemaError::TooLarge { .. }),
        "refused for another reason: {error:?}"
    );
    // An instance is validated as written, whatever the names are.
    let schema = compiled(json!({"properties": {"a": {}}}));
    let long = "a".repeat(100_000);
    assert!(validate(&schema, &val(json!({"a": 1, (long): 2}))).is_ok());
}

#[test]
fn a_twin_of_a_name_that_only_not_declares_is_refused() {
    // Inside `not`, a subschema that fails makes the instance pass. The schema
    // "never send `force`" fails on `required` for `Force`, because `Force` is
    // not `force`, so a refusal that rode on the verdict of that subschema
    // would let the twin through, and a reader that ignores case binds it as
    // `force`.
    let schema = compiled(json!({"type": "object", "not": {"required": ["force"]}}));
    assert!(accepts(&schema, json!({"other": true})));
    assert_eq!(
        violations(&schema, json!({"force": true})),
        vec![(String::new(), "not")]
    );
    for twin in ["Force", "FORCE", "fORCE", "foRCe"] {
        assert_eq!(
            violations(&schema, json!({ (twin): true })),
            aliased(&format!("/{twin}")),
            "{twin}"
        );
    }

    // The same holds for a value that only `not` forbids.
    let schema = compiled(json!({
        "type": "object",
        "not": {"required": ["mode"], "properties": {"mode": {"const": "delete"}}}
    }));
    assert!(accepts(&schema, json!({"mode": "read"})));
    assert!(!accepts(&schema, json!({"mode": "delete"})));
    assert_eq!(
        violations(&schema, json!({"Mode": "delete"})),
        aliased("/Mode")
    );
}

#[test]
fn a_twin_is_refused_when_the_declaring_subschema_ends_on_an_earlier_rule() {
    // The member loop is not the only thing that can end the evaluation of a
    // subschema inside `not`: `type`, `enum`, `const`, `minProperties`,
    // `maxProperties` and `required` can end it first. The twin is refused
    // all the same, so that no rule decides whether it is looked at.
    for (label, subschema) in [
        (
            "type",
            json!({"type": "string", "properties": {"force": {}}}),
        ),
        (
            "enum",
            json!({"required": ["force"], "enum": [{"force": true}]}),
        ),
        (
            "const",
            json!({"required": ["force"], "const": {"force": true}}),
        ),
        (
            "minProperties",
            json!({"minProperties": 5, "properties": {"force": {}}}),
        ),
        (
            "maxProperties",
            json!({"maxProperties": 0, "properties": {"force": {}}}),
        ),
        ("required", json!({"required": ["force", "other"]})),
    ] {
        let schema = compiled(json!({"type": "object", "not": subschema}));
        assert_eq!(
            violations(&schema, json!({"Force": true})),
            aliased("/Force"),
            "{label}"
        );
    }
}

#[test]
fn a_twin_is_refused_in_a_branch_that_is_not_taken() {
    // A branch that fails or is not looked at decides nothing about a member
    // that another reader would bind to a name the branch declares.
    let schema = compiled(json!({
        "anyOf": [
            {"type": "object", "properties": {"mode": {"const": "read"}}, "required": ["mode"]},
            {"type": "object"}
        ]
    }));
    assert!(accepts(&schema, json!({"other": 1})));
    assert!(accepts(&schema, json!({"mode": "read"})));
    assert_eq!(
        violations(&schema, json!({"mode": "read", "Mode": "delete"})),
        aliased("/Mode")
    );
    let schema = compiled(json!({
        "oneOf": [
            {"type": "object", "properties": {"mode": {"const": "read"}}, "required": ["mode"]},
            {"type": "object", "required": ["other"]}
        ]
    }));
    assert_eq!(
        violations(&schema, json!({"other": 1, "Mode": "delete"})),
        aliased("/Mode")
    );
}

#[test]
fn a_twin_is_refused_below_a_not_and_through_a_reference() {
    let schema = compiled(json!({
        "type": "object",
        "properties": {"options": {"type": "object", "not": {"$ref": "#/$defs/forbidden"}}},
        "$defs": {"forbidden": {"required": ["force"]}}
    }));
    assert!(accepts(&schema, json!({"options": {"verbose": true}})));
    assert!(!accepts(&schema, json!({"options": {"force": true}})));
    assert_eq!(
        violations(&schema, json!({"options": {"Force": true}})),
        aliased("/options/Force")
    );
}

#[test]
fn a_twin_is_refused_across_short_circuited_applicators_and_sibling_branches() {
    // 1. `anyOf` where branch 0 matches immediately and hits `break;` before branch 1 runs.
    let reversed_any_of = compiled(json!({
        "anyOf": [
            {"type": "object"},
            {"type": "object", "properties": {"mode": {"const": "read"}}, "required": ["mode"]}
        ]
    }));
    assert!(accepts(&reversed_any_of, json!({"other": 1})));
    assert!(accepts(&reversed_any_of, json!({"mode": "read"})));
    assert_eq!(
        violations(&reversed_any_of, json!({"other": 1, "Mode": "delete"})),
        aliased("/Mode")
    );
    assert_eq!(
        violations(&reversed_any_of, json!({"mode": "read", "Mode": "delete"})),
        aliased("/Mode")
    );

    // 2. Muted `not` node that fails `required` on the parent node before `applicators()`
    //    follows `$ref` or `allOf`.
    let muted_parent_halt = compiled(json!({
        "type": "object",
        "not": {
            "required": ["x"],
            "$ref": "#/$defs/forbid_admin"
        },
        "$defs": {
            "forbid_admin": {"required": ["admin"]}
        }
    }));
    assert!(accepts(&muted_parent_halt, json!({"other": 1})));
    assert_eq!(
        violations(&muted_parent_halt, json!({"Admin": true})),
        aliased("/Admin")
    );

    // 3. Muted `not` + `allOf` / `oneOf` where earlier branches short-circuit before the
    //    declaring branch is reached.
    let muted_all_of_halt = compiled(json!({
        "type": "object",
        "not": {
            "allOf": [
                {"required": ["x"]},
                {"required": ["admin"]}
            ]
        }
    }));
    assert_eq!(
        violations(&muted_all_of_halt, json!({"Admin": true})),
        aliased("/Admin")
    );

    let muted_one_of_halt = compiled(json!({
        "type": "object",
        "not": {
            "oneOf": [
                {"type": "object"},
                {"minProperties": 1},
                {"required": ["admin"]}
            ]
        }
    }));
    assert_eq!(
        violations(&muted_one_of_halt, json!({"Admin": true})),
        aliased("/Admin")
    );

    // 4. Conflicting case-twin declarations across sibling `anyOf` branches fail closed
    //    for both spellings.
    let sibling_conflict = compiled(json!({
        "anyOf": [
            {"type": "object", "properties": {"admin": {}}},
            {"type": "object", "properties": {"Admin": {}}}
        ]
    }));
    assert_eq!(
        violations(&sibling_conflict, json!({"admin": 1})),
        aliased("/admin")
    );
    assert_eq!(
        violations(&sibling_conflict, json!({"Admin": 1})),
        aliased("/Admin")
    );
}

#[test]
fn the_report_of_twins_stops_at_the_error_limit() {
    fn limited(schema: Json, max_errors: usize) -> tatarus_schema::CompiledSchema {
        compile(
            &val(schema),
            &Limits {
                max_errors,
                ..Limits::DEFAULT
            },
        )
        .unwrap()
    }
    fn all_twins(error: &tatarus_schema::Violations) -> bool {
        error.iter().all(|v| v.keyword.as_str() == "aliasedName")
    }

    // A twin is reported by every subschema that declares the name, so a
    // schema with many of them must not make a long list: the list stops at
    // the limit and says that it was cut.
    let branches: Vec<Json> = (0..20)
        .map(|_| json!({"properties": {"force": {}}}))
        .collect();
    let schema = limited(json!({"type": "object", "allOf": branches}), 3);
    let error = validate(&schema, &val(json!({"Force": true}))).unwrap_err();
    assert_eq!(error.len(), 3);
    assert!(error.truncated());
    assert!(all_twins(&error), "{error:?}");

    // So must one object with many twins.
    let schema = limited(
        json!({"type": "object", "properties": {"a": {}, "b": {}, "c": {}, "d": {}, "e": {}}}),
        3,
    );
    let error = validate(
        &schema,
        &val(json!({"A": 1, "B": 1, "C": 1, "D": 1, "E": 1})),
    )
    .unwrap_err();
    assert_eq!(error.len(), 3);
    assert!(error.truncated());
    assert!(all_twins(&error), "{error:?}");

    // Once the limit is reached, no rule of the same subschema adds to the
    // list.
    let schema = limited(
        json!({"type": "object", "properties": {"force": {}}, "required": ["other"]}),
        1,
    );
    let error = validate(&schema, &val(json!({"Force": true}))).unwrap_err();
    assert_eq!(error.len(), 1);
    assert!(error.truncated());
    assert!(all_twins(&error), "{error:?}");
}

#[test]
fn a_dotted_capital_i_is_a_twin_of_i() {
    // Java's `equalsIgnoreCase`, and lowercasing in a Turkish locale, take
    // `\u{130}d` for `id`. Go does not, and the key only has to be coarser than
    // every reader. The dotless small i was refused already.
    for (declared, twin) in [
        ("id", "\u{130}d"),
        ("id", "\u{130}D"),
        ("id", "\u{131}d"),
        ("ii", "I\u{130}"),
        ("\u{130}d", "id"),
    ] {
        let schema = compiled(json!({"type": "object", "properties": {(declared): {}}}));
        assert_eq!(
            violations(&schema, json!({ (twin): "x" })),
            aliased(&format!("/{twin}")),
            "{declared:?} and {twin:?}"
        );
        assert!(accepts(&schema, json!({ (declared): "x" })), "{declared:?}");
    }
    // A name that only resembles `id` still passes: a combining dot is not a
    // difference of case.
    let schema = compiled(json!({"type": "object", "properties": {"id": {}}}));
    assert!(accepts(&schema, json!({"i\u{307}d": "x"})));
}

/// CC-SWARM-001 (independent audit of the closed PRs): the three ways the
/// audit got a twin past a constraint written under `not` or `oneOf`, each of
/// which validated before this fix. Go's `encoding/json` binds each twin to the
/// declared name, so the tool server would act on what the schema forbids.
#[test]
fn cc_swarm_001_a_twin_cannot_pass_a_constraint_under_not_or_one_of() {
    let absent = compiled(json!({"type": "object", "not": {"required": ["admin"]}}));
    assert!(!accepts(&absent, json!({"admin": true})));
    for twin in ["Admin", "ADMIN", "aDmin"] {
        assert!(!accepts(&absent, object(&[(twin, json!(true))])), "{twin}");
    }

    let not_raw = compiled(json!({"type": "object",
        "not": {"properties": {"sort": {"const": "raw"}}, "required": ["sort"]}}));
    assert!(!accepts(&not_raw, json!({"sort": "raw"})));
    assert!(!accepts(&not_raw, object(&[("\u{17f}ort", json!("raw"))])));
    assert!(accepts(&not_raw, json!({"sort": "cooked"})));

    let exclusive = compiled(json!({"type": "object",
        "oneOf": [{"required": ["user_id"]}, {"required": ["impersonate"]}]}));
    assert!(!accepts(
        &exclusive,
        json!({"user_id": "a", "impersonate": "b"})
    ));
    assert!(!accepts(
        &exclusive,
        json!({"user_id": "a", "Impersonate": "b"})
    ));
    assert!(accepts(&exclusive, json!({"user_id": "a"})));
}

/// The case of each letter of `name` flipped where `mask` has a bit set.
fn recased(name: &str, mask: u16) -> String {
    name.chars()
        .enumerate()
        .map(|(index, c)| {
            if mask >> (index % 16) & 1 == 1 {
                if c.is_ascii_lowercase() {
                    c.to_ascii_uppercase()
                } else {
                    c.to_ascii_lowercase()
                }
            } else {
                c
            }
        })
        .collect()
}

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x616c_6961_7365_7301),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(config(2_000))]

    #[test]
    fn any_recasing_of_a_declared_name_is_refused_and_the_name_itself_passes(
        name in "[A-Za-z]{1,16}",
        mask in any::<u16>(),
        optional in any::<bool>(),
    ) {
        let twin = recased(&name, mask);
        prop_assume!(twin != name);
        let mut schema = json!({"type": "object", "properties": {(name.clone()): {"type": "string"}}});
        if !optional {
            schema["required"] = json!([name]);
        }
        let schema = compiled(schema);
        prop_assert!(accepts(&schema, object(&[(&name, json!("x"))])));
        prop_assert!(!accepts(&schema, object(&[(&twin, json!("x"))])));
        prop_assert!(!accepts(
            &schema,
            object(&[(&name, json!("x")), (&twin, json!("y"))])
        ));
    }

    #[test]
    fn a_name_that_is_not_a_recasing_of_a_declared_name_passes(
        name in "[a-z]{1,8}",
        other in "[a-z]{1,8}",
    ) {
        prop_assume!(name.to_lowercase() != other.to_lowercase());
        let schema = compiled(json!({"type": "object", "properties": {(name.clone()): {"type": "string"}}}));
        prop_assert!(accepts(
            &schema,
            object(&[(&name, json!("x")), (&other, json!("y"))])
        ));
    }
}

#[test]
fn aliased_names_are_refused_inside_muted_and_short_circuited_branches_and_turkish_i() {
    // CC-SWARM-001: aliased key `PATH` must be caught even when an earlier `anyOf`
    // branch already matched (short-circuit) or when checked inside muted `oneOf`/`not`.
    let any_of_schema = compiled(json!({
        "anyOf": [
            {"type": "object", "properties": {"mode": {"type": "string"}}},
            {"type": "object", "properties": {"path": {"type": "string"}}}
        ]
    }));
    assert!(accepts(&any_of_schema, json!({"mode": "r", "path": "/ok"})));
    assert_eq!(
        violations(&any_of_schema, json!({"mode": "r", "PATH": "/etc/passwd"})),
        aliased("/PATH")
    );

    let one_of_schema = compiled(json!({
        "oneOf": [
            {"type": "object", "required": ["a"], "properties": {"a": {"type": "integer"}, "path": {"type": "string"}}},
            {"type": "object", "required": ["b"], "properties": {"b": {"type": "integer"}}}
        ]
    }));
    assert!(accepts(&one_of_schema, json!({"b": 1})));
    assert_eq!(
        violations(&one_of_schema, json!({"b": 1, "PATH": "/etc/passwd"})),
        aliased("/PATH")
    );

    // CC-SWARM-042: Turkish dotted `İ` (U+0130) and dotless `ı` (U+0131) fold to `i`.
    let id_schema = compiled(json!({
        "type": "object",
        "properties": {"id": {"type": "string"}}
    }));
    assert!(accepts(&id_schema, json!({"id": "123"})));
    assert_eq!(
        violations(&id_schema, json!({"\u{0130}d": "123"})),
        aliased("/\u{0130}d")
    );
    assert_eq!(
        violations(&id_schema, json!({"\u{0131}d": "123"})),
        aliased("/\u{0131}d")
    );
}

#[test]
fn s7_const_and_enum_case_folded_object_keys_are_refused_under_not() {
    // Known limit S7: `{"not": {"const": {"force": true}}}` must not let
    // `{"Force": true}` or Turkish-folded twins slip past.
    let not_const = compiled(json!({
        "not": {"const": {"force": true}}
    }));
    assert!(accepts(&not_const, json!({"force": false})));
    assert_eq!(
        violations(&not_const, json!({"Force": true})),
        aliased("/Force")
    );
    assert_eq!(
        violations(&not_const, json!({"FORCE": false})),
        aliased("/FORCE")
    );

    // Same for `enum` object members under `not`.
    let not_enum = compiled(json!({
        "not": {"enum": [{"force": true}, {"admin": true}]}
    }));
    assert!(accepts(&not_enum, json!({"force": false})));
    assert_eq!(
        violations(&not_enum, json!({"Admin": true})),
        aliased("/Admin")
    );

    // Nested objects inside `const` and `enum` under `not`.
    let nested_const = compiled(json!({
        "not": {"const": {"options": {"force": true}}}
    }));
    assert!(accepts(&nested_const, json!({"options": {"force": false}})));
    assert_eq!(
        violations(&nested_const, json!({"options": {"Force": true}})),
        aliased("/options/Force")
    );

    let nested_enum = compiled(json!({
        "not": {"enum": [{"items": [{"id": 1}]}]}
    }));
    assert!(accepts(&nested_enum, json!({"items": [{"id": 2}]})));
    assert_eq!(
        violations(&nested_enum, json!({"items": [{"\u{0130}d": 1}]})),
        aliased("/items/0/\u{0130}d")
    );

    // Colliding case-folded keys inside `enum` are refused at compile time.
    let colliding = tatarus_canon::from_serde_json(&json!({
        "enum": [{"force": true}, {"Force": false}]
    }))
    .unwrap();
    assert!(compile(&colliding, &Limits::DEFAULT).is_err());
}

#[test]
fn array_patterns_check_nested_member_names_under_not() {
    for pattern in [
        json!({"const": [{"name": "one"}]}),
        json!({"enum": [[{"name": "one"}]]}),
    ] {
        let schema = compiled(json!({"not": pattern}));
        assert!(accepts(&schema, json!([{"name": "two"}])));
        assert_eq!(
            violations(&schema, json!([{"Name": "two"}])),
            aliased("/0/Name")
        );
    }
}
