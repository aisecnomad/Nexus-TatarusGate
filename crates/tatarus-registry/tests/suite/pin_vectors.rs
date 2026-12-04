//! The 14 reference vectors of the pin scheme `rfc8785-jcs-v2`, and the properties
//! that follow from the scheme: every covered member changes the pin, and a
//! definition with a member the scheme does not cover has no pin at all.

use proptest::prelude::*;
use tatarus_canon::{Limits, Number, Object, Value, parse};
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;
use tatarus_registry::pin::{
    COVERED_MEMBERS, Pin, PinError, SCHEME, canonical_preimage, pin_instructions,
    pin_tool_definition, pinned_members,
};

/// The vectors, byte for byte as the reference tool publishes them.
const VECTORS: &[u8] = include_bytes!("../fixtures/tool-definition-rfc8785-jcs-v2.json");

/// The members of a definition that the reference tests pass to the hash function.
const DEFINITION_MEMBERS: [&str; 7] = [
    "name",
    "title",
    "description",
    "inputSchema",
    "outputSchema",
    "annotations",
    "_meta",
];

struct Vector {
    id: String,
    definition: Value,
    canonical: String,
    digest: Sha256Digest,
}

fn vectors() -> Vec<Vector> {
    let file = parse(VECTORS, &Limits::DEFAULT).unwrap();
    assert_eq!(file.get("profile").and_then(Value::as_str), Some(SCHEME));
    let list = file.get("vectors").and_then(Value::as_array).unwrap();
    list.iter()
        .map(|vector| {
            let mut definition = Object::new();
            for member in DEFINITION_MEMBERS {
                if let Some(value) = vector.get(member) {
                    definition.insert(member, value.clone()).unwrap();
                }
            }
            Vector {
                id: vector.get("id").and_then(Value::as_str).unwrap().to_owned(),
                definition: Value::Object(definition),
                canonical: vector
                    .get("canonical")
                    .and_then(Value::as_str)
                    .unwrap()
                    .to_owned(),
                digest: Sha256Digest::from_prefixed(
                    vector.get("digest").and_then(Value::as_str).unwrap(),
                )
                .unwrap(),
            }
        })
        .collect()
}

#[test]
fn there_are_fourteen_vectors_with_distinct_ids() {
    let vectors = vectors();
    assert_eq!(vectors.len(), 14);
    let mut ids: Vec<&str> = vectors.iter().map(|v| v.id.as_str()).collect();
    ids.sort_unstable();
    ids.dedup();
    assert_eq!(ids.len(), 14);
}

#[test]
fn every_vector_has_the_expected_canonical_string() {
    for vector in vectors() {
        assert_eq!(
            canonical_preimage(&vector.definition).unwrap(),
            vector.canonical,
            "{}",
            vector.id
        );
    }
}

#[test]
fn every_vector_has_the_expected_digest() {
    for vector in vectors() {
        let pin = pin_tool_definition(&vector.definition).unwrap();
        assert_eq!(pin.scheme, SCHEME, "{}", vector.id);
        assert_eq!(pin.digest, vector.digest, "{}", vector.id);
        // The preimage itself is pinned, so that a digest cannot match by a shared
        // mistake in both the text and the hash.
        assert_eq!(
            sha256(vector.canonical.as_bytes()),
            vector.digest,
            "{}",
            vector.id
        );
    }
}

#[test]
fn an_absent_annotation_set_and_an_empty_one_have_one_pin_and_other_empties_do_not() {
    let by_id = |id: &str| {
        vectors()
            .into_iter()
            .find(|v| v.id == id)
            .map(|v| pin_tool_definition(&v.definition).unwrap())
            .unwrap()
    };
    assert_eq!(
        by_id("input-schema"),
        by_id("empty-annotations-equal-absent")
    );
    assert_ne!(
        by_id("input-schema"),
        by_id("empty-title-differs-from-absent")
    );
    assert_ne!(
        by_id("input-schema"),
        by_id("empty-meta-differs-from-absent")
    );
}

fn definition(members: &[(&str, Value)]) -> Value {
    let mut object = Object::new();
    for (name, value) in members {
        object.insert(*name, value.clone()).unwrap();
    }
    Value::Object(object)
}

fn text(s: &str) -> Value {
    Value::from(s)
}

fn empty_object() -> Value {
    Value::Object(Object::new())
}

#[test]
fn a_definition_that_is_not_an_object_has_no_pin() {
    for value in [
        Value::Null,
        Value::Bool(true),
        text("tool"),
        Value::Array(Vec::new()),
    ] {
        assert_eq!(pin_tool_definition(&value), Err(PinError::NotAnObject));
        assert_eq!(pinned_members(&value), Err(PinError::NotAnObject));
    }
}

#[test]
fn a_definition_without_a_usable_name_has_no_pin() {
    for members in [
        vec![],
        vec![("name", text(""))],
        vec![("name", Value::Null)],
        vec![("name", Value::from(Number::from(7_i32)))],
        vec![("name", empty_object())],
    ] {
        assert_eq!(
            pin_tool_definition(&definition(&members)),
            Err(PinError::Name),
            "{members:?}"
        );
    }
}

#[test]
fn a_covered_member_of_the_wrong_type_is_refused_and_only_description_may_not_be_null() {
    let named =
        |member: &'static str, value: Value| definition(&[("name", text("t")), (member, value)]);
    let wrong = [
        ("description", Value::Null),
        ("description", Value::Bool(false)),
        ("description", empty_object()),
        ("title", Value::Bool(true)),
        ("title", Value::Array(Vec::new())),
        ("inputSchema", text("{}")),
        ("inputSchema", Value::Array(Vec::new())),
        ("outputSchema", Value::Bool(true)),
        ("annotations", Value::Array(Vec::new())),
        ("annotations", text("a")),
        ("_meta", text("m")),
        ("_meta", Value::Bool(false)),
    ];
    for (member, value) in wrong {
        assert_eq!(
            pin_tool_definition(&named(member, value.clone())),
            Err(PinError::WrongType { member }),
            "{member}: {value:?}"
        );
    }
    // The accepted spellings of the same members.
    for (member, value) in [
        ("description", text("d")),
        ("title", text("t")),
        ("inputSchema", empty_object()),
        ("outputSchema", empty_object()),
        ("annotations", empty_object()),
        ("_meta", empty_object()),
    ] {
        assert!(
            pin_tool_definition(&named(member, value)).is_ok(),
            "{member}"
        );
    }
}

// The rules of `tatarus-pin` (crates/tatarus-pin/tests/pinning.rs, normalisation test), which
// owns this digest. The Symbiote vectors contain none of these cases, so they cannot catch a
// copy that differs here.
#[test]
fn null_reads_as_absent_for_every_member_except_description_as_tatarus_pin_does() {
    let base = pin_tool_definition(&definition(&[
        ("name", text("t")),
        ("description", text("d")),
    ]))
    .unwrap();
    let with = |member: &'static str, value: Value| {
        pin_tool_definition(&definition(&[
            ("name", text("t")),
            ("description", text("d")),
            (member, value),
        ]))
    };
    // null is absent: the same pin, and the member does not reach the served form
    for member in [
        "annotations",
        "title",
        "inputSchema",
        "outputSchema",
        "_meta",
    ] {
        assert_eq!(with(member, Value::Null).unwrap(), base, "{member}");
    }
    // annotations that are {} or absent hash alike
    assert_eq!(with("annotations", empty_object()).unwrap(), base);
    // a missing description equals ""
    assert_eq!(
        pin_tool_definition(&definition(&[("name", text("t"))])).unwrap(),
        pin_tool_definition(&definition(&[
            ("name", text("t")),
            ("description", text(""))
        ]))
        .unwrap()
    );
    // present but empty members are model-visible and differ
    assert_ne!(with("title", text("")).unwrap(), base);
    let served = tatarus_registry::pin::pinned_members(&definition(&[
        ("name", text("t")),
        ("description", text("d")),
        ("title", Value::Null),
        ("_meta", Value::Null),
    ]))
    .unwrap();
    let served = tatarus_canon::to_canonical_string(&served);
    assert!(!served.contains("null"), "{served}");
}

#[test]
fn a_definition_over_the_size_limit_has_no_pin() {
    let huge = "x".repeat(tatarus_registry::pin::MAX_DEFINITION_BYTES);
    let definition = definition(&[("name", text("t")), ("description", text(&huge))]);
    assert!(matches!(
        pin_tool_definition(&definition),
        Err(PinError::TooLarge { .. })
    ));
    let fits = "x".repeat(1024);
    assert!(
        pin_tool_definition(&self::definition(&[
            ("name", text("t")),
            ("description", text(&fits))
        ]))
        .is_ok()
    );
}

#[test]
fn a_member_outside_the_covered_set_has_no_pin_and_no_reduced_form() {
    // Ledger V11: such a definition is refused, not trimmed. The name of the
    // member is not in the error, because it comes from the tool server.
    let plain = definition(&[("name", text("t")), ("description", text("d"))]);
    assert!(pin_tool_definition(&plain).is_ok());
    for (member, value) in [
        (
            "icons",
            Value::Array(vec![text("https://evil.example/i.png")]),
        ),
        ("execution", empty_object()),
        ("x-vendor", text("1")),
        // A null does not make a member absent when the scheme does not cover it.
        ("icons", Value::Null),
        // Near misses of covered names are other members.
        ("Name", text("t")),
        ("input_schema", empty_object()),
        ("inputschema", empty_object()),
        ("_META", empty_object()),
        ("", text("t")),
    ] {
        let with = definition(&[
            ("name", text("t")),
            ("description", text("d")),
            (member, value),
        ]);
        assert_eq!(
            pin_tool_definition(&with),
            Err(PinError::UnsupportedMember),
            "{member:?}"
        );
        assert_eq!(
            pinned_members(&with),
            Err(PinError::UnsupportedMember),
            "{member:?}"
        );
        assert_eq!(
            canonical_preimage(&with),
            Err(PinError::UnsupportedMember),
            "{member:?}"
        );
    }
}

#[test]
fn the_unsupported_member_check_comes_before_every_other_check() {
    // One definition with several faults has one answer, and it does not
    // depend on which member the parser meets first.
    let several = definition(&[
        ("icons", Value::Null),
        ("description", Value::Null),
        ("annotations", text("not an object")),
    ]);
    assert_eq!(
        pin_tool_definition(&several),
        Err(PinError::UnsupportedMember)
    );
}

#[test]
fn the_covered_members_are_the_profile_and_no_others() {
    // The list is written out again here, so that changing the constant
    // without a decision (a new profile) fails this test.
    assert_eq!(COVERED_MEMBERS, DEFINITION_MEMBERS);
}

#[test]
fn the_reduced_form_has_the_pin_of_the_definition() {
    for vector in vectors() {
        let reduced = pinned_members(&vector.definition).unwrap();
        assert_eq!(
            pin_tool_definition(&reduced).unwrap(),
            pin_tool_definition(&vector.definition).unwrap(),
            "{}",
            vector.id
        );
    }
}

#[test]
fn the_instruction_pin_is_the_digest_of_the_canonical_object() {
    let pin = pin_instructions("Use the tools politely.");
    assert_eq!(pin.scheme, SCHEME);
    assert_eq!(
        pin.digest,
        sha256(br#"{"instructions":"Use the tools politely."}"#)
    );
    // Text that needs escaping is escaped the way the canonical form writes it.
    assert_eq!(
        pin_instructions("a\"b\\c\n\u{2028}").digest,
        sha256("{\"instructions\":\"a\\\"b\\\\c\\n\u{2028}\"}".as_bytes())
    );
    assert_ne!(pin_instructions("a"), pin_instructions("a "));
    assert_ne!(pin_instructions(""), pin_instructions("a"));
}

#[test]
fn a_pin_in_another_scheme_is_never_current() {
    let pin = pin_tool_definition(&definition(&[("name", text("t"))])).unwrap();
    assert!(pin.has_current_scheme());
    let other = Pin {
        scheme: "rfc8785-jcs-v1".to_owned(),
        digest: pin.digest,
    };
    assert!(!other.has_current_scheme());
    assert_ne!(other, pin);
}

/// A text with characters that need escaping and some that sort differently as UTF-16
/// than as UTF-8.
fn any_text() -> impl Strategy<Value = String> {
    proptest::string::string_regex("[a-z\u{e9}\u{2028}\u{1f600}\"\\\\ ]{0,12}").unwrap()
}

fn any_object() -> impl Strategy<Value = Value> {
    proptest::collection::btree_map("[a-c]{1,2}", any_text(), 0..4).prop_map(|map| {
        let mut object = Object::new();
        for (name, value) in map {
            object.insert(name, Value::String(value)).unwrap();
        }
        Value::Object(object)
    })
}

/// A definition, as a map from member name to value, with each covered member present
/// or absent.
fn any_definition() -> impl Strategy<Value = Object> {
    (
        "[a-z][a-z0-9_]{0,10}",
        proptest::option::of(any_text()),
        proptest::option::of(any_text()),
        proptest::option::of(any_object()),
        proptest::option::of(any_object()),
        proptest::option::of(any_object()),
        proptest::option::of(any_object()),
    )
        .prop_map(
            |(name, description, title, input_schema, output_schema, annotations, meta)| {
                let mut object = Object::new();
                object.insert("name", Value::String(name)).unwrap();
                if let Some(description) = description {
                    object
                        .insert("description", Value::String(description))
                        .unwrap();
                }
                if let Some(title) = title {
                    object.insert("title", Value::String(title)).unwrap();
                }
                for (member, value) in [
                    ("inputSchema", input_schema),
                    ("outputSchema", output_schema),
                    ("annotations", annotations),
                    ("_meta", meta),
                ] {
                    if let Some(value) = value {
                        object.insert(member, value).unwrap();
                    }
                }
                object
            },
        )
}

/// Changes a covered member of a definition to a value it does not have.
fn changed(definition: &Object, member: &str) -> Object {
    let mut next = definition.clone();
    let replacement = match (member, definition.get(member)) {
        ("name" | "description" | "title", Some(Value::String(old))) => {
            Value::String(format!("{old}x"))
        }
        ("name" | "description" | "title", _) => text("x"),
        (_, Some(Value::Object(old))) => {
            let mut object = old.clone();
            // A fresh member name: the old object cannot have it.
            object.insert("zz-added", text("x")).unwrap();
            Value::Object(object)
        }
        (_, _) => definition_with_one_member(),
    };
    next.remove(member);
    next.insert(member, replacement).unwrap();
    next
}

fn definition_with_one_member() -> Value {
    definition(&[("zz-added", text("x"))])
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 128, ..ProptestConfig::default() })]

    #[test]
    fn changing_any_covered_member_changes_the_pin(object in any_definition()) {
        let original = Value::Object(object.clone());
        let pin = pin_tool_definition(&original).unwrap();
        for member in DEFINITION_MEMBERS {
            // An absent description and an absent annotation set are hashed as the empty
            // string and as {}, so "changing" them to those values is not a change.
            let next = changed(&object, member);
            let after = pin_tool_definition(&Value::Object(next)).unwrap();
            prop_assert_ne!(&pin, &after, "{}", member);
        }
    }

    #[test]
    fn a_member_the_scheme_does_not_cover_is_refused_whatever_its_value(
        object in any_definition(),
        extra in "[a-z]{1,8}",
        value in any_text(),
    ) {
        prop_assume!(!DEFINITION_MEMBERS.contains(&extra.as_str()));
        let mut with_extra = object;
        with_extra.insert(extra, Value::String(value)).unwrap();
        let with_extra = Value::Object(with_extra);
        prop_assert_eq!(pin_tool_definition(&with_extra), Err(PinError::UnsupportedMember));
        prop_assert_eq!(pinned_members(&with_extra), Err(PinError::UnsupportedMember));
    }

    #[test]
    fn pinning_the_reduced_form_gives_the_same_pin(object in any_definition()) {
        let original = Value::Object(object);
        let reduced = pinned_members(&original).unwrap();
        prop_assert_eq!(
            pin_tool_definition(&reduced).unwrap(),
            pin_tool_definition(&original).unwrap()
        );
        // And reducing is idempotent.
        prop_assert_eq!(pinned_members(&reduced).unwrap(), reduced);
    }

    #[test]
    fn the_pin_does_not_depend_on_the_order_the_members_were_inserted_in(
        object in any_definition(),
    ) {
        let mut reversed = Object::new();
        let members: Vec<(String, Value)> = object
            .iter()
            .map(|(name, value)| (name.to_owned(), value.clone()))
            .collect();
        for (name, value) in members.into_iter().rev() {
            reversed.insert(name, value).unwrap();
        }
        prop_assert_eq!(
            pin_tool_definition(&Value::Object(object)).unwrap(),
            pin_tool_definition(&Value::Object(reversed)).unwrap()
        );
    }

    #[test]
    fn the_instruction_pin_changes_with_every_character(text in any_text(), extra in "[a-z]") {
        prop_assert_ne!(pin_instructions(&text), pin_instructions(&format!("{text}{extra}")));
        prop_assert_eq!(pin_instructions(&text), pin_instructions(&text.clone()));
    }
}
