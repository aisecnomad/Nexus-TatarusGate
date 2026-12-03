//! Properties over generated schemas and instances: what `project` hands to
//! policy always has the type that `policy_type` promises, a projection never
//! succeeds on arguments that validation refuses, and nothing that an
//! instance holds is echoed by an error.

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

use common::val;
use proptest::prelude::*;
use serde_json::{Map, Value as Json, json};
use tatarus_canon::from_serde_json;
use tatarus_schema::{
    Limits, PolicyType, ProjectionError, compile, policy_type, project, to_cedar_type, validate,
};

/// A string that stands for a secret in the arguments. No message, and no
/// debug output, may repeat it.
const SECRET: &str = "hunter2-SECRET-0xC0FFEE";

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7311),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

// ---- Generated schemas -----------------------------------------------------

/// What a property of a generated schema says about its value.
#[derive(Debug, Clone)]
enum Kind {
    Str,
    Bool,
    Int,
    Num,
    Mode,
    Tags,
    NullableStr,
    /// `"type": ["string", "integer"]`: policy cannot read it.
    Union,
    Record(Vec<Field>, bool),
}

#[derive(Debug, Clone)]
struct Field {
    name: String,
    kind: Kind,
    required: bool,
}

/// Names that exercise every rule for a Cedar attribute: plain, reserved,
/// reserved by this crate, not an identifier, and not ASCII.
const NAMES: &[&str] = &[
    "a",
    "b",
    "c",
    "amount",
    "tags",
    "if",
    "principal",
    "__x",
    "user-id",
    "n\u{e9}",
];

fn leaf() -> impl Strategy<Value = Kind> {
    prop_oneof![
        Just(Kind::Str),
        Just(Kind::Bool),
        Just(Kind::Int),
        Just(Kind::Num),
        Just(Kind::Mode),
        Just(Kind::Tags),
        Just(Kind::NullableStr),
        Just(Kind::Union),
    ]
}

fn fields(inner: BoxedStrategy<Kind>) -> impl Strategy<Value = Vec<Field>> {
    proptest::collection::vec(
        (proptest::sample::select(NAMES), inner, any::<bool>()),
        0..5,
    )
    .prop_map(|members| {
        let mut seen = std::collections::BTreeSet::new();
        members
            .into_iter()
            .filter(|(name, _, _)| seen.insert(*name))
            .map(|(name, kind, required)| Field {
                name: name.to_owned(),
                kind,
                required,
            })
            .collect()
    })
}

fn kind() -> BoxedStrategy<Kind> {
    leaf()
        .prop_recursive(3, 12, 4, |inner| {
            (fields(inner), any::<bool>()).prop_map(|(fields, closed)| Kind::Record(fields, closed))
        })
        .boxed()
}

/// A root schema: always a record.
fn root() -> impl Strategy<Value = Kind> {
    (fields(kind()), any::<bool>()).prop_map(|(fields, closed)| Kind::Record(fields, closed))
}

fn schema_of(kind: &Kind) -> Json {
    match kind {
        Kind::Str => json!({"type": "string", "maxLength": 20}),
        Kind::Bool => json!({"type": "boolean"}),
        Kind::Int => json!({"type": "integer"}),
        Kind::Num => json!({"type": "number"}),
        Kind::Mode => json!({"enum": ["fast", "slow"]}),
        Kind::Tags => json!({"type": "array", "items": {"type": "string"}}),
        Kind::NullableStr => json!({"anyOf": [{"type": "string"}, {"type": "null"}]}),
        Kind::Union => json!({"type": ["string", "integer"]}),
        Kind::Record(fields, closed) => {
            let mut properties = Map::new();
            let mut required = Vec::new();
            for field in fields {
                properties.insert(field.name.clone(), schema_of(&field.kind));
                if field.required {
                    required.push(Json::String(field.name.clone()));
                }
            }
            let mut schema = json!({
                "type": "object",
                "properties": properties,
                "required": required
            });
            if *closed {
                schema["additionalProperties"] = json!(false);
            }
            schema
        }
    }
}

// ---- Generated instances ---------------------------------------------------

fn text() -> impl Strategy<Value = Json> {
    prop_oneof![
        Just(json!("")),
        Just(json!("abc")),
        Just(json!("fast")),
        Just(json!("slow")),
        Just(json!(SECRET)),
        Just(json!("x".repeat(30))),
    ]
}

fn integer() -> impl Strategy<Value = Json> {
    prop_oneof![
        (-5i64..5).prop_map(|n| json!(n)),
        Just(json!(9_007_199_254_740_991_i64)),
        Just(json!(-9_007_199_254_740_991_i64)),
        any::<i32>().prop_map(|n| json!(n)),
        // Whole numbers that JSON Schema calls integers and that no `Long`
        // holds exactly.
        Just(json!(1e300)),
        Just(json!(-1e20)),
    ]
}

fn number() -> impl Strategy<Value = Json> {
    prop_oneof![
        integer(),
        Just(json!(0.5)),
        Just(json!(500.5)),
        Just(json!(-2.25)),
        Just(json!(0.12345)),
        Just(json!(1e-7)),
        Just(json!(1e300)),
        Just(json!(123_456.789)),
    ]
}

/// A value of any shape: mostly the wrong one for a property.
fn anything() -> impl Strategy<Value = Json> {
    let leaf = prop_oneof![
        Just(Json::Null),
        any::<bool>().prop_map(Json::Bool),
        text(),
        number()
    ];
    leaf.prop_recursive(2, 8, 3, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..3).prop_map(Json::Array),
            proptest::collection::vec((proptest::sample::select(NAMES), inner), 0..3).prop_map(
                |members| Json::Object(
                    members
                        .into_iter()
                        .map(|(name, member)| (name.to_owned(), member))
                        .collect()
                )
            ),
        ]
    })
}

/// A value for `kind`: usually one that the schema accepts, sometimes not.
fn instance_for(kind: &Kind) -> BoxedStrategy<Json> {
    prop_oneof![19 => valid_for(kind), 1 => anything()].boxed()
}

fn valid_for(kind: &Kind) -> BoxedStrategy<Json> {
    match kind {
        Kind::Str => text().boxed(),
        Kind::Bool => any::<bool>().prop_map(Json::Bool).boxed(),
        Kind::Int => integer().boxed(),
        Kind::Num => number().boxed(),
        Kind::Mode => prop_oneof![Just(json!("fast")), Just(json!("slow"))].boxed(),
        Kind::Tags => proptest::collection::vec(text(), 0..4)
            .prop_map(Json::Array)
            .boxed(),
        Kind::NullableStr => prop_oneof![text(), Just(Json::Null)].boxed(),
        Kind::Union => prop_oneof![text(), integer()].boxed(),
        Kind::Record(fields, _) => {
            let members: Vec<_> = fields
                .iter()
                .map(|field| {
                    (
                        Just(field.name.clone()),
                        proptest::option::weighted(0.9, instance_for(&field.kind)),
                    )
                })
                .collect();
            (members, proptest::option::weighted(0.3, text()))
                .prop_map(|(members, extra)| {
                    let mut object = Map::new();
                    for (name, member) in members {
                        if let Some(member) = member {
                            object.insert(name, member);
                        }
                    }
                    if let Some(extra) = extra {
                        object.insert("undeclared".to_owned(), extra);
                    }
                    Json::Object(object)
                })
                .boxed()
        }
    }
}

fn case() -> impl Strategy<Value = (Kind, Json)> {
    root().prop_flat_map(|root| {
        let instance = instance_for(&root);
        (Just(root), instance)
    })
}

// ---- The checker -----------------------------------------------------------

/// Whether `value` has the type `ty`, as Cedar reads a context in JSON. This
/// is written apart from the code that builds the value, from the rules in the
/// documentation of `PolicyInput`.
fn conforms(ty: &PolicyType, value: &Json) -> bool {
    match (ty, value) {
        (PolicyType::String, Json::String(_)) | (PolicyType::Bool, Json::Bool(_)) => true,
        (PolicyType::Long, Json::Number(number)) => number.is_i64(),
        (PolicyType::Decimal, Json::Object(extension)) => is_decimal_extension(extension),
        (PolicyType::Set(element), Json::Array(items)) => {
            items.iter().all(|item| conforms(element, item))
        }
        (PolicyType::Record(fields), Json::Object(map)) => {
            map.keys()
                .all(|key| fields.iter().any(|(name, _, _)| name == key))
                && fields
                    .iter()
                    .all(|(name, ty, required)| match map.get(name) {
                        Some(member) => conforms(ty, member),
                        None => !required,
                    })
        }
        (
            PolicyType::String
            | PolicyType::Bool
            | PolicyType::Long
            | PolicyType::Decimal
            | PolicyType::Set(_)
            | PolicyType::Record(_),
            Json::Null
            | Json::Bool(_)
            | Json::Number(_)
            | Json::String(_)
            | Json::Array(_)
            | Json::Object(_),
        ) => false,
    }
}

/// `{"__extn": {"fn": "decimal", "arg": "<digits>.<four digits>"}}`, exactly.
fn is_decimal_extension(extension: &Map<String, Json>) -> bool {
    let Some(Json::Object(call)) = extension.get("__extn") else {
        return false;
    };
    let Some(Json::String(arg)) = call.get("arg") else {
        return false;
    };
    let digits = arg.strip_prefix('-').unwrap_or(arg);
    extension.len() == 1
        && call.len() == 2
        && call.get("fn") == Some(&json!("decimal"))
        && digits.split_once('.').is_some_and(|(whole, fraction)| {
            !whole.is_empty()
                && whole.bytes().all(|b| b.is_ascii_digit())
                && fraction.len() == 4
                && fraction.bytes().all(|b| b.is_ascii_digit())
        })
}

proptest! {
    #![proptest_config(config(1024))]

    #[test]
    fn what_policy_reads_has_the_promised_type_and_comes_from_valid_arguments(
        (root, instance) in case()
    ) {
        let schema = compile(&val(schema_of(&root)), &Limits::DEFAULT).unwrap();
        let arguments = from_serde_json(&instance).unwrap();
        let validated = validate(&schema, &arguments);
        let projected = project(&schema, &arguments);
        match projected {
            Ok(input) => {
                prop_assert!(validated.is_ok(), "projected arguments that validation refuses");
                prop_assert!(
                    conforms(&policy_type(&schema), input.as_json()),
                    "{} does not have the type {}",
                    input.as_json(),
                    to_cedar_type(&policy_type(&schema))
                );
            }
            Err(ProjectionError::Invalid(violations)) => {
                prop_assert_eq!(Some(violations), validated.err());
            }
            // The arguments are valid, and policy cannot have them exactly.
            Err(ProjectionError::Decimal { .. } | ProjectionError::LongOutOfRange { .. }) => {
                prop_assert!(validated.is_ok());
            }
            // Neither can follow from valid arguments of an object schema:
            // the root is an object, and every type was proved by validation.
            Err(error @ (ProjectionError::NotAnObject | ProjectionError::TypeMismatch { .. })) => {
                prop_assert!(false, "valid arguments gave {error}");
            }
        }
    }

    #[test]
    fn projection_is_deterministic_and_leaves_the_arguments_alone((root, instance) in case()) {
        let schema = compile(&val(schema_of(&root)), &Limits::DEFAULT).unwrap();
        let arguments = from_serde_json(&instance).unwrap();
        let before = arguments.clone();
        let first = project(&schema, &arguments);
        let second = project(&schema, &arguments);
        prop_assert_eq!(first, second);
        prop_assert_eq!(arguments, before);
    }

    #[test]
    fn nothing_the_arguments_hold_is_echoed_by_a_message_or_a_debug_print(
        (root, instance) in case()
    ) {
        let schema = compile(&val(schema_of(&root)), &Limits::DEFAULT).unwrap();
        let arguments = from_serde_json(&instance).unwrap();
        match project(&schema, &arguments) {
            Ok(input) => {
                let shown = format!("{input:?}");
                prop_assert!(!shown.contains(SECRET));
            },
            Err(error) => {
                prop_assert!(!error.to_string().contains(SECRET));
                let shown = format!("{error:?}");
                prop_assert!(!shown.contains(SECRET));
            }
        }
        if let Err(violations) = validate(&schema, &arguments) {
            prop_assert!(!violations.to_string().contains(SECRET));
            let shown = format!("{violations:?}");
            prop_assert!(!shown.contains(SECRET));
        }
    }

    #[test]
    fn the_cedar_type_of_a_generated_schema_is_well_formed(root in root()) {
        let schema = compile(&val(schema_of(&root)), &Limits::DEFAULT).unwrap();
        let text = to_cedar_type(&policy_type(&schema));
        // Braces and angle brackets balance, and every quote is closed, so
        // that no attribute name can have ended the literal.
        let mut depth = 0_i32;
        let mut in_name = false;
        let mut escaped = false;
        for c in text.chars() {
            if in_name {
                match (escaped, c) {
                    (true, _) => escaped = false,
                    (false, '\\') => escaped = true,
                    (false, '"') => in_name = false,
                    (false, _) => {}
                }
                continue;
            }
            match c {
                '"' => in_name = true,
                '{' | '<' => depth += 1,
                '}' | '>' => depth -= 1,
                _ => {}
            }
            prop_assert!(depth >= 0, "{text}");
        }
        prop_assert!(!in_name && depth == 0, "{text}");
    }
}

// ---- Arbitrary schemas -----------------------------------------------------

/// Every keyword that the subset implements, as a schema may spell it at the
/// top of a subschema. A schema that compiles may hold nothing else.
const IMPLEMENTED: &[&str] = &[
    "$schema",
    "$ref",
    "$defs",
    "definitions",
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "minProperties",
    "maxProperties",
    "items",
    "prefixItems",
    "minItems",
    "maxItems",
    "uniqueItems",
    "minLength",
    "maxLength",
    "minimum",
    "maximum",
    "exclusiveMinimum",
    "exclusiveMaximum",
    "multipleOf",
    "allOf",
    "anyOf",
    "oneOf",
    "not",
    "title",
    "description",
    "default",
    "examples",
    "deprecated",
    "readOnly",
    "writeOnly",
    "$comment",
    "format",
];

/// Keywords to build a schema from: the implemented ones, the ones that are
/// refused by name, and ones that nobody has defined.
const KEYWORD_POOL: &[&str] = &[
    "type",
    "enum",
    "const",
    "properties",
    "required",
    "additionalProperties",
    "items",
    "minLength",
    "minimum",
    "multipleOf",
    "allOf",
    "anyOf",
    "not",
    "$ref",
    "$defs",
    "format",
    "title",
    "pattern",
    "patternProperties",
    "propertyNames",
    "if",
    "then",
    "contains",
    "dependentRequired",
    "unevaluatedProperties",
    "$anchor",
    "$id",
    "$dynamicRef",
    "additionalItems",
    "requried",
    "typo",
    "x-vendor",
];

fn small_schema_value() -> impl Strategy<Value = Json> {
    prop_oneof![
        Just(Json::Null),
        any::<bool>().prop_map(Json::Bool),
        (-3i64..40).prop_map(|n| json!(n)),
        Just(json!(0.5)),
        Just(json!("string")),
        Just(json!("integer")),
        Just(json!("#/$defs/a")),
        Just(json!("#")),
        Just(json!("https://example.com/other.json")),
        Just(json!(["string", "null"])),
        Just(json!({"type": "string"})),
        Just(json!([{"type": "string"}, {"type": "integer"}])),
        Just(json!({"a": {"type": "integer"}})),
    ]
}

fn arbitrary_schema() -> impl Strategy<Value = Json> {
    proptest::collection::vec(
        (proptest::sample::select(KEYWORD_POOL), small_schema_value()),
        0..5,
    )
    .prop_map(|members| {
        Json::Object(
            members
                .into_iter()
                .map(|(name, value)| (name.to_owned(), value))
                .collect(),
        )
    })
}

proptest! {
    #![proptest_config(config(4096))]

    #[test]
    fn a_schema_that_compiles_uses_only_keywords_of_the_subset(schema in arbitrary_schema()) {
        let compiled = compile(&val(schema.clone()), &Limits::DEFAULT);
        if compiled.is_ok() {
            let Json::Object(members) = &schema else {
                return Err(TestCaseError::fail("a generated schema is an object"));
            };
            for name in members.keys() {
                prop_assert!(
                    IMPLEMENTED.contains(&name.as_str()) || name.starts_with("x-"),
                    "{name} compiled in {schema}"
                );
            }
        }
    }

    #[test]
    fn compiling_and_validating_never_panic_and_agree_with_themselves(
        schema in arbitrary_schema(),
        instance in anything(),
    ) {
        let first = compile(&val(schema.clone()), &Limits::DEFAULT);
        let second = compile(&val(schema), &Limits::DEFAULT);
        prop_assert_eq!(first.is_ok(), second.is_ok());
        if let (Ok(first), Ok(second)) = (first, second) {
            let arguments = from_serde_json(&instance).unwrap();
            prop_assert_eq!(validate(&first, &arguments), validate(&second, &arguments));
        }
    }
}

/// The properties above say nothing if the generators never reach the
/// interesting outcomes, so this counts them.
#[test]
fn the_generators_reach_every_outcome_of_a_projection() {
    use proptest::strategy::ValueTree;
    use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};

    let mut runner = TestRunner::new_with_rng(
        Config::default(),
        TestRng::from_seed(RngAlgorithm::ChaCha, &[7; 32]),
    );
    let strategy = case();
    let (mut projected, mut invalid, mut decimal, mut long, mut opaque, mut optional_absent) =
        (0, 0, 0, 0, 0, 0);
    for _ in 0..2000 {
        let (root, instance) = strategy.new_tree(&mut runner).unwrap().current();
        let schema = compile(&val(schema_of(&root)), &Limits::DEFAULT).unwrap();
        if !schema.opaque_properties().is_empty() {
            opaque += 1;
        }
        match project(&schema, &from_serde_json(&instance).unwrap()) {
            Ok(input) => {
                projected += 1;
                if input.as_json().as_object().is_some_and(Map::is_empty) {
                    optional_absent += 1;
                }
            }
            Err(ProjectionError::Invalid(_)) => invalid += 1,
            Err(ProjectionError::Decimal { .. }) => decimal += 1,
            Err(ProjectionError::LongOutOfRange { .. }) => long += 1,
            Err(ProjectionError::NotAnObject | ProjectionError::TypeMismatch { .. }) => {
                panic!("unexpected error")
            }
        }
    }
    eprintln!(
        "projected {projected}, invalid {invalid}, decimal {decimal}, long {long}, \
         schemas with opaque properties {opaque}, empty records {optional_absent}"
    );
    assert!(projected >= 300, "{projected}");
    assert!(invalid >= 300, "{invalid}");
    assert!(decimal >= 5, "{decimal}");
    assert!(long >= 1, "{long}");
    assert!(opaque >= 300, "{opaque}");
}
