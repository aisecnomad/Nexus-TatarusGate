//! Bounded work: validation ends, in bounded depth, whatever the schema and
//! the instance are.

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
use tatarus_canon::{Object, Value};
use tatarus_schema::{Keyword, Limits, SchemaError, compile, validate};

/// The stack of a Tokio worker thread.
const WORKER_STACK: usize = 2 * 1024 * 1024;

/// An instance `{"n": {"n": ... {"n": null}}}` with `depth` objects.
fn chain_instance(depth: usize) -> Value {
    let mut value = Value::Null;
    for _ in 0..depth {
        let mut object = Object::new();
        object.insert("n", value).unwrap();
        value = Value::Object(object);
    }
    value
}

#[test]
fn a_deeply_nested_instance_against_a_recursive_schema_is_checked_to_the_limit_and_no_further() {
    let schema = compiled(json!({
        "type": ["object", "null"],
        "properties": {"n": {"$ref": "#"}}
    }));
    // A parsed value is at most 64 deep by default, and 126 is the most that
    // this crate evaluates.
    assert!(validate(&schema, &chain_instance(64)).is_ok());
    assert!(validate(&schema, &chain_instance(126)).is_ok());
    let error = validate(&schema, &chain_instance(127)).unwrap_err();
    assert_eq!(error.len(), 1);
    assert_eq!(error.as_slice()[0].keyword, Keyword::InstanceTooDeep);
    // A value that is far deeper is refused without being walked by recursion.
    let error = validate(&schema, &chain_instance(500)).unwrap_err();
    assert_eq!(error.as_slice()[0].keyword, Keyword::InstanceTooDeep);
    // A recursive schema that fails deep down reports the place.
    let strict = compiled(json!({
        "type": ["object", "string"],
        "properties": {"n": {"$ref": "#"}}
    }));
    let error = validate(&strict, &chain_instance(10)).unwrap_err();
    assert_eq!(error.len(), 1);
    assert_eq!(error.as_slice()[0].pointer, "/n".repeat(10));
    assert_eq!(error.as_slice()[0].keyword, Keyword::Type);
}

/// A schema in which every level of the instance goes through the longest
/// chain of subschemas that apply to one value that the limits allow, and
/// then recurses.
fn deepest_chain_schema() -> Json {
    // 30 nested `allOf`s, then a `$ref` to the root one level into the
    // instance. The root is 31 subschemas that all apply to one value.
    let mut schema = json!({"properties": {"n": {"$ref": "#"}}});
    for _ in 0..30 {
        schema = json!({"allOf": [schema]});
    }
    schema
}

#[test]
fn the_deepest_schema_chain_on_the_deepest_instance_fits_in_a_small_stack() {
    let schema = compiled(deepest_chain_schema());
    // 126 levels of instance, each through 31 subschemas of one value. The
    // thread has the 2 MiB that a runtime worker thread gets, and this is an
    // unoptimised build, which has the largest frames.
    let handle = std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let instance = chain_instance(126);
            let verdict = validate(&schema, &instance).is_ok();
            // Dropping the value recurses too, and belongs to this thread.
            drop(instance);
            verdict
        })
        .unwrap();
    assert!(handle.join().unwrap());
}

#[test]
fn a_wide_instance_does_not_deepen_the_recursion() {
    let schema = compiled(json!({"items": {"type": "integer"}}));
    let numbers: Vec<Json> = (0..50_000).map(|n| json!(n)).collect();
    let handle = std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || validate(&schema, &val(json!(numbers))).is_ok())
        .unwrap();
    assert!(handle.join().unwrap());
}

#[test]
fn compiling_the_deepest_schema_fits_in_a_small_stack() {
    // 32 levels is the ceiling, whatever the limits say. `not` adds one level
    // of JSON per level of schema, so the value is not deeper than the JSON
    // reader allows.
    let mut chain = json!(true);
    for _ in 0..64 {
        chain = json!({ "not": chain });
    }
    let limits = Limits {
        max_schema_depth: usize::MAX,
        ..Limits::DEFAULT
    };
    let value = val(chain);
    let handle = std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || compile(&value, &limits).unwrap_err())
        .unwrap();
    // The walk stops at the ceiling and never reaches the end of the chain.
    assert!(matches!(
        handle.join().unwrap(),
        SchemaError::TooDeep { max: 32 }
    ));
}

/// Limits as high as a caller can write them.
fn limits_at_the_ceilings() -> Limits {
    Limits {
        max_schema_bytes: usize::MAX,
        max_schema_depth: usize::MAX,
        max_schema_nodes: usize::MAX,
        max_ref_depth: usize::MAX,
        max_errors: usize::MAX,
    }
}

#[test]
fn limits_set_as_high_as_they_go_cannot_overflow_a_worker_stack() {
    // A chain of 62 `not`s, two per level of JSON nesting that the value may
    // have, in front of a schema that recurses into the instance. With the
    // chain length that the ceiling used to allow (63), validation needed
    // between 2.5 and 3 MiB in an unoptimised build, and a stack overflow
    // aborts the whole process. Either compilation refuses the schema, or
    // validating the deepest instance fits in the stack of a worker thread.
    let mut schema = json!({
        "type": ["object", "null"],
        "properties": {"n": {"$ref": "#"}}
    });
    for _ in 0..62 {
        schema = json!({ "not": schema });
    }
    let Ok(schema) = compile(&val(schema), &limits_at_the_ceilings()) else {
        return;
    };
    let handle = std::thread::Builder::new()
        .stack_size(WORKER_STACK)
        .spawn(move || {
            let instance = chain_instance(126);
            let verdict = validate(&schema, &instance).is_ok();
            drop(instance);
            verdict
        })
        .unwrap();
    handle.join().unwrap();
}

#[test]
fn a_small_schema_cannot_ask_for_a_policy_record_far_larger_than_itself() {
    // Every property refers to one definition, and every property of that
    // definition refers to it again. Policy reads three levels of records, so
    // the derived record has about q to the fourth power properties. At q = 80
    // that is 40 million, from a schema of 4 KiB. The derivation used to look
    // at every one of them: 49 seconds at q = 80, and the cost grows with the
    // fourth power of the size of the schema.
    for q in [15_usize, 80] {
        let properties: serde_json::Map<String, Json> = (0..q)
            .map(|n| (format!("p{n}"), json!({"$ref": "#/$defs/D"})))
            .collect();
        let schema = json!({
            "type": "object",
            "properties": properties.clone(),
            "$defs": {"D": {"type": "object", "properties": properties}}
        });
        let started = std::time::Instant::now();
        let error = compile(&val(schema), &Limits::DEFAULT).unwrap_err();
        assert_eq!(
            error,
            SchemaError::PolicyTypeTooLarge { max: 10_000 },
            "q = {q}"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_secs(10),
            "q = {q}: {:?}",
            started.elapsed()
        );
    }
}

#[test]
fn the_policy_record_limit_follows_the_subschema_limit() {
    let properties: serde_json::Map<String, Json> = (0..4)
        .map(|n| (format!("p{n}"), json!({"$ref": "#/$defs/D"})))
        .collect();
    let schema = val(json!({
        "type": "object",
        "properties": properties.clone(),
        "$defs": {"D": {"type": "object", "properties": {"a": {"type": "string"}, "b": {"type": "string"}}}}
    }));
    // 4 properties at the top and 2 in each of the 4 records below them.
    let at = |max_schema_nodes: usize| Limits {
        max_schema_nodes,
        ..Limits::DEFAULT
    };
    // The schema has 1 + 4 + 1 + 2 = 8 subschemas, and the record 12
    // properties.
    assert_eq!(compile(&schema, &at(12)).unwrap().subschema_count(), 8);
    assert_eq!(
        compile(&schema, &at(11)).unwrap_err(),
        SchemaError::PolicyTypeTooLarge { max: 11 }
    );
}

#[test]
fn an_array_of_tens_of_thousands_of_required_names_compiles_in_linear_time() {
    // Checking each name against the names before it took time quadratic in
    // the number of names: minutes at this size.
    let names: Vec<String> = (0..60_000).map(|n| format!("n{n:05}")).collect();
    let schema = val(json!({"type": "object", "required": names}));
    let limits = Limits {
        max_schema_bytes: 1024 * 1024,
        ..Limits::DEFAULT
    };
    let started = std::time::Instant::now();
    let compiled = compile(&schema, &limits).unwrap();
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
    assert!(validate(&compiled, &val(json!({}))).is_err());
}
