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
    // 64 levels is the ceiling, whatever the limits say. `not` adds one level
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
    // The walk reaches the ceiling and the chain of 65 subschemas for one
    // value is then refused for its length.
    assert!(matches!(
        handle.join().unwrap(),
        SchemaError::ChainTooDeep { max: 64, .. }
    ));
}
