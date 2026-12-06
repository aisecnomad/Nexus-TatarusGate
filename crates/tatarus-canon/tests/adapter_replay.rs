#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::indexing_slicing)]
//! Adapter fixture replay: drives the canonical JSON module through
//! deterministic test vectors loaded from
//! `tests/fixtures/contracts/adapters/canon_vectors.json`.

use std::path::PathBuf;

use tatarus_canon::{from_serde_json, to_canonical_string};

fn fixture_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/contracts/adapters/canon_vectors.json")
}

fn load_vectors() -> serde_json::Value {
    let text = std::fs::read_to_string(fixture_path())
        .expect("canon_vectors.json must exist");
    serde_json::from_str(&text).expect("valid JSON")
}

fn canonicalize(input: &serde_json::Value) -> String {
    let val = from_serde_json(input).unwrap();
    to_canonical_string(&val)
}

#[test]
fn replay_key_ordering() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "key_ordering")
        .expect("vector not found");

    let expected = v["expected_output"].as_str().unwrap();
    assert_eq!(canonicalize(&v["input"]), expected);
}

#[test]
fn replay_nested_ordering() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "nested_ordering")
        .expect("vector not found");

    let expected = v["expected_output"].as_str().unwrap();
    assert_eq!(canonicalize(&v["input"]), expected);
}

#[test]
fn replay_integer_representation() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "integer_representation")
        .expect("vector not found");

    let expected = v["expected_output"].as_str().unwrap();
    assert_eq!(canonicalize(&v["input"]), expected);
}

#[test]
fn replay_empty_object() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "empty_object")
        .expect("vector not found");

    let expected = v["expected_output"].as_str().unwrap();
    assert_eq!(canonicalize(&v["input"]), expected);
}

#[test]
fn replay_string_escaping() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "string_escaping")
        .expect("vector not found");

    let expected = v["expected_output"].as_str().unwrap();
    assert_eq!(canonicalize(&v["input"]), expected);
}

#[test]
fn replay_boolean_and_null() {
    let vectors = load_vectors();
    let v = vectors["vectors"].as_array().unwrap()
        .iter()
        .find(|v| v["name"] == "boolean_and_null")
        .expect("vector not found");

    let expected = v["expected_output"].as_str().unwrap();
    assert_eq!(canonicalize(&v["input"]), expected);
}
