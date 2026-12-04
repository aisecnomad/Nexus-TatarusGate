//! The large-number vectors shared with the other implementations.
//!
//! `fixtures/numbers/vectors.json` is the contract for how a number of 2^53
//! or more in magnitude is read: refused below 10^21 (decision V9, `Range`),
//! and above that accepted only where its canonical spelling says what was
//! written. A reader in another language replays the same file, and the two
//! agree when they accept the same documents and write the same bytes for
//! them.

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

use std::fs;
use std::path::PathBuf;

use tatarus_canon::{Limits, parse, to_canonical_string};

struct Vector {
    input: String,
    accepted: bool,
    canonical: Option<String>,
}

fn vectors() -> Vec<Vector> {
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/numbers/vectors.json");
    let file: serde_json::Value = serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
    file["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|vector| Vector {
            input: vector["input"].as_str().unwrap().to_owned(),
            accepted: vector["accepted"].as_bool().unwrap(),
            canonical: vector["canonical"].as_str().map(str::to_owned),
        })
        .collect()
}

#[test]
fn the_vectors_are_decided_as_recorded() {
    let vectors = vectors();
    assert_eq!(
        vectors.len(),
        46,
        "a vector was added or removed: update this count"
    );
    for vector in &vectors {
        let result = parse(vector.input.as_bytes(), &Limits::DEFAULT);
        assert_eq!(
            result.is_ok(),
            vector.accepted,
            "{}: {result:?}",
            vector.input
        );
        // A vector has a canonical form exactly when it is accepted.
        assert_eq!(
            vector.canonical.is_some(),
            vector.accepted,
            "{}",
            vector.input
        );
        if let (Ok(value), Some(canonical)) = (result, &vector.canonical) {
            assert_eq!(&to_canonical_string(&value), canonical, "{}", vector.input);
        }
    }
}

#[test]
fn the_canonical_form_of_every_accepted_vector_is_accepted_and_unchanged() {
    for vector in vectors().iter().filter(|vector| vector.accepted) {
        let canonical = vector.canonical.as_deref().unwrap();
        let again = parse(canonical.as_bytes(), &Limits::DEFAULT)
            .unwrap_or_else(|error| panic!("{canonical} was refused: {error}"));
        assert_eq!(to_canonical_string(&again), canonical, "{}", vector.input);
    }
}
