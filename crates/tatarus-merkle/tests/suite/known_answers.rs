//! Known answers from sources that share no code with the crate: the two constants of RFC
//! 9162 (computed with Python's `hashlib`), the vectors written by
//! `fixtures/generate.py` (standard library only, from the RFC's recursive definitions and
//! checked there with the RFC's bit-shifting algorithms), and the roots of the eight-leaf test
//! data of the Certificate Transparency reference tests.
//!
//! The vectors file is read with `include_str!` and `serde_json`. A vector that quietly went
//! missing must fail a test, so the file's own counts, the counts the generator is specified
//! to write, and the exact list of (size, index) and (old, new) keys are all checked.

use serde_json::Value;
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;
use tatarus_merkle::{Tree, empty_root, leaf_hash, verify_consistency, verify_inclusion};

use crate::oracle;
use crate::support::{Sweep, leaf_data, leaves, prefix, tree_of};

const VECTORS: &str = include_str!("../fixtures/vectors.json");

/// SHA-256 of the empty string, computed with Python's hashlib:
/// `hashlib.sha256(b"").hexdigest()`.
const SHA256_OF_NOTHING: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// SHA-256 of the single byte 0x00, computed with Python's hashlib:
/// `hashlib.sha256(b"\x00").hexdigest()`.
const SHA256_OF_ONE_ZERO_BYTE: &str =
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d";

/// The command that the file's `about` member must name.
const COMMAND: &str = "python3 -I crates/tatarus-merkle/tests/fixtures/generate.py > crates/tatarus-merkle/tests/fixtures/vectors.json";

// ---- What the generator is specified to write, stated again here ----

fn expected_root_sizes() -> Vec<u64> {
    (0..=64)
        .chain([100, 127, 128, 129, 255, 256, 257, 1000, 1024])
        .collect()
}

fn expected_inclusion_keys() -> Vec<(u64, u64)> {
    let mut keys = Vec::new();
    for size in 1..=12u64 {
        for index in 0..size {
            keys.push((size, index));
        }
    }
    for size in [13u64, 16, 17, 31, 32, 33, 64, 65, 100, 1000] {
        let mut indexes = vec![0, 1, size / 2, size - 2, size - 1];
        indexes.sort_unstable();
        indexes.dedup();
        keys.extend(
            indexes
                .into_iter()
                .filter(|index| *index < size)
                .map(|index| (size, index)),
        );
    }
    keys
}

fn expected_consistency_keys() -> Vec<(u64, u64)> {
    let mut keys = Vec::new();
    for new in 2..=12u64 {
        for old in 1..new {
            keys.push((old, new));
        }
    }
    keys.extend([
        (1, 13),
        (5, 13),
        (8, 16),
        (9, 16),
        (15, 16),
        (16, 17),
        (31, 32),
        (32, 33),
        (33, 64),
        (64, 65),
        (100, 1000),
        (512, 1000),
        (999, 1000),
    ]);
    keys
}

// ---- Reading the file ----

fn vectors() -> Value {
    serde_json::from_str(VECTORS).expect("vectors.json is valid JSON")
}

fn field<'a>(value: &'a Value, name: &str) -> &'a Value {
    value
        .get(name)
        .unwrap_or_else(|| panic!("the member {name:?} is missing"))
}

fn entries<'a>(root: &'a Value, name: &str) -> &'a [Value] {
    field(root, name)
        .as_array()
        .unwrap_or_else(|| panic!("the member {name:?} is not an array"))
}

fn number(value: &Value, name: &str) -> u64 {
    field(value, name)
        .as_u64()
        .unwrap_or_else(|| panic!("the member {name:?} is not a number"))
}

fn digest(value: &Value) -> Sha256Digest {
    let text = value.as_str().expect("a hash is a string");
    Sha256Digest::from_hex(text).unwrap_or_else(|_| panic!("{text:?} is not 64 lowercase hex"))
}

fn digest_field(value: &Value, name: &str) -> Sha256Digest {
    digest(field(value, name))
}

fn proof_field(value: &Value, name: &str) -> Vec<Sha256Digest> {
    entries(value, name).iter().map(digest).collect()
}

/// The tree over `leaf 0` to `leaf 1023`, the largest the vectors use.
fn largest_tree() -> Tree {
    tree_of(&leaves(1024))
}

// ---- The tests ----

#[test]
fn the_empty_root_and_the_hash_of_an_empty_leaf_are_sha256_of_nothing_and_of_one_zero_byte() {
    assert_eq!(empty_root().to_hex(), SHA256_OF_NOTHING);
    assert_eq!(leaf_hash(b"").to_hex(), SHA256_OF_ONE_ZERO_BYTE);
    // They are what the hash function says of those inputs.
    assert_eq!(sha256(b"").to_hex(), SHA256_OF_NOTHING);
    assert_eq!(sha256(&[0x00]).to_hex(), SHA256_OF_ONE_ZERO_BYTE);
    // And the tree holds them: no leaves, and one empty leaf.
    assert_eq!(Tree::new().root().to_hex(), SHA256_OF_NOTHING);
    let mut tree = Tree::new();
    assert_eq!(tree.append(b""), Ok(0));
    assert_eq!(tree.root().to_hex(), SHA256_OF_ONE_ZERO_BYTE);
    // The vectors file says the same, and they are two different values.
    let file = vectors();
    assert_eq!(field(&file, "empty_root").as_str(), Some(SHA256_OF_NOTHING));
    assert_eq!(
        field(&file, "empty_leaf_hash").as_str(),
        Some(SHA256_OF_ONE_ZERO_BYTE)
    );
    assert_ne!(SHA256_OF_NOTHING, SHA256_OF_ONE_ZERO_BYTE);
}

#[test]
fn the_vectors_file_says_how_it_was_made_and_holds_the_counts_the_generator_is_specified_to_write()
{
    let file = vectors();
    // The first member says how the file was made, and names the command.
    let about: Vec<&str> = entries(&file, "about")
        .iter()
        .map(|line| line.as_str().unwrap())
        .collect();
    assert!(about.len() >= 3, "the about member is too short: {about:?}");
    assert!(about.iter().any(|line| line.contains("generate.py")));
    assert!(
        about.iter().any(|line| line.contains(COMMAND)),
        "the command is not in the file"
    );
    assert!(
        VECTORS.starts_with("{\n  \"about\": ["),
        "the about member is not the first member of the file"
    );

    // 65 + 9 sizes; 78 + 5 * 10 (size, index) pairs; 66 + 13 pairs of sizes.
    let roots = entries(&file, "roots");
    let inclusion = entries(&file, "inclusion");
    let consistency = entries(&file, "consistency");
    assert_eq!(roots.len(), 74);
    assert_eq!(inclusion.len(), 128);
    assert_eq!(consistency.len(), 79);
    // The counts the file states are the lengths of its arrays.
    let counts = field(&file, "counts");
    assert_eq!(number(counts, "roots"), 74);
    assert_eq!(number(counts, "inclusion"), 128);
    assert_eq!(number(counts, "consistency"), 79);

    // Not only how many: which. A vector replaced by another would keep the count.
    let sizes: Vec<u64> = roots.iter().map(|entry| number(entry, "size")).collect();
    assert_eq!(sizes, expected_root_sizes());
    let keys: Vec<(u64, u64)> = inclusion
        .iter()
        .map(|entry| (number(entry, "size"), number(entry, "index")))
        .collect();
    assert_eq!(keys, expected_inclusion_keys());
    let pairs: Vec<(u64, u64)> = consistency
        .iter()
        .map(|entry| (number(entry, "old"), number(entry, "new")))
        .collect();
    assert_eq!(pairs, expected_consistency_keys());
}

#[test]
fn every_root_in_the_vectors_is_the_root_of_the_tree_and_of_the_oracle() {
    let file = vectors();
    let tree = largest_tree();
    let data = leaves(1024);
    let mut sweep = Sweep::default();
    for entry in entries(&file, "roots") {
        let size = number(entry, "size");
        let want = digest_field(entry, "root");
        sweep.expect(tree.root_at(size), Ok(want), || format!("root_at({size})"));
        sweep.expect(oracle::mth(prefix(&data, size)), want, || {
            format!("the oracle at size {size}")
        });
    }
    // The root of a tree built to exactly that size, and not read from a larger one.
    for entry in entries(&file, "roots")
        .iter()
        .filter(|e| number(e, "size") <= 130)
    {
        let size = number(entry, "size");
        let built = tree_of(prefix(&data, size));
        sweep.expect(built.root(), digest_field(entry, "root"), || {
            format!("root() of a tree of {size}")
        });
    }
    // Every root twice (the tree and the oracle), and the 69 sizes up to 130 once more.
    assert_eq!(sweep.finish("roots"), 74 * 2 + 69);
}

#[test]
fn every_inclusion_vector_is_made_by_the_tree_and_verifies() {
    let file = vectors();
    let tree = largest_tree();
    let mut sweep = Sweep::default();
    for entry in entries(&file, "inclusion") {
        let size = number(entry, "size");
        let index = number(entry, "index");
        let leaf = digest_field(entry, "leaf_hash");
        let root = digest_field(entry, "root");
        let proof = proof_field(entry, "proof");
        let context = || format!("leaf {index} of {size}");
        sweep.expect(leaf_hash(&leaf_data(index)), leaf, || {
            format!("leaf hash, {}", context())
        });
        sweep.expect(tree.root_at(size), Ok(root), || {
            format!("root, {}", context())
        });
        sweep.expect(tree.inclusion_proof(index, size), Ok(proof.clone()), || {
            format!("the tree's proof, {}", context())
        });
        sweep.expect(
            verify_inclusion(&leaf, index, size, &proof, &root),
            Ok(()),
            || format!("the vector's proof verifies, {}", context()),
        );
        sweep.require(
            oracle::accepts_inclusion(&leaf, index, size, &proof, &root),
            || format!("the oracle's second verifier, {}", context()),
        );
    }
    assert_eq!(sweep.finish("inclusion vectors"), 128 * 5);
}

#[test]
fn every_consistency_vector_is_made_by_the_tree_and_verifies() {
    let file = vectors();
    let tree = largest_tree();
    let mut sweep = Sweep::default();
    for entry in entries(&file, "consistency") {
        let old = number(entry, "old");
        let new = number(entry, "new");
        let old_root = digest_field(entry, "old_root");
        let new_root = digest_field(entry, "new_root");
        let proof = proof_field(entry, "proof");
        let context = || format!("from {old} to {new}");
        sweep.expect(tree.root_at(old), Ok(old_root), || {
            format!("old root, {}", context())
        });
        sweep.expect(tree.root_at(new), Ok(new_root), || {
            format!("new root, {}", context())
        });
        sweep.expect(tree.consistency_proof(old, new), Ok(proof.clone()), || {
            format!("the tree's proof, {}", context())
        });
        sweep.expect(
            verify_consistency(old, new, &proof, &old_root, &new_root),
            Ok(()),
            || format!("the vector's proof verifies, {}", context()),
        );
        sweep.require(
            oracle::accepts_consistency(old, new, &proof, &old_root, &new_root),
            || format!("the oracle's second verifier, {}", context()),
        );
    }
    assert_eq!(sweep.finish("consistency vectors"), 79 * 5);
}

/// The leaf data of the Certificate Transparency reference tests for an RFC 6962 tree: the
/// empty string, then strings that begin at 0x00, 0x10, 0x20, 0x30, 0x40, 0x50 and 0x60 and
/// grow in length.
fn ct_leaves() -> Vec<Vec<u8>> {
    vec![
        vec![],
        vec![0x00],
        vec![0x10],
        vec![0x20, 0x21],
        vec![0x30, 0x31],
        vec![0x40, 0x41, 0x42, 0x43],
        (0x50..=0x57).collect(),
        (0x60..=0x6f).collect(),
    ]
}

/// The roots of the first 1 to 8 leaves of the data above, as the Certificate Transparency
/// reference tests list them. They were written down from those tests and then recomputed
/// here with Python's hashlib; the two agree, so they were not fitted to this crate.
const CT_ROOTS: [&str; 8] = [
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

#[test]
fn the_published_roots_of_the_certificate_transparency_test_data_are_reproduced() {
    let data = ct_leaves();
    let tree = tree_of(&data);
    for (i, want) in CT_ROOTS.iter().enumerate() {
        let size = u64::try_from(i + 1).unwrap();
        assert_eq!(
            tree.root_at(size).unwrap().to_hex(),
            *want,
            "root_at({size})"
        );
        assert_eq!(
            oracle::mth(prefix(&data, size)).to_hex(),
            *want,
            "oracle, size {size}"
        );
        assert_eq!(
            tree_of(prefix(&data, size)).root().to_hex(),
            *want,
            "root(), size {size}"
        );
    }
    // The first of them is the hash of the one empty leaf, the second known answer above.
    assert_eq!(CT_ROOTS[0], SHA256_OF_ONE_ZERO_BYTE);
}

#[test]
fn the_published_hash_of_the_leaf_l123456_is_reproduced() {
    // From the Certificate Transparency reference tests: the leaf hash of the bytes `L123456`,
    // which is SHA-256 of 0x00 4C 31 32 33 34 35 36.
    assert_eq!(
        leaf_hash(b"L123456").to_hex(),
        "395aa064aa4c29f7010acfe3f25db9485bbd4b91897b6ad7ad547639252b4d56"
    );
}
