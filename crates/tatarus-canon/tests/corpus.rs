//! Replay the shared JCS corpus (`contracts/jcs/corpus`) against this
//! crate. Every implementation runs the same corpus; see
//! `contracts/jcs/corpus/README.md`. The count assertions are the
//! anti-silent-skip guard: the generator writes, in `corpus.counts.json`,
//! how many cases each implementation is to accept and to refuse, and
//! this harness must have taken exactly that many down each branch.
//!
//! The corpus lines are read with this crate's own strict parser, so the
//! harness needs no extra dependency. Canonical-byte digests (`sha256`)
//! are checked by the Go and Python harnesses; this crate does not hash.

// Integration tests assert with `unwrap` and indexing, which the workspace
// allows in test code (clippy.toml) but cannot see as test code here, because
// each file in tests/ is compiled as its own crate.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::cast_possible_truncation
)]

use std::fs;
use std::path::PathBuf;

use tatarus_canon::{Limits, ParseError, Value, parse, to_canonical_bytes};

const TAG: &str = "rust";

/// The corpus is append-only, so it never has fewer cases than it had
/// when this floor was last raised.
const MIN_CASES: i64 = 760;

fn b64_decode(text: &str) -> Vec<u8> {
    fn val(c: u8) -> u32 {
        match c {
            b'A'..=b'Z' => u32::from(c - b'A'),
            b'a'..=b'z' => u32::from(c - b'a') + 26,
            b'0'..=b'9' => u32::from(c - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => panic!("bad base64 byte {c}"),
        }
    }
    let bytes: Vec<u8> = text.bytes().filter(|c| *c != b'=').collect();
    let mut out = Vec::new();
    for chunk in bytes.chunks(4) {
        let mut acc = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c) << (18 - 6 * i);
        }
        out.push((acc >> 16) as u8);
        if chunk.len() > 2 {
            out.push((acc >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(acc as u8);
        }
    }
    out
}

fn field<'a>(case: &'a Value, name: &str) -> Option<&'a Value> {
    case.as_object().and_then(|o| o.get(name))
}

fn text_field<'a>(case: &'a Value, name: &str) -> Option<&'a str> {
    field(case, name).and_then(Value::as_str)
}

fn expand(spec: &Value) -> Vec<u8> {
    let part = |name: &str| b64_decode(text_field(spec, name).unwrap());
    let count = field(spec, "count")
        .and_then(Value::as_i64)
        .unwrap()
        .try_into()
        .unwrap();
    let mut out = part("prefix_b64");
    let unit = part("unit_b64");
    for _ in 0..count {
        out.extend_from_slice(&unit);
    }
    out.extend_from_slice(&part("suffix_b64"));
    out
}

fn error_class(err: &ParseError) -> &'static str {
    match err {
        ParseError::TooLarge { .. } => "size-cap",
        ParseError::ByteOrderMark => "bom",
        ParseError::InvalidUtf8 { .. } => "invalid-utf8",
        ParseError::TooDeep { .. } => "depth",
        ParseError::TooManyNodes { .. } => "node-cap",
        ParseError::DuplicateKey { .. } => "duplicate-key",
        ParseError::NumberOutOfRange { .. } => "unsafe-number",
        ParseError::Syntax { .. } => "syntax",
        ParseError::TrailingData { .. } => "trailing-data",
    }
}

/// How many cases the generator says this implementation accepts and
/// refuses, from `corpus.counts.json`.
fn expected_counts(corpus: &std::path::Path) -> (i64, i64) {
    let text = fs::read(corpus.join("corpus.counts.json")).unwrap();
    let counts = parse(&text, &Limits::DEFAULT).unwrap();
    let mine = field(&counts, "implementations")
        .and_then(|all| field(all, TAG))
        .unwrap();
    let count = |name: &str| field(mine, name).and_then(Value::as_i64).unwrap();
    assert_eq!(
        count("cases"),
        count("accept") + count("refuse"),
        "corpus.counts.json does not add up for {TAG}"
    );
    (count("accept"), count("refuse"))
}

#[test]
fn shared_corpus() {
    let corpus = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contracts/jcs/corpus");
    let text = fs::read_to_string(corpus.join("corpus.ndjson")).unwrap();
    let (mut accepted, mut refused) = (0i64, 0i64);
    for line in text.lines().filter(|l| !l.trim().is_empty()) {
        let case = parse(line.as_bytes(), &Limits::DEFAULT).unwrap();
        let applies = field(&case, "applies")
            .and_then(Value::as_array)
            .unwrap()
            .iter()
            .any(|v| v.as_str() == Some(TAG));
        if !applies {
            continue;
        }
        let id = text_field(&case, "id").unwrap().to_owned();
        let raw = match field(&case, "input_repeat") {
            Some(spec) => expand(spec),
            None => b64_decode(text_field(&case, "input_b64").unwrap()),
        };
        let (mut verdict, mut want_class) = (
            text_field(&case, "verdict").unwrap().to_owned(),
            text_field(&case, "error_class").map(str::to_owned),
        );
        if let Some(ov) = field(&case, "overrides").and_then(|o| field(o, TAG)) {
            verdict = text_field(ov, "verdict").unwrap().to_owned();
            want_class = text_field(ov, "error_class").map(str::to_owned);
        }
        match parse(&raw, &Limits::DEFAULT) {
            Ok(value) => {
                assert_eq!(verdict, "accept", "{id}: accepted, want refuse");
                let got = to_canonical_bytes(&value);
                let want = match field(&case, "canonical_repeat") {
                    Some(spec) => expand(spec),
                    None => b64_decode(text_field(&case, "canonical_b64").unwrap()),
                };
                assert_eq!(got, want, "{id}: canonical mismatch");
                let again = parse(&got, &Limits::DEFAULT).unwrap();
                assert_eq!(
                    to_canonical_bytes(&again),
                    got,
                    "{id}: canonical form is not a fixed point"
                );
                accepted += 1;
            }
            Err(err) => {
                assert_eq!(verdict, "refuse", "{id}: refused ({err}), want accept");
                let cls = error_class(&err);
                let want = want_class.as_deref().unwrap();
                // Documented equivalence (corpus/README.md): Rust has no
                // lone-surrogate variant and reports syntax.
                assert!(
                    cls == want || (want == "lone-surrogate" && cls == "syntax"),
                    "{id}: error class {cls} ({err}), want {want}"
                );
                refused += 1;
            }
        }
    }
    assert!(
        accepted + refused >= MIN_CASES,
        "corpus shrank or applies tags broke: {} cases",
        accepted + refused
    );
    assert_eq!(
        (accepted, refused),
        expected_counts(&corpus),
        "cases accepted and refused differ from corpus.counts.json"
    );
}
