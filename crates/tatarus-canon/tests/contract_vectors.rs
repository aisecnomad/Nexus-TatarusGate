//! The vectors that other implementations replay.
//!
//! `tests/fixtures/contracts/tatarus-canon/` at the repository root is the
//! place item C of the ledger gives to cross-tool fixtures. Go and TypeScript
//! read the files there without a Rust toolchain. Two files live there:
//!
//! * `number-rule-vectors.json` is a byte-identical copy of the crate's own
//!   `tests/fixtures/numbers/vectors.json`, which `number_vectors.rs` replays.
//! * `strict-json-vectors.json` is written by this test from the cases below.
//!   Each case states by hand whether a strict reader accepts the document,
//!   and the test fails if the code disagrees, so the file records what the
//!   cases say and is not a mirror of what the code happens to do.
//!
//! `SHA256SUMS` in that directory lists the digest of both files and is
//! checked by `sha256sum -c` in CI; this crate has no hash dependency.
//!
//! To rewrite the second file after adding a case, run
//! `TATARUS_WRITE_VECTORS=1 cargo test -p tatarus-canon --test contract_vectors`
//! and commit the result with its new digest in `SHA256SUMS` and `PROVENANCE.md`.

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

use std::fmt::Write as _;
use std::fs;
use std::path::PathBuf;

use tatarus_canon::{Limits, parse, to_canonical_string};

struct Case {
    /// The document, as bytes: some cases are not valid UTF-8.
    input: &'static [u8],
    /// What a strict reader does with it, decided here and not by the code.
    accepted: bool,
    /// Why, in one line. The attack the refusal prevents, where there is one.
    note: &'static str,
}

const fn yes(input: &'static [u8], note: &'static str) -> Case {
    Case {
        input,
        accepted: true,
        note,
    }
}

const fn no(input: &'static [u8], note: &'static str) -> Case {
    Case {
        input,
        accepted: false,
        note,
    }
}

const CASES: &[Case] = &[
    yes(b"{}", "an empty object"),
    yes(b"[]", "an empty array"),
    yes(
        b" \t\r\n{ \"a\" : 1 }\n",
        "JSON whitespace is allowed outside tokens",
    ),
    yes(b"{\"b\":2,\"a\":1}", "members are written in sorted order"),
    yes(
        b"{\"a\":{\"a\":1},\"b\":{\"a\":2}}",
        "one name in different objects is not a duplicate",
    ),
    yes(
        b"[{\"a\":1},{\"a\":2}]",
        "one name in different array elements is not a duplicate",
    ),
    yes(
        b"[\"\x5cu00e9\"]",
        "an escape for a printable character is written as the character",
    ),
    yes(
        b"[\"\x5cud83d\x5cude00\"]",
        "a surrogate pair is one character",
    ),
    yes(
        b"[1.0,1e2,-0,0.5]",
        "numbers are written in their shortest form, and -0 is 0",
    ),
    yes(b"[1E-7,1e21]", "exponents follow the RFC 8785 rules"),
    no(b"", "an empty document"),
    no(b"   ", "only whitespace"),
    no(
        b"{\"a\":1,\"a\":2}",
        "a duplicate name: a reader that keeps the first and one that keeps the last would show different values",
    ),
    no(
        b"{\"a\":1,\"a\":1}",
        "a duplicate name, even with the same value",
    ),
    no(
        b"{\"a\":1,\"\x5cu0061\":2}",
        "a duplicate name hidden behind an escape",
    ),
    no(
        b"{\"\x5cu0061\":1,\"a\":2}",
        "a duplicate name hidden behind an escape, in the other order",
    ),
    no(
        br#"{"x":{"a":1,"b":2,"a":3}}"#,
        "a duplicate name in a nested object",
    ),
    no(
        br#"["\ud800"]"#,
        "a high surrogate with no low surrogate after it",
    ),
    no(
        br#"["\udc00"]"#,
        "a low surrogate with no high surrogate before it",
    ),
    no(
        b"[\"\x5cud800\x5cu0041\"]",
        "a high surrogate followed by an ordinary character",
    ),
    no(b"[\"\xff\"]", "a byte that is not UTF-8"),
    no(b"[\"\xc0\xaf\"]", "an overlong encoding of a slash"),
    no(b"\xef\xbb\xbf{}", "a byte order mark before the document"),
    no(b"{} x", "text after the document"),
    no(b"{}{}", "two documents"),
    no(b"[1,]", "a trailing comma in an array"),
    no(b"{\"a\":1,}", "a trailing comma in an object"),
    no(b"[1 2]", "a missing comma"),
    no(b"{'a':1}", "single quotes"),
    no(b"{a:1}", "an unquoted name"),
    no(b"/* c */ {}", "a comment"),
    no(b"[NaN]", "NaN is not a JSON number"),
    no(b"[Infinity]", "Infinity is not a JSON number"),
    no(b"[-Infinity]", "-Infinity is not a JSON number"),
    no(b"[+1]", "a leading plus"),
    no(b"[01]", "a leading zero"),
    no(b"[1.]", "a dot with no digits after it"),
    no(b"[.5]", "a dot with no digits before it"),
    no(b"[0x10]", "hexadecimal"),
    no(b"[\"\x01\"]", "a raw control character inside a string"),
    no(b"[\"\n\"]", "a raw line feed inside a string"),
    no(br#"["\x41"]"#, "an escape JSON does not have"),
    no(b"[tru]", "a truncated literal"),
    no(b"[\"abc]", "an unterminated string"),
];

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../tests/fixtures/contracts/tatarus-canon")
}

fn hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for byte in bytes {
        write!(out, "{byte:02x}").unwrap();
    }
    out
}

/// A JSON string, escaped by serde_json. Only strings are written through it,
/// so the text of the file does not depend on which serde_json features the
/// build has (`preserve_order` is on in a workspace build and off in a build
/// of this crate alone, and it changes the key order of a `json!` map).
fn quoted(text: &str) -> String {
    serde_json::to_string(text).unwrap()
}

const ABOUT: &str = "Strict JSON vectors for every implementation that reads or canonicalises JSON for Nexus TatarusGate. `input_hex` is the whole document as bytes. `accepted` says whether a conforming reader accepts it. When it does, `canonical` is the RFC 8785 form it writes, and reading `canonical` must be accepted and written unchanged. When it does not, the reader must refuse the document; the reason is not part of the contract, the refusal is. Written by crates/tatarus-canon/tests/contract_vectors.rs; do not edit by hand.";

/// The file as it should be, from the cases and what the code does with them.
/// The key order and the layout are fixed here, member by member.
fn expected_file() -> String {
    let mut entries = Vec::new();
    for case in CASES {
        let result = parse(case.input, &Limits::DEFAULT);
        assert_eq!(
            result.is_ok(),
            case.accepted,
            "{}: {:?}: {result:?}",
            case.note,
            String::from_utf8_lossy(case.input)
        );
        let mut members = vec![
            format!("      \"input_hex\": {}", quoted(&hex(case.input))),
            format!("      \"accepted\": {}", case.accepted),
        ];
        if let Ok(value) = result {
            let canonical = to_canonical_string(&value);
            // The canonical form is itself a document that a strict reader
            // accepts and writes back unchanged.
            let again = parse(canonical.as_bytes(), &Limits::DEFAULT).unwrap();
            assert_eq!(to_canonical_string(&again), canonical, "{}", case.note);
            members.push(format!("      \"canonical\": {}", quoted(&canonical)));
        }
        members.push(format!("      \"note\": {}", quoted(case.note)));
        entries.push(format!("    {{\n{}\n    }}", members.join(",\n")));
    }
    format!(
        "{{\n  \"about\": {},\n  \"vectors\": [\n{}\n  ]\n}}\n",
        quoted(ABOUT),
        entries.join(",\n")
    )
}

#[test]
fn the_strict_vectors_on_disk_are_what_the_cases_say() {
    let path = root().join("strict-json-vectors.json");
    let expected = expected_file();
    if std::env::var_os("TATARUS_WRITE_VECTORS").is_some() {
        fs::create_dir_all(root()).unwrap();
        fs::write(&path, &expected).unwrap();
    }
    let on_disk = fs::read_to_string(&path)
        .expect("the vectors file is missing: run with TATARUS_WRITE_VECTORS=1 to write it");
    assert_eq!(
        on_disk, expected,
        "the checked-in vectors are stale: run with TATARUS_WRITE_VECTORS=1 and commit the result"
    );
}

#[test]
fn the_cases_cover_both_outcomes_and_never_repeat() {
    assert!(CASES.iter().any(|case| case.accepted));
    assert!(CASES.iter().filter(|case| !case.accepted).count() >= 20);
    for (index, case) in CASES.iter().enumerate() {
        assert!(
            CASES[..index].iter().all(|other| other.input != case.input),
            "{:?} appears twice",
            String::from_utf8_lossy(case.input)
        );
    }
}

#[test]
fn the_number_rule_copy_is_byte_identical_to_the_crates_own() {
    let own = fs::read(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/numbers/vectors.json"),
    )
    .unwrap();
    let shared = fs::read(root().join("number-rule-vectors.json")).unwrap();
    assert_eq!(
        shared, own,
        "number-rule-vectors.json differs from crates/tatarus-canon/tests/fixtures/numbers/vectors.json"
    );
}

#[test]
fn the_shared_jcs_contract_vectors_and_number_spelling_bounds_hold() {
    let jcs_path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/fixtures/contracts/jcs/vectors.json");
    let raw = fs::read_to_string(&jcs_path).unwrap();
    let doc: serde_json::Value = serde_json::from_str(&raw).unwrap();
    let vectors = doc["vectors"].as_array().unwrap();
    assert!(!vectors.is_empty());

    for (idx, vec_entry) in vectors.iter().enumerate() {
        let input = vec_entry["input"].as_str().unwrap();
        let accepted = vec_entry["accepted"].as_bool().unwrap();
        let res = parse(input.as_bytes(), &Limits::DEFAULT);
        assert_eq!(
            res.is_ok(),
            accepted,
            "JCS vector #{idx} ({input:?}) disagreed: {res:?}"
        );
        if let Ok(value) = res {
            let expected = vec_entry["canonical"].as_str().unwrap();
            let canonical = to_canonical_string(&value);
            assert_eq!(canonical, expected, "JCS vector #{idx} canonical mismatch");
            let reread = parse(canonical.as_bytes(), &Limits::DEFAULT).unwrap();
            assert_eq!(to_canonical_string(&reread), canonical);
        }
    }

    // TG-AUD-050: 4,096-character small-magnitude number literal is accepted,
    // 4,097-character literal is refused, matching the JCS contract oracles.
    let ok_4096 = format!("[1.{}]", "0".repeat(4094));
    let val = parse(ok_4096.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(to_canonical_string(&val), "[1]");

    let bad_4097 = format!("[1.{}]", "0".repeat(4095));
    assert!(matches!(
        parse(bad_4097.as_bytes(), &Limits::DEFAULT),
        Err(tatarus_canon::ParseError::NumberOutOfRange { .. })
    ));

    let bad_4097_second_pass = format!("[1e21,1.{}]", "0".repeat(4095));
    assert!(matches!(
        parse(bad_4097_second_pass.as_bytes(), &Limits::DEFAULT),
        Err(tatarus_canon::ParseError::NumberOutOfRange { .. })
    ));

    // The same bound on the second reading, which tracks each token's span.
    // `1e21` is at least 2^53, so the first reading hands the document over;
    // no run of number bytes is longer than 4,096, so the pre-scan does not
    // send it there by itself. The 4,096-byte literal is then measured from
    // the tracked text and must still be accepted, and so must the short
    // literal after it, which is read when more than 4,096 bytes are taken.
    let ok_4096_second_pass = format!("[1e21,1.{},2]", "0".repeat(4094));
    let val = parse(ok_4096_second_pass.as_bytes(), &Limits::DEFAULT).unwrap();
    assert_eq!(to_canonical_string(&val), "[1e+21,1,2]");

    // Strings longer than 4,096 numeric digits remain accepted.
    let ok_string = format!("[\"{}\"]", "0".repeat(5000));
    assert!(parse(ok_string.as_bytes(), &Limits::DEFAULT).is_ok());
}
