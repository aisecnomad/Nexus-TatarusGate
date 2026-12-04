//! The parsing suite of Nicolas Seriot's JSONTestSuite, run against
//! [`tatarus_canon::parse`].
//!
//! Every `n_` file must be refused. Every `y_` file must be accepted, except
//! the few this crate refuses on purpose, which are listed here by name with
//! the reason. Each `i_` file is decided below, and the decision is pinned,
//! so a change in how the parser treats one shows up as a failed test.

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

use tatarus_canon::{Limits, ParseError, parse};

fn suite() -> Vec<(String, Vec<u8>)> {
    let dir =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jsontestsuite/test_parsing");
    let mut files: Vec<(String, Vec<u8>)> = fs::read_dir(&dir)
        .unwrap()
        .map(|entry| {
            let entry = entry.unwrap();
            let name = entry.file_name().into_string().unwrap();
            // Bytes, never text: many files are deliberately not UTF-8.
            (name, fs::read(entry.path()).unwrap())
        })
        .collect();
    files.sort();
    files
}

/// The `y_` files that a strict gateway must refuse, with the reason.
const REFUSED_ON_PURPOSE: [(&str, &str); 2] = [
    (
        "y_object_duplicated_key.json",
        "duplicate member names: parsers keep the first or the last, so policy and backend could read different requests",
    ),
    (
        "y_object_duplicated_key_and_value.json",
        "duplicate member names, with equal values: refused all the same, because no rule can tell them from the unequal case without trusting the sender",
    ),
];

/// How each `i_` file is decided, and why. `true` means accepted.
const IMPLEMENTATION_DEFINED: [(&str, bool); 35] = [
    ("i_number_double_huge_neg_exp.json", true), // 123.456e-789 is zero as a double
    ("i_number_huge_exp.json", false),           // overflows a double
    ("i_number_neg_int_huge_exp.json", false),   // -1e+9999
    ("i_number_pos_double_huge_exp.json", false), // 1.5e+9999
    ("i_number_real_neg_overflow.json", false),  // -123123e100000
    ("i_number_real_pos_overflow.json", false),  // 123123e100000
    ("i_number_real_underflow.json", true),      // 123e-10000000 is zero as a double
    ("i_number_too_big_neg_int.json", false),    // digits are not the canonical form of the double
    ("i_number_too_big_pos_int.json", true),     // 10^20: the digits are the canonical form
    ("i_number_very_big_negative_int.json", false), // digits are not the canonical form of the double
    ("i_object_key_lone_2nd_surrogate.json", false), // lone surrogate escape
    ("i_string_1st_surrogate_but_2nd_missing.json", false),
    ("i_string_1st_valid_surrogate_2nd_invalid.json", false),
    ("i_string_UTF-16LE_with_BOM.json", false), // not UTF-8
    ("i_string_UTF-8_invalid_sequence.json", false),
    ("i_string_UTF8_surrogate_U+D800.json", false), // surrogate encoded in UTF-8
    ("i_string_incomplete_surrogate_and_escape_valid.json", false),
    ("i_string_incomplete_surrogate_pair.json", false),
    ("i_string_incomplete_surrogates_escape_valid.json", false),
    ("i_string_invalid_lonely_surrogate.json", false),
    ("i_string_invalid_surrogate.json", false),
    ("i_string_invalid_utf-8.json", false),
    ("i_string_inverted_surrogates_U+1D11E.json", false),
    ("i_string_iso_latin_1.json", false),
    ("i_string_lone_second_surrogate.json", false),
    ("i_string_lone_utf8_continuation_byte.json", false),
    ("i_string_not_in_unicode_range.json", false),
    ("i_string_overlong_sequence_2_bytes.json", false),
    ("i_string_overlong_sequence_6_bytes.json", false),
    ("i_string_overlong_sequence_6_bytes_null.json", false),
    ("i_string_truncated-utf-8.json", false),
    ("i_string_utf16BE_no_BOM.json", false),
    ("i_string_utf16LE_no_BOM.json", false),
    ("i_structure_500_nested_arrays.json", false), // deeper than the limit of 64
    ("i_structure_UTF-8_BOM_empty_object.json", false), // byte order mark
];

#[test]
fn the_suite_is_complete() {
    let files = suite();
    let count = |prefix: &str| {
        files
            .iter()
            .filter(|(name, _)| name.starts_with(prefix))
            .count()
    };
    assert_eq!(files.len(), 318);
    assert_eq!(count("y_"), 95);
    assert_eq!(count("n_"), 188);
    assert_eq!(count("i_"), 35);
}

#[test]
fn every_n_file_is_refused() {
    for (name, bytes) in suite().iter().filter(|(name, _)| name.starts_with("n_")) {
        assert!(
            parse(bytes, &Limits::DEFAULT).is_err(),
            "{name} was accepted"
        );
    }
}

#[test]
fn every_y_file_is_accepted_except_the_ones_refused_on_purpose() {
    for (name, bytes) in suite().iter().filter(|(name, _)| name.starts_with("y_")) {
        let result = parse(bytes, &Limits::DEFAULT);
        if REFUSED_ON_PURPOSE
            .iter()
            .any(|(refused, _)| refused == name)
        {
            assert!(
                matches!(result, Err(ParseError::DuplicateKey { .. })),
                "{name}: {result:?}"
            );
        } else {
            assert!(result.is_ok(), "{name}: {result:?}");
        }
    }
}

#[test]
fn every_i_file_is_decided_and_the_decision_holds() {
    let files = suite();
    let listed: Vec<&str> = IMPLEMENTATION_DEFINED
        .iter()
        .map(|(name, _)| *name)
        .collect();
    let present: Vec<&str> = files
        .iter()
        .filter(|(name, _)| name.starts_with("i_"))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(
        listed, present,
        "an i_ file is not decided, or one that is no longer exists"
    );
    for (name, accepted) in IMPLEMENTATION_DEFINED {
        let bytes = &files.iter().find(|(file, _)| file == name).unwrap().1;
        // Must never panic, and must give the decision recorded here.
        assert_eq!(parse(bytes, &Limits::DEFAULT).is_ok(), accepted, "{name}");
    }
}

#[test]
fn the_deep_files_fail_fast_with_the_depth_error() {
    let mut checked = 0;
    for (name, bytes) in suite() {
        if name.starts_with("n_structure_100000_opening_arrays")
            || name.starts_with("n_structure_open_array_object")
        {
            assert!(
                matches!(
                    parse(&bytes, &Limits::DEFAULT),
                    Err(ParseError::TooDeep { .. })
                ),
                "{name}"
            );
            checked += 1;
        }
    }
    assert_eq!(checked, 2);
}
