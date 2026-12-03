//! Properties of the parser and the canonical writer over generated input.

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

use proptest::prelude::*;
use tatarus_canon::{
    Limits, Number, Object, Value, from_serde_json, parse, to_canonical_bytes, to_serde_json,
};

const TWO_POW_53: f64 = 9_007_199_254_740_992.0;

/// A double whose canonical spelling `parse` reads back. RFC 8785 writes an
/// integral double from 2^53 up to 10^21 as plain digits, which `parse`
/// refuses on purpose (see `tests/rfc8785.rs`).
fn readable_double() -> impl Strategy<Value = f64> {
    any::<u64>()
        .prop_map(f64::from_bits)
        .prop_filter("finite", |x| x.is_finite())
        .prop_filter("canonical spelling is readable", |x| {
            let magnitude = x.abs();
            !(TWO_POW_53..1e21).contains(&magnitude)
        })
}

fn number() -> impl Strategy<Value = Number> {
    prop_oneof![
        (-9_007_199_254_740_991_i64..=9_007_199_254_740_991)
            .prop_map(|n| Number::from_i64(n).unwrap()),
        readable_double().prop_map(|x| Number::from_f64(x).unwrap()),
        // Integral doubles around the powers of two and ten.
        (-1_000_i64..1_000)
            .prop_map(|n| Number::from_f64(f64::from(i32::try_from(n).unwrap()) * 0.25).unwrap()),
    ]
}

fn text() -> impl Strategy<Value = String> {
    prop_oneof![
        any::<String>(),
        "[a-c\u{0}-\u{1f}\"\\\\/\u{7f}\u{80}\u{ff}\u{7ff}\u{800}\u{d7ff}\u{e000}\u{fb33}\u{ffff}\u{10000}\u{1f600}]{0,6}",
    ]
}

fn value() -> impl Strategy<Value = Value> {
    let leaf = prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::Bool),
        number().prop_map(Value::Number),
        text().prop_map(Value::String),
    ];
    leaf.prop_recursive(4, 48, 6, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..6).prop_map(Value::Array),
            proptest::collection::vec((text(), inner), 0..6).prop_map(|members| {
                let mut object = Object::new();
                for (name, member) in members {
                    // A generated name that repeats is dropped: the first stays.
                    let _first_wins = object.insert(name, member);
                }
                Value::Object(object)
            }),
        ]
    })
}

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7310),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// Mutates valid JSON: bytes replaced, inserted, deleted and swapped.
fn mutated_json() -> impl Strategy<Value = Vec<u8>> {
    (
        value(),
        proptest::collection::vec((any::<usize>(), any::<u8>(), 0u8..4), 0..4),
    )
        .prop_map(|(value, edits)| {
            let mut bytes = to_canonical_bytes(&value);
            for (position, byte, kind) in edits {
                if bytes.is_empty() {
                    break;
                }
                let at = position % bytes.len();
                match kind {
                    0 => bytes[at] = byte,
                    1 => bytes.insert(at, byte),
                    2 => {
                        bytes.remove(at);
                    }
                    _ => {
                        let other = position.wrapping_mul(31) % bytes.len();
                        bytes.swap(at, other);
                    }
                }
            }
            bytes
        })
}

proptest! {
    #![proptest_config(config(2048))]

    #[test]
    fn parsing_the_canonical_form_gives_the_value_back(v in value()) {
        let bytes = to_canonical_bytes(&v);
        let back = parse(&bytes, &Limits::new(1 << 24, 64, 1 << 20)).unwrap();
        prop_assert_eq!(back, v);
    }

    #[test]
    fn the_canonical_form_is_idempotent_through_a_parse(v in value()) {
        let once = to_canonical_bytes(&v);
        let twice = to_canonical_bytes(&parse(&once, &Limits::new(1 << 24, 64, 1 << 20)).unwrap());
        prop_assert_eq!(once, twice);
    }

    #[test]
    fn the_canonical_form_has_no_whitespace_outside_strings_and_sorted_names(v in value()) {
        let bytes = to_canonical_bytes(&v);
        let text = std::str::from_utf8(&bytes).unwrap();
        // Every name list is in UTF-16 order: checked on the value.
        fn sorted(v: &Value) -> bool {
            match v {
                Value::Array(items) => items.iter().all(sorted),
                Value::Object(object) => {
                    let names: Vec<&str> = object.iter().map(|(n, _)| n).collect();
                    let ordered = names.windows(2).all(|w| w[0].encode_utf16().lt(w[1].encode_utf16()));
                    ordered && object.iter().all(|(_, m)| sorted(m))
                }
                Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => true,
            }
        }
        prop_assert!(sorted(&v));
        // Outside strings there is no space or newline: strip strings and look.
        let mut in_string = false;
        let mut escaped = false;
        for c in text.chars() {
            if in_string {
                if escaped { escaped = false; } else if c == '\\' { escaped = true; } else if c == '"' { in_string = false; }
            } else if c == '"' {
                in_string = true;
            } else {
                prop_assert!(!c.is_whitespace(), "{text}");
            }
        }
    }

    #[test]
    fn what_this_parser_accepts_serde_json_accepts_with_the_same_value(bytes in mutated_json()) {
        if let Ok(ours) = parse(&bytes, &Limits::DEFAULT) {
            let theirs: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            prop_assert_eq!(from_serde_json(&theirs).unwrap(), ours.clone());
            // And the other way: handing the value to another library and
            // reading it back changes nothing.
            prop_assert_eq!(from_serde_json(&to_serde_json(&ours).unwrap()).unwrap(), ours);
        }
    }

    #[test]
    fn no_byte_string_makes_the_parser_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
        let _outcome = parse(&bytes, &Limits::DEFAULT);
    }

    #[test]
    fn no_mutation_of_valid_json_makes_the_parser_panic(bytes in mutated_json()) {
        let _outcome = parse(&bytes, &Limits::new(1 << 16, 8, 64));
    }

    #[test]
    fn json_like_text_does_not_panic(text in "[\\[\\]{}:,\"\\\\0-9a-fA-FeE+.\\- \\n\\ttrufalsn]{0,64}") {
        let _outcome = parse(text.as_bytes(), &Limits::DEFAULT);
    }

    #[test]
    fn numbers_agree_with_the_standard_library(x in readable_double()) {
        // The canonical text of any double reads back as that double.
        let text = Value::Number(Number::from_f64(x).unwrap());
        let canonical = String::from_utf8(to_canonical_bytes(&text)).unwrap();
        let parsed = parse(canonical.as_bytes(), &Limits::DEFAULT).unwrap();
        prop_assert_eq!(parsed.as_f64().map(|y| y.to_bits() == x.to_bits() || (x == 0.0 && y == 0.0)), Some(true));
        prop_assert_eq!(canonical.parse::<f64>().unwrap() == x, true);
    }
}

// Differential against the standard library. `str::parse::<f64>` is a
// correctly rounding reference that is independent of `serde_json`, so this
// catches a tokenizer that reads a long or extreme number differently from the
// rest of the world, which is how a policy decision and a backend would
// disagree about an amount.
fn number_text() -> impl Strategy<Value = String> {
    let digits = proptest::collection::vec(
        prop_oneof![Just('0'), Just('1'), Just('5'), Just('7'), Just('9')],
        1..40,
    )
    .prop_map(|digits| digits.into_iter().collect::<String>());
    (
        any::<bool>(),
        digits.clone(),
        proptest::option::of(digits),
        proptest::option::of((any::<bool>(), 0u32..700)),
    )
        .prop_map(|(negative, whole, fraction, exponent)| {
            let mut text = String::new();
            if negative {
                text.push('-');
            }
            // JSON forbids a leading zero.
            if whole.len() > 1 && whole.starts_with('0') {
                text.push('1');
            }
            text.push_str(&whole);
            if let Some(fraction) = fraction {
                text.push('.');
                text.push_str(&fraction);
            }
            if let Some((negative, exponent)) = exponent {
                text.push('e');
                if negative {
                    text.push('-');
                }
                text.push_str(&exponent.to_string());
            }
            text
        })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 4096,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7310),
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn a_number_is_read_as_the_standard_library_reads_it_or_refused(text in number_text()) {
        let reference: f64 = text.parse().unwrap();
        let result = parse(text.as_bytes(), &Limits::DEFAULT);
        if !reference.is_finite() {
            prop_assert!(result.is_err(), "{} was accepted", text);
        } else if text.contains(['.', 'e', 'E']) {
            // Written with a fraction or an exponent: any finite double.
            let read = result.unwrap_or_else(|e| panic!("{text}: {e}")).as_f64().unwrap();
            prop_assert!(read.to_bits() == reference.to_bits() || (read == 0.0 && reference == 0.0), "{} read as {}", text, read);
        } else {
            // Plain digits: exactly the integers a double holds without
            // doubt, and nothing else.
            let exact: i128 = text.parse().unwrap_or(i128::MAX);
            let safe = exact.abs() <= 9_007_199_254_740_991;
            prop_assert_eq!(result.is_ok(), safe, "{}", text);
        }
    }

    // The second reading (taken when a large double is present) must decide
    // exactly as the first. A leading `1e30` forces it, and the same input
    // without the prefix is the first reading.
    #[test]
    fn the_two_readings_of_a_document_agree(text in "[ \\[\\]{}:,\"a-c\\\\u0-9eE.+\\-tnfrl\\t\\n]{0,24}") {
        let limits = Limits::new(4096, 60, 4096);
        let first = parse(text.as_bytes(), &limits);
        let forced = parse(format!("[1e30,{text}]").as_bytes(), &Limits::new(4096, 61, 4096));
        match (first, forced) {
            (Ok(a), Ok(b)) => prop_assert_eq!(Some(&a), b.pointer("/1")),
            // A comma at the top level is a second value alone and an array
            // element inside the wrapper.
            (Err(tatarus_canon::ParseError::TrailingData { .. }), _) | (Err(_), Err(_)) => {}
            (a, b) => prop_assert!(false, "{:?}: {:?} against {:?}", text, a, b),
        }
    }
}
