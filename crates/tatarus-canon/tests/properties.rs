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
    EncodeError, Limits, Number, Object, Value, from_serde_json, parse, to_canonical_bytes,
    to_serde_json,
};

const TWO_POW_53: f64 = 9_007_199_254_740_992.0;
const TEN_POW_21: f64 = 1e21;

/// Any finite double that `parse` reads. A number from 2^53 up to, but not
/// including, 10^21 in magnitude is refused whatever it is spelled as (V9,
/// `Range`), so its canonical spelling is not read back; those doubles are
/// left out here and have a test of their own below.
fn readable_double() -> impl Strategy<Value = f64> {
    any::<u64>()
        .prop_map(f64::from_bits)
        .prop_filter("finite, and not in [2^53, 10^21)", |x| {
            x.is_finite() && !(TWO_POW_53..TEN_POW_21).contains(&x.abs())
        })
}

/// The decimal value of a number spelled as JSON spells it, as a sign, the
/// digits with the point removed, and the power of ten the last digit stands
/// for. Two spellings are compared by lining their last digits up, which is
/// a different method from the one `parse` uses (it strips trailing zeros).
fn decimal_parts(text: &str) -> (bool, Vec<u8>, i64) {
    let (negative, rest) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (mantissa, exponent) = match rest.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, exponent.parse::<i64>().unwrap()),
        None => (rest, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
    let digits: Vec<u8> = whole.bytes().chain(fraction.bytes()).collect();
    (
        negative,
        digits,
        exponent - i64::try_from(fraction.len()).unwrap(),
    )
}

fn same_decimal(a: &str, b: &str) -> bool {
    let (negative_a, mut digits_a, exponent_a) = decimal_parts(a);
    let (negative_b, mut digits_b, exponent_b) = decimal_parts(b);
    let lowest = exponent_a.min(exponent_b);
    digits_a.extend(std::iter::repeat_n(
        b'0',
        usize::try_from(exponent_a - lowest).unwrap(),
    ));
    digits_b.extend(std::iter::repeat_n(
        b'0',
        usize::try_from(exponent_b - lowest).unwrap(),
    ));
    let strip =
        |digits: Vec<u8>| -> Vec<u8> { digits.into_iter().skip_while(|d| *d == b'0').collect() };
    let (digits_a, digits_b) = (strip(digits_a), strip(digits_b));
    if digits_a.is_empty() && digits_b.is_empty() {
        return true;
    }
    negative_a == negative_b && digits_a == digits_b
}

/// The plain digits of a number written as Rust writes `{:e}` (`1.5e18`), or
/// the text itself when that would need an exponent of 21 or more, which is
/// where RFC 8785 stops writing plain digits.
fn plain_digits_of(shortest: &str) -> String {
    let (negative, digits, exponent) = decimal_parts(shortest);
    let digit_count = i64::try_from(digits.len()).unwrap();
    // Value is below 10^21 in magnitude exactly when the digits and the
    // exponent put the leading digit below the 21st place.
    if digit_count + exponent > 21 {
        return shortest.to_owned();
    }
    let mut out = String::new();
    if negative {
        out.push('-');
    }
    out.extend(digits.iter().map(|d| char::from(*d)));
    out.extend(std::iter::repeat_n(
        '0',
        usize::try_from(exponent.max(0)).unwrap(),
    ));
    out
}

/// Whether the value has a number of 2^53 or more in magnitude anywhere in it.
fn holds_a_large_number(value: &Value) -> bool {
    match value {
        Value::Number(number) => number.as_f64().abs() >= TWO_POW_53,
        Value::Array(items) => items.iter().any(holds_a_large_number),
        Value::Object(object) => object
            .iter()
            .any(|(_, member)| holds_a_large_number(member)),
        Value::Null | Value::Bool(_) | Value::String(_) => false,
    }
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
            match from_serde_json(&theirs) {
                Ok(read_by_them) => prop_assert_eq!(read_by_them, ours.clone()),
                // `serde_json::Value` holds `9007199254740992` as a 64-bit
                // integer, and an integer type promises an exact value for
                // every number of its type, which beyond 2^53 - 1 a double
                // cannot keep, so `from_serde_json` refuses it. `parse` has
                // the spelling and accepts it when the digits are the
                // canonical form. The refusal is the bridge's and is right;
                // what matters here is that it is the only way they differ.
                Err(EncodeError::IntegerOutOfRange) => prop_assert!(holds_a_large_number(&ours)),
                Err(error) => prop_assert!(false, "{:?}", error),
            }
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
        let plain = !text.contains(['.', 'e', 'E']);
        if !reference.is_finite() {
            prop_assert!(result.is_err(), "{} was accepted", text);
        } else if reference.abs() < TWO_POW_53 {
            // Below 2^53 the spelling cannot change what a reader makes of
            // the number: any finite double, and every plain-digit integer
            // that is below it.
            let read = result.unwrap_or_else(|e| panic!("{text}: {e}")).as_f64().unwrap();
            prop_assert!(read.to_bits() == reference.to_bits() || (read == 0.0 && reference == 0.0), "{} read as {}", text, read);
        } else if reference.abs() < TEN_POW_21 {
            // From 2^53 up to 10^21 a number is refused however it is
            // spelled (V9, `Range`).
            prop_assert!(result.is_err(), "{} was accepted", text);
        } else {
            // From 10^21 up, a number is accepted when the canonical
            // spelling of its double says what was written. Its canonical
            // spelling has an exponent, so plain digits never are that
            // spelling. The oracle is the standard library's shortest-digits
            // formatter and the comparison below, not this crate's.
            let canonical = format!("{reference:e}");
            let faithful = if plain {
                text == plain_digits_of(&canonical)
            } else {
                same_decimal(&text, &canonical)
            };
            // A spelling of a large number is at most 64 characters.
            let expected = faithful && text.len() <= 64;
            prop_assert_eq!(result.is_ok(), expected, "{} with canonical form {}", text, canonical);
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

proptest! {
    #![proptest_config(config(4096))]

    // Every double from 2^53 up to, but not including, 10^21 in magnitude is
    // refused, whichever way it is written: as its exact digits, with ".0",
    // or as the shortest digits with an exponent, which is the canonical
    // spelling of the same number. A reader that keeps integers exact and one
    // that reads doubles read the first two differently, and the pinned
    // Nexus-Symbiote reader refuses the canonical spelling of every such
    // number, so none of them can be in a document that both must read.
    #[test]
    fn every_double_from_2_pow_53_up_to_10_pow_21_is_refused_however_it_is_written(
        bits in (any::<bool>(), 1076_u64..=1092, 0_u64..(1 << 52)).prop_filter_map(
            "in [2^53, 10^21)",
            // Biased exponents 1076 to 1092 are 2^53 up to 2^70, which
            // reaches past 10^21; those are left out.
            |(negative, exponent, fraction)| {
                let bits = (u64::from(negative) << 63) | (exponent << 52) | fraction;
                (f64::from_bits(bits).abs() < TEN_POW_21).then_some(bits)
            },
        )
    ) {
        let x = f64::from_bits(bits);
        let exact = format!("{x:.0}");
        for text in [exact.clone(), format!("{exact}.0"), format!("{x:e}"), format!("{x}")] {
            let result = parse(text.as_bytes(), &Limits::DEFAULT);
            prop_assert!(
                matches!(result, Err(tatarus_canon::ParseError::NumberOutOfRange { .. })),
                "{} was not refused as out of range: {:?}", text, result
            );
        }
    }

    // From 10^21 up the exact decimal expansion of a double is what a reader
    // that keeps integers exact would read from the digits. It is accepted
    // when it is the canonical spelling and refused otherwise, whichever way
    // it is written: as plain digits, or with ".0". The canonical spelling of
    // a double from 10^21 up has an exponent, so plain digits are refused.
    #[test]
    fn the_exact_digits_of_a_double_from_10_pow_21_up_are_accepted_only_if_they_are_canonical(
        bits in (any::<bool>(), 1092_u64..=1110, 0_u64..(1 << 52)).prop_filter_map(
            "at least 10^21",
            |(negative, exponent, fraction)| {
                let bits = (u64::from(negative) << 63) | (exponent << 52) | fraction;
                (f64::from_bits(bits).abs() >= TEN_POW_21).then_some(bits)
            },
        )
    ) {
        let x = f64::from_bits(bits);
        let exact = format!("{x:.0}");
        let canonical = to_canonical_bytes(&Value::Number(Number::from_f64(x).unwrap()));
        let canonical = String::from_utf8(canonical).unwrap();
        let expected = exact == canonical;
        for text in [exact.clone(), format!("{exact}.0")] {
            let result = parse(text.as_bytes(), &Limits::DEFAULT);
            prop_assert_eq!(result.is_ok(), expected, "{} against {}", text, canonical);
        }
        // The shortest digits with an exponent say exactly what the
        // canonical spelling says, so they are always accepted, and the
        // canonical bytes of the result are the canonical spelling.
        let shortest = format!("{x:e}");
        let parsed = parse(shortest.as_bytes(), &Limits::DEFAULT).unwrap();
        prop_assert_eq!(to_canonical_bytes(&parsed), canonical.into_bytes());
    }

    // Whatever is accepted is written in a form that is accepted again and
    // written the same way.
    #[test]
    fn an_accepted_number_is_a_fixed_point_of_read_and_write(text in number_text()) {
        if let Ok(value) = parse(text.as_bytes(), &Limits::DEFAULT) {
            let once = to_canonical_bytes(&value);
            let again = parse(&once, &Limits::DEFAULT).unwrap();
            prop_assert_eq!(&again, &value);
            prop_assert_eq!(to_canonical_bytes(&again), once);
        }
    }
}
