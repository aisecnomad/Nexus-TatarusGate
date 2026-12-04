//! RFC 8785 (JSON Canonicalization Scheme): the reference implementation's
//! test data, the number-serialisation vectors, and the rules of the RFC that
//! are easy to get wrong.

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

use tatarus_canon::{
    Limits, Number, Object, Value, canonical_bytes_of, parse, to_canonical_bytes,
    to_canonical_string,
};

fn fixtures() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/jcs")
}

fn canonical_of_text(text: &str) -> String {
    to_canonical_string(&parse(text.as_bytes(), &Limits::DEFAULT).unwrap())
}

fn hex_bytes(text: &str) -> Vec<u8> {
    text.split_ascii_whitespace()
        .map(|pair| u8::from_str_radix(pair, 16).unwrap())
        .collect()
}

#[test]
fn every_reference_input_canonicalises_to_exactly_the_reference_output() {
    let mut checked = 0;
    for entry in fs::read_dir(fixtures().join("input")).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name().into_string().unwrap();
        let input = fs::read(entry.path()).unwrap();
        let expected = fs::read(fixtures().join("output").join(&name)).unwrap();
        let value = parse(&input, &Limits::DEFAULT).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert_eq!(to_canonical_bytes(&value), expected, "{name}");
        checked += 1;
    }
    assert_eq!(checked, 6);
}

#[test]
fn every_reference_output_is_the_bytes_its_hex_file_spells() {
    for entry in fs::read_dir(fixtures().join("output")).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        let output = fs::read(fixtures().join("output").join(&name)).unwrap();
        let hex_name = name.replace(".json", ".txt");
        let hex = fs::read_to_string(fixtures().join("outhex").join(&hex_name)).unwrap();
        assert_eq!(output, hex_bytes(&hex), "{name}");
    }
}

#[test]
fn a_canonical_output_is_its_own_canonical_form() {
    // Canonicalising the output again changes nothing, including for
    // `values.json`, whose numbers are all either below 2^53 or at least
    // 10^21, the two ranges that `parse` reads (V9, `Range`).
    for name in [
        "arrays",
        "french",
        "structures",
        "unicode",
        "values",
        "weird",
    ] {
        let output = fs::read(fixtures().join("output").join(format!("{name}.json"))).unwrap();
        let value = parse(&output, &Limits::DEFAULT).unwrap();
        assert_eq!(to_canonical_bytes(&value), output, "{name}");
    }
}

#[test]
fn the_writer_follows_the_rfc_for_a_double_that_the_reader_refuses() {
    // RFC 8785 writes an integral double below 10^21 as plain digits, and
    // the writer does. The reader refuses every number from 2^53 up to 10^21
    // however it is spelled (V9, `Range`), so these canonical bytes cannot
    // be read back. That is the one place where the writer produces a
    // document the reader will not take: it applies to a value built in code
    // from a double, never to a document that `parse` has accepted, whose
    // canonical form is always read back and written unchanged.
    let value = Value::Array(vec![
        Value::Number(Number::from_f64(1e20).unwrap()),
        Value::Number(Number::from_f64(9_007_199_254_740_992.0).unwrap()),
    ]);
    let bytes = to_canonical_bytes(&value);
    assert_eq!(bytes, b"[100000000000000000000,9007199254740992]");
    assert!(parse(&bytes, &Limits::DEFAULT).is_err());
}

#[test]
fn the_canonical_form_of_a_double_from_10_pow_21_up_is_read_back_by_parse() {
    // From 10^21 the RFC writes an exponent. That is the canonical spelling
    // of the double, which is what `parse` requires, so the canonical bytes
    // are read back and written again unchanged.
    let value = parse(b"[1e21, 1E30, -1.5e300]", &Limits::DEFAULT).unwrap();
    let bytes = to_canonical_bytes(&value);
    assert_eq!(bytes, b"[1e+21,1e+30,-1.5e+300]");
    let again = parse(&bytes, &Limits::DEFAULT).unwrap();
    assert_eq!(again, value);
    assert_eq!(to_canonical_bytes(&again), bytes);
}

#[test]
fn number_serialisation_samples_from_the_rfc_and_the_reference() {
    for (written, canonical) in [
        ("1e21", "1e+21"),
        ("1e-7", "1e-7"),
        ("0.000001", "0.000001"),
        ("333333333.33333329", "333333333.3333333"),
        ("1E30", "1e+30"),
        ("4.50", "4.5"),
        ("2e-3", "0.002"),
        ("-0.0", "0"),
        ("-0", "0"),
        ("5e-324", "5e-324"),
        ("1.7976931348623157e308", "1.7976931348623157e+308"),
        ("9.999999999999997e22", "9.999999999999997e+22"),
        ("1e23", "1e+23"),
        // The samples of RFC 8785 appendix B.
        ("1e30", "1e+30"),
        ("0.1", "0.1"),
        ("1e-6", "0.000001"),
        ("1.5e300", "1.5e+300"),
        ("-1e21", "-1e+21"),
    ] {
        assert_eq!(canonical_of_text(written), canonical, "{written}");
    }
}

#[test]
fn number_serialisation_samples_in_the_range_the_reader_refuses() {
    // The writer follows RFC 8785 for these, which are built from the double
    // because `parse` refuses them (V9, `Range`).
    for (written, canonical) in [
        ("9007199254740992.0", "9007199254740992"),
        ("2.9514790517935283e20", "295147905179352830000"),
        ("100000000000000000000.0", "100000000000000000000"),
        ("1e20", "100000000000000000000"),
    ] {
        let x: f64 = written.parse().unwrap();
        let bytes = to_canonical_bytes(&Value::Number(Number::from_f64(x).unwrap()));
        assert_eq!(String::from_utf8(bytes).unwrap(), canonical, "{written}");
        assert!(
            parse(written.as_bytes(), &Limits::DEFAULT).is_err(),
            "{written} was accepted"
        );
    }
}

#[test]
fn the_ten_thousand_number_vectors_of_the_reference_canonicalise_exactly() {
    // Each line is `<IEEE 754 bits in hex>,<ECMAScript Number-to-string>`.
    let text = fs::read_to_string(fixtures().join("es6testfile10000.txt")).unwrap();
    let mut lines = 0;
    for line in text.lines() {
        let (bits, expected) = line.split_once(',').unwrap();
        let x = f64::from_bits(u64::from_str_radix(bits, 16).unwrap());
        let value = Value::Number(Number::from_f64(x).unwrap());
        assert_eq!(to_canonical_string(&value), expected, "{bits}");
        lines += 1;
    }
    assert_eq!(lines, 10_000);
}

#[test]
fn members_sort_by_utf16_code_units_as_in_rfc_8785_section_3_2_3() {
    let mut object = Object::new();
    for name in [
        "\u{20ac}",
        "\r",
        "\u{fb33}",
        "1",
        "\u{1f600}",
        "\u{80}",
        "\u{f6}",
    ] {
        object.insert(name, Value::Null).unwrap();
    }
    let value = Value::Object(object);
    let order: Vec<&str> = value
        .as_object()
        .unwrap()
        .iter()
        .map(|(name, _)| name)
        .collect();
    assert_eq!(
        order,
        [
            "\r",
            "1",
            "\u{80}",
            "\u{f6}",
            "\u{20ac}",
            "\u{1f600}",
            "\u{fb33}"
        ]
    );
    // The same through the text: the emoji (a surrogate pair, 0xD83D...) is
    // before U+FB33 although its UTF-8 bytes sort after.
    let text = r#"{"\u20ac":0,"\r":0,"\ufb33":0,"1":0,"\ud83d\ude00":0,"\u0080":0,"\u00f6":0}"#;
    assert_eq!(
        canonical_of_text(text),
        "{\"\\r\":0,\"1\":0,\"\u{80}\":0,\"\u{f6}\":0,\"\u{20ac}\":0,\"\u{1f600}\":0,\"\u{fb33}\":0}"
    );
    assert!("\u{1f600}".as_bytes() > "\u{fb33}".as_bytes());
}

#[test]
fn strings_are_escaped_as_in_section_3_2_2_2() {
    let value = parse(
        br#""\u0000\u0008\u0009\u000a\u000b\u000c\u000d\u001f \"\\\/\u007f\u2028\u00e9\ud83d\ude00""#,
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(
        to_canonical_string(&value),
        "\"\\u0000\\b\\t\\n\\u000b\\f\\r\\u001f \\\"\\\\/\u{7f}\u{2028}\u{e9}\u{1f600}\""
    );
}

#[test]
fn typed_values_have_the_same_canonical_form_as_their_text() {
    #[derive(serde::Serialize)]
    struct Call {
        tool: &'static str,
        amount: f64,
        args: Vec<u8>,
    }
    let call = Call {
        tool: "pay",
        amount: 500.5,
        args: vec![1, 2],
    };
    let bytes = canonical_bytes_of(&call).unwrap();
    assert_eq!(bytes, br#"{"amount":500.5,"args":[1,2],"tool":"pay"}"#);
}
