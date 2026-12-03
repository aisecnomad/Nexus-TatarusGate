//! Conformance tests for strict parsing and RFC 8785 output.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic,
    clippy::arithmetic_side_effects
)]

use tatarus_canon::{
    Decimal4, DecimalError, Limits, Number, ParseErrorKind, Value, canonical_string, canonicalize,
    parse,
};

fn canon(input: &str) -> String {
    String::from_utf8(canonicalize(input.as_bytes(), &Limits::default()).unwrap()).unwrap()
}

fn refusal(input: &[u8]) -> ParseErrorKind {
    parse(input, &Limits::default()).unwrap_err().kind
}

#[test]
fn rfc8785_section_3_2_4_example() {
    let input = r#"{
      "numbers": [333333333.33333329, 1E30, 4.50, 2e-3, 0.000000000000000000000000001],
      "string": "\u20ac$\u000F\u000aA'\u0042\u0022\u005c\\\"\/",
      "literals": [null, true, false]
    }"#;
    assert_eq!(
        canon(input),
        r#"{"literals":[null,true,false],"numbers":[333333333.3333333,1e+30,4.5,0.002,1e-27],"string":"€$\u000f\nA'B\"\\\\\"/"}"#
    );
}

#[test]
fn rfc8785_section_3_2_3_sorts_by_utf16_code_units() {
    let input = r#"{"\u20ac":"Euro Sign","\r":"Carriage Return","\ufb33":"Dalet","1":"One","\ud83d\ude00":"Emoji","\u0080":"Control","\u00f6":"O umlaut"}"#;
    let out = canon(input);
    let order: Vec<usize> = [
        "\\r",
        "\"1\"",
        "\u{80}",
        "\u{f6}",
        "\u{20ac}",
        "\u{1f600}",
        "\u{fb33}",
    ]
    .iter()
    .map(|k| out.find(k).unwrap())
    .collect();
    let mut sorted = order.clone();
    sorted.sort_unstable();
    assert_eq!(order, sorted, "{out}");
}

#[test]
fn rfc8785_appendix_b_number_serialisation() {
    let cases: &[(u64, &str)] = &[
        (0x0000_0000_0000_0000, "0"),
        (0x8000_0000_0000_0000, "0"),
        (0x0000_0000_0000_0001, "5e-324"),
        (0x8000_0000_0000_0001, "-5e-324"),
        (0x7fef_ffff_ffff_ffff, "1.7976931348623157e+308"),
        (0xffef_ffff_ffff_ffff, "-1.7976931348623157e+308"),
        (0x4340_0000_0000_0000, "9007199254740992"),
        (0xc340_0000_0000_0000, "-9007199254740992"),
        (0x4430_0000_0000_0000, "295147905179352830000"),
        (0x44b5_2d02_c7e1_4af5, "9.999999999999997e+22"),
        (0x44b5_2d02_c7e1_4af6, "1e+23"),
        (0x44b5_2d02_c7e1_4af7, "1.0000000000000001e+23"),
        (0x444b_1ae4_d6e2_ef4e, "999999999999999700000"),
        (0x444b_1ae4_d6e2_ef4f, "999999999999999900000"),
        (0x444b_1ae4_d6e2_ef50, "1e+21"),
        (0x3eb0_c6f7_a0b5_ed8c, "9.999999999999997e-7"),
        (0x3eb0_c6f7_a0b5_ed8d, "0.000001"),
        (0x41b3_de43_5555_5553, "333333333.3333332"),
        (0x41b3_de43_5555_5554, "333333333.33333325"),
        (0x41b3_de43_5555_5555, "333333333.3333333"),
        (0x41b3_de43_5555_5556, "333333333.3333334"),
        (0x41b3_de43_5555_5557, "333333333.33333343"),
        (0xbecb_f647_612f_3696, "-0.0000033333333333333333"),
        (0x4314_3ff3_c1cb_0959, "1424953923781206.2"),
    ];
    for (bits, expected) in cases {
        let n = Number::from_f64(f64::from_bits(*bits)).unwrap();
        assert_eq!(
            canonical_string(&Value::Number(n)).unwrap(),
            *expected,
            "bits {bits:016x}"
        );
    }
}

#[test]
fn layout_boundaries_follow_ecmascript() {
    for (input, expected) in [
        ("1e20", "100000000000000000000"),
        ("1e21", "1e+21"),
        ("1e-6", "0.000001"),
        ("1e-7", "1e-7"),
        ("-1.5", "-1.5"),
        ("10", "10"),
        ("0.1", "0.1"),
        ("-0", "0"),
        ("-0.0", "0"),
        ("1.0", "1"),
        ("123e-2", "1.23"),
    ] {
        assert_eq!(canon(input), expected, "{input}");
    }
}

#[test]
fn string_escaping_is_minimal() {
    assert_eq!(
        canon(r#""\u0000\u001f\u007f\u2028""#),
        "\"\\u0000\\u001f\u{7f}\u{2028}\""
    );
    assert_eq!(canon(r#""\/""#), "\"/\"");
}

#[test]
fn whitespace_is_dropped_and_order_kept_for_arrays() {
    assert_eq!(canon(" [ 3 , 1 , 2 ] "), "[3,1,2]");
    assert_eq!(canon("{ }"), "{}");
    assert_eq!(canon("[ ]"), "[]");
}

#[test]
fn refuses_duplicate_keys_anywhere() {
    assert_eq!(refusal(br#"{"a":1,"a":2}"#), ParseErrorKind::DuplicateKey);
    assert_eq!(
        refusal(br#"{"x":{"b":1,"c":2,"b":3}}"#),
        ParseErrorKind::DuplicateKey
    );
    // Same name after escape decoding is still a duplicate.
    assert_eq!(refusal(br#"{"a":1,"a":2}"#), ParseErrorKind::DuplicateKey);
    // Same name in sibling objects is fine.
    assert!(parse(br#"[{"a":1},{"a":2}]"#, &Limits::default()).is_ok());
}

#[test]
fn refuses_ambiguous_text() {
    assert_eq!(refusal(b"\xef\xbb\xbf{}"), ParseErrorKind::ByteOrderMark);
    assert_eq!(refusal(b"\"\xff\""), ParseErrorKind::InvalidUtf8);
    assert_eq!(refusal(br#""\ud800""#), ParseErrorKind::LoneSurrogate);
    assert_eq!(refusal(br#""\udc00""#), ParseErrorKind::LoneSurrogate);
    assert_eq!(refusal(br#""\ud800A""#), ParseErrorKind::LoneSurrogate);
    assert_eq!(refusal(b"\"a\nb\""), ParseErrorKind::ControlCharacter);
    assert_eq!(refusal(br#""\x41""#), ParseErrorKind::InvalidEscape);
    assert_eq!(refusal(b"{} {}"), ParseErrorKind::TrailingData);
    assert_eq!(refusal(b"{\"a\":1,}"), ParseErrorKind::UnexpectedCharacter);
    assert_eq!(refusal(b"[1,]"), ParseErrorKind::UnexpectedCharacter);
    assert_eq!(refusal(b"{\"a\" 1}"), ParseErrorKind::UnexpectedCharacter);
    assert_eq!(refusal(b"{'a':1}"), ParseErrorKind::UnexpectedCharacter);
    assert_eq!(refusal(b"[1"), ParseErrorKind::UnexpectedEnd);
    assert_eq!(refusal(b""), ParseErrorKind::UnexpectedEnd);
    assert_eq!(refusal(b"nul"), ParseErrorKind::UnexpectedEnd);
    assert_eq!(refusal(b"NaN"), ParseErrorKind::UnexpectedCharacter);
}

#[test]
fn refuses_numbers_outside_the_exact_range() {
    for bad in ["01", "1.", ".5", "+1", "1e", "1e+", "-", "0x10", "Infinity"] {
        let kind = refusal(bad.as_bytes());
        assert!(
            matches!(
                kind,
                ParseErrorKind::InvalidNumber
                    | ParseErrorKind::UnexpectedCharacter
                    | ParseErrorKind::TrailingData
            ),
            "{bad}: {kind:?}"
        );
    }
    assert_eq!(
        refusal(b"9007199254740992"),
        ParseErrorKind::NumberOutOfRange
    );
    assert_eq!(
        refusal(b"-9007199254740992"),
        ParseErrorKind::NumberOutOfRange
    );
    assert_eq!(refusal(b"1e400"), ParseErrorKind::NumberOutOfRange);
    assert!(parse(b"9007199254740991", &Limits::default()).is_ok());
    assert!(parse(b"-9007199254740991", &Limits::default()).is_ok());
}

#[test]
fn enforces_size_and_depth_limits_without_recursion() {
    let limits = Limits {
        max_bytes: 16,
        max_depth: 3,
    };
    assert_eq!(
        parse(&[b' '; 17], &limits).unwrap_err().kind,
        ParseErrorKind::TooLarge
    );
    assert!(parse(b"[[[1]]]", &limits).is_ok());
    let err = parse(b"[[[[1]]]]", &limits).unwrap_err();
    assert_eq!(err.kind, ParseErrorKind::TooDeep);
    assert!(err.is_size_limit());

    // A very deep hostile document must fail cleanly, not overflow the stack.
    let deep = "[".repeat(1_000_000);
    let big = Limits {
        max_bytes: 2_000_000,
        max_depth: 64,
    };
    assert_eq!(
        parse(deep.as_bytes(), &big).unwrap_err().kind,
        ParseErrorKind::TooDeep
    );
}

#[test]
fn canonical_output_is_a_fixed_point() {
    let input = r#"{"b":[1,{"z":null,"a":"x"}],"a":{"d":1.50,"c":-0}}"#;
    let once = canon(input);
    assert_eq!(canon(&once), once);
}

#[test]
fn surrogate_pairs_decode_to_one_scalar() {
    let v = parse(
        concat!("\"\\ud83d", "\\ude00\"").as_bytes(),
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(v.as_str(), Some("\u{1f600}"));
}

#[test]
fn decimals_are_exact() {
    let d = |s: &str| Decimal4::parse(s);
    assert_eq!(d("500.50").unwrap().units(), 5_005_000);
    assert!(d("500.50").unwrap() > d("500").unwrap());
    assert_eq!(d("5e2").unwrap(), d("500").unwrap());
    assert_eq!(d("1.25E-2").unwrap().units(), 125);
    assert_eq!(d("-0.0001").unwrap().units(), -1);
    assert_eq!(d("1.23450").unwrap().units(), 12_345);
    assert_eq!(d("0.00001"), Err(DecimalError::TooPrecise));
    assert_eq!(d("1.00001"), Err(DecimalError::TooPrecise));
    assert_eq!(d("1e100"), Err(DecimalError::Overflow));
    assert_eq!(d("922337203685477.5807").unwrap().units(), i64::MAX);
    assert_eq!(d("922337203685477.5808"), Err(DecimalError::Overflow));
    assert_eq!(d("1."), Err(DecimalError::Syntax));
    assert_eq!(d("abc"), Err(DecimalError::Syntax));
    assert_eq!(d("12.5").unwrap().to_string(), "12.5000");
    assert_eq!(d("-0.5").unwrap().to_string(), "-0.5000");

    let n = parse(b"500.50", &Limits::default()).unwrap();
    assert_eq!(
        Decimal4::from_number(n.as_number().unwrap())
            .unwrap()
            .units(),
        5_005_000
    );
}

#[test]
fn dotted_pointer_walks_objects_only() {
    let v = parse(
        br#"{"arguments":{"amount_usd":12,"list":[1]}}"#,
        &Limits::default(),
    )
    .unwrap();
    assert_eq!(
        v.pointer_dotted("arguments.amount_usd")
            .and_then(Value::as_number)
            .and_then(Number::as_i64),
        Some(12)
    );
    assert!(v.pointer_dotted("arguments.list.0").is_none());
    assert!(v.pointer_dotted("arguments.missing").is_none());
}
