//! The typed bridge: `to_value`, `from_value`, `canonical_bytes_of`,
//! `parse_as` and the conversions to and from `serde_json::Value`.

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

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use tatarus_canon::{
    DecodeError, EncodeError, Limits, Number, ParseAsError, ParseError, Value, canonical_bytes_of,
    from_serde_json, from_value, parse, parse_as, to_canonical_bytes, to_serde_json, to_value,
};

#[derive(Debug, PartialEq, Serialize, Deserialize)]
struct Call {
    tool: String,
    amount: f64,
    count: u32,
    note: Option<String>,
    tags: Vec<String>,
}

fn call() -> Call {
    Call {
        tool: "pay".into(),
        amount: 500.5,
        count: 2,
        note: None,
        tags: vec!["a".into(), "b".into()],
    }
}

#[derive(Debug, PartialEq, Serialize, Deserialize)]
enum Shape {
    Unit,
    Newtype(u8),
    Tuple(u8, String),
    Struct { x: i8 },
}

#[test]
fn a_struct_round_trips_through_a_value() {
    let value = to_value(&call()).unwrap();
    assert_eq!(
        value.pointer("/amount").and_then(Value::as_f64),
        Some(500.5)
    );
    assert_eq!(value.pointer("/note"), Some(&Value::Null));
    assert_eq!(from_value::<Call>(&value).unwrap(), call());
}

#[test]
fn enums_use_the_externally_tagged_form() {
    let shapes = [
        Shape::Unit,
        Shape::Newtype(7),
        Shape::Tuple(1, "x".into()),
        Shape::Struct { x: -3 },
    ];
    let texts: Vec<String> = shapes
        .iter()
        .map(|s| String::from_utf8(canonical_bytes_of(s).unwrap()).unwrap())
        .collect();
    assert_eq!(
        texts,
        [
            r#""Unit""#,
            r#"{"Newtype":7}"#,
            r#"{"Tuple":[1,"x"]}"#,
            r#"{"Struct":{"x":-3}}"#
        ]
    );
    for shape in shapes {
        let back: Shape = from_value(&to_value(&shape).unwrap()).unwrap();
        assert_eq!(back, shape);
    }
}

#[test]
fn nan_and_infinity_are_refused_not_turned_into_null() {
    for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
        assert_eq!(to_value(&x), Err(EncodeError::NotFinite));
        assert_eq!(to_value(&vec![1.0, x]), Err(EncodeError::NotFinite));
    }
    assert_eq!(to_value(&f32::NAN), Err(EncodeError::NotFinite));
    assert_eq!(to_value(&f32::INFINITY), Err(EncodeError::NotFinite));
}

#[test]
fn integers_beyond_the_safe_range_are_refused() {
    assert!(to_value(&9_007_199_254_740_991_i64).is_ok());
    assert!(to_value(&-9_007_199_254_740_991_i64).is_ok());
    for refused in [
        to_value(&9_007_199_254_740_992_i64),
        to_value(&-9_007_199_254_740_992_i64),
        to_value(&i64::MAX),
        to_value(&u64::MAX),
        to_value(&9_007_199_254_740_992_u64),
        to_value(&i128::MAX),
        to_value(&u128::MAX),
        to_value(&i128::MIN),
    ] {
        assert_eq!(refused, Err(EncodeError::IntegerOutOfRange));
    }
    assert_eq!(to_value(&5_u128).unwrap(), Value::from(5u8));
    assert_eq!(to_value(&-5_i128).unwrap(), Value::from(-5i8));
}

#[test]
fn map_keys_must_be_strings() {
    let mut by_number = BTreeMap::new();
    by_number.insert(1_u32, "a");
    assert_eq!(to_value(&by_number), Err(EncodeError::KeyNotString));
    let mut by_bool = BTreeMap::new();
    by_bool.insert(true, 1);
    assert_eq!(to_value(&by_bool), Err(EncodeError::KeyNotString));
    let mut by_pair = BTreeMap::new();
    by_pair.insert((1, 2), 1);
    assert_eq!(to_value(&by_pair), Err(EncodeError::KeyNotString));
    let mut by_text = BTreeMap::new();
    by_text.insert("k", 1);
    assert_eq!(
        to_value(&by_text)
            .unwrap()
            .pointer("/k")
            .and_then(Value::as_i64),
        Some(1)
    );
    // An enum with only unit variants is text.
    #[derive(Serialize, PartialEq, Eq, PartialOrd, Ord)]
    enum Key {
        Alpha,
    }
    let mut by_enum = BTreeMap::new();
    by_enum.insert(Key::Alpha, 1);
    assert_eq!(canonical_bytes_of(&by_enum).unwrap(), br#"{"Alpha":1}"#);
}

#[test]
fn flattened_members_that_repeat_a_name_are_refused() {
    #[derive(Serialize)]
    struct Inner {
        a: u8,
    }
    #[derive(Serialize)]
    struct Outer {
        a: u8,
        #[serde(flatten)]
        inner: Inner,
    }
    assert_eq!(
        to_value(&Outer {
            a: 1,
            inner: Inner { a: 2 }
        }),
        Err(EncodeError::DuplicateKey)
    );
}

#[test]
fn a_float_of_32_bits_is_written_as_the_decimal_it_prints_as() {
    assert_eq!(canonical_bytes_of(&0.1_f32).unwrap(), b"0.1");
    assert_eq!(canonical_bytes_of(&16_777_216.0_f32).unwrap(), b"16777216");
    assert_eq!(canonical_bytes_of(&1e30_f32).unwrap(), b"1e+30");
}

#[test]
fn nesting_beyond_the_limit_is_refused_when_writing() {
    let mut value = Value::Null;
    for _ in 0..126 {
        value = Value::Array(vec![value]);
    }
    assert!(to_value(&value).is_ok());
    let deeper = Value::Array(vec![value]);
    assert_eq!(to_value(&deeper), Err(EncodeError::TooDeep { max: 126 }));
    assert_eq!(
        to_serde_json(&deeper),
        Err(EncodeError::TooDeep { max: 126 })
    );
    assert_eq!(
        from_value::<Value>(&deeper),
        Err(DecodeError::TooDeep { max: 126 })
    );
}

#[test]
fn a_value_serialises_as_itself() {
    let value = parse(
        br#"{"b":[1,2.5,"x",null,true],"a":{"c":-0}}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(to_value(&value).unwrap(), value);
    assert_eq!(
        canonical_bytes_of(&value).unwrap(),
        br#"{"a":{"c":0},"b":[1,2.5,"x",null,true]}"#
    );
}

#[test]
fn a_free_form_value_field_is_read_through_from_value_and_parse_as() {
    #[derive(Debug, Deserialize, PartialEq)]
    struct Request {
        method: String,
        params: Value,
    }
    let request: Request = parse_as(
        br#"{"method":"m","params":{"n":1.0,"l":[true]}}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    assert_eq!(
        request.params.pointer("/n").and_then(Value::as_i64),
        Some(1)
    );
    // A typed integer beyond the safe range cannot reach a `Value` field.
    let direct = serde_json::from_str::<Value>("9007199254740993");
    assert!(direct.is_err());
    // A deserializer that has already turned digits into a double cannot say
    // how they were written, so it accepts digits that `parse` refuses
    // because the double they read as (1e20) is not what they say.
    let digits = "100000000000000000001";
    assert!(serde_json::from_str::<Value>(digits).is_ok());
    assert!(parse(digits.as_bytes(), &Limits::DEFAULT).is_err());
    // A duplicate name cannot be hidden in the free-form part.
    let refused = parse_as::<Request>(
        br#"{"method":"m","params":{"a":1,"a":2}}"#,
        &Limits::DEFAULT,
    );
    assert!(matches!(
        refused,
        Err(ParseAsError::Parse(ParseError::DuplicateKey { .. }))
    ));
}

#[test]
fn parse_as_refuses_what_parse_refuses_and_what_the_type_refuses() {
    let limits = Limits::DEFAULT;
    // The signed-document case: a duplicate key in a document of a known type.
    let duplicate = br#"{"tool":"a","tool":"b","amount":1,"count":1,"note":null,"tags":[]}"#;
    assert!(matches!(
        parse_as::<Call>(duplicate, &limits),
        Err(ParseAsError::Parse(ParseError::DuplicateKey { .. }))
    ));
    assert!(matches!(
        parse_as::<Call>(b"\xEF\xBB\xBF{}", &limits),
        Err(ParseAsError::Parse(ParseError::ByteOrderMark))
    ));
    assert!(matches!(
        parse_as::<Call>(br#"{"tool":"a"}"#, &limits),
        Err(ParseAsError::Decode(DecodeError::Mismatch))
    ));
    let ok = br#"{"tool":"pay","amount":500.50,"count":2,"note":null,"tags":["a","b"]}"#;
    assert_eq!(parse_as::<Call>(ok, &limits).unwrap(), call());
}

#[test]
fn unknown_fields_are_refused_when_the_type_says_so() {
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Strict {
        #[allow(dead_code)]
        a: u8,
    }
    assert!(matches!(
        parse_as::<Strict>(br#"{"a":1,"b":2}"#, &Limits::DEFAULT),
        Err(ParseAsError::Decode(DecodeError::Mismatch))
    ));
}

#[test]
fn a_hostile_document_leaves_a_decode_error_short_and_printable() {
    #[derive(Debug, Deserialize)]
    struct OnlyNumber {
        #[allow(dead_code)]
        n: u8,
    }
    let hostile = format!("{{\"n\":\"\\u202e\\n{}\"}}", "x".repeat(10_000));
    let error = parse_as::<OnlyNumber>(hostile.as_bytes(), &Limits::DEFAULT).unwrap_err();
    let shown = error.to_string();
    assert!(shown.is_ascii(), "{shown}");
    assert!(!shown.contains('\n'));
    assert!(shown.len() < 2_000, "{}", shown.len());
}

#[test]
fn integers_and_doubles_decode_into_the_types_that_can_hold_them() {
    assert_eq!(from_value::<f64>(&Value::from(3u8)).unwrap(), 3.0);
    let written_as_float = parse(b"3.0", &Limits::DEFAULT).unwrap();
    assert_eq!(from_value::<u8>(&written_as_float).unwrap(), 3);
    assert!(from_value::<u8>(&parse(b"300", &Limits::DEFAULT).unwrap()).is_err());
    assert!(from_value::<u8>(&parse(b"-1", &Limits::DEFAULT).unwrap()).is_err());
    assert!(from_value::<u8>(&parse(b"1.5", &Limits::DEFAULT).unwrap()).is_err());
    assert_eq!(
        from_value::<i64>(&parse(b"-9007199254740991", &Limits::DEFAULT).unwrap()).unwrap(),
        -9_007_199_254_740_991
    );
    assert!(from_value::<u64>(&parse(b"1e30", &Limits::DEFAULT).unwrap()).is_err());
}

#[test]
fn serde_json_conversions_are_exact_and_apply_the_number_rules() {
    let value = parse(
        br#"{"a":[1,2.5,-0,1e300,"s",null,true],"b":{}}"#,
        &Limits::DEFAULT,
    )
    .unwrap();
    let json = to_serde_json(&value).unwrap();
    assert_eq!(json["a"][0].as_i64(), Some(1));
    assert_eq!(json["a"][1].as_f64(), Some(2.5));
    assert_eq!(json["a"][2].as_i64(), Some(0));
    assert_eq!(json["a"][3].as_f64(), Some(1e300));
    assert_eq!(from_serde_json(&json).unwrap(), value);

    for text in [
        "9007199254740993",
        "18446744073709551615",
        "-9223372036854775808",
    ] {
        let json: serde_json::Value = serde_json::from_str(text).unwrap();
        assert_eq!(
            from_serde_json(&json),
            Err(EncodeError::IntegerOutOfRange),
            "{text}"
        );
    }
    let json: serde_json::Value = serde_json::from_str("1.0").unwrap();
    assert_eq!(from_serde_json(&json).unwrap().as_i64(), Some(1));
    // 1e20 is a double `serde_json` keeps as a float. Its canonical spelling
    // is plain digits, which `parse` refuses, so the bridge must refuse it too.
    let json: serde_json::Value = serde_json::from_str("1e20").unwrap();
    assert_eq!(from_serde_json(&json), Err(EncodeError::IntegerOutOfRange));
    let json: serde_json::Value = serde_json::from_str("1e21").unwrap();
    assert!(from_serde_json(&json).is_ok());
    let mut deep = serde_json::Value::Null;
    for _ in 0..127 {
        deep = serde_json::Value::Array(vec![deep]);
    }
    assert_eq!(
        from_serde_json(&deep),
        Err(EncodeError::TooDeep { max: 126 })
    );
}

#[test]
fn canonical_bytes_of_a_value_that_holds_a_large_double_is_the_rfc_spelling() {
    // The one way to such bytes is a `Value` built by hand: `to_value`
    // refuses the double, and `parse` refuses the bytes.
    let value = Value::Number(Number::from_f64(1e20).unwrap());
    assert_eq!(to_canonical_bytes(&value), b"100000000000000000000");
    assert_eq!(
        canonical_bytes_of(&value).unwrap_err(),
        EncodeError::IntegerOutOfRange
    );
    assert!(matches!(
        parse(b"100000000000000000000", &Limits::DEFAULT),
        Err(ParseError::NumberOutOfRange { .. })
    ));
}

#[test]
fn a_decode_error_never_quotes_the_document() {
    #[derive(Debug, Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Strict {
        #[allow(dead_code)]
        amount: u64,
    }
    // An unknown member name, a value of the wrong kind and a missing member
    // each make serde compose a message that quotes the document. None of
    // what the document says reaches the error, however it is displayed.
    let documents: [&[u8]; 3] = [
        br#"{"amount":1,"token-shaped-member":2}"#,
        br#"{"amount":"not-for-the-log"}"#,
        br#"{"other":"not-for-the-log"}"#,
    ];
    for document in documents {
        let error = parse_as::<Strict>(document, &Limits::DEFAULT).unwrap_err();
        assert_eq!(error, ParseAsError::Decode(DecodeError::Mismatch));
        for text in [error.to_string(), format!("{error:?}")] {
            assert!(!text.contains("not-for-the-log"), "{text}");
            assert!(!text.contains("token-shaped-member"), "{text}");
            assert!(!text.contains("amount"), "{text}");
        }
    }
    let value = parse(br#"{"amount":"not-for-the-log"}"#, &Limits::DEFAULT).unwrap();
    let error = from_value::<Strict>(&value).unwrap_err();
    assert_eq!(error, DecodeError::Mismatch);
    assert!(!error.to_string().contains("not-for-the-log"));
}

#[test]
fn to_value_refuses_a_double_that_parse_would_refuse_when_written() {
    // 2^53 and above, below 10^21: written as plain digits that the strict
    // parser refuses (decision V9), so they are refused here instead.
    for refused in [
        9_007_199_254_740_992.0_f64,
        -9_007_199_254_740_992.0,
        1e20,
        123_456_789_012_345_680_000.0,
        999_999_999_999_999_900_000.0,
    ] {
        assert_eq!(
            to_value(&refused).unwrap_err(),
            EncodeError::IntegerOutOfRange,
            "{refused}"
        );
    }
    // A single-precision float is widened through its shortest decimal, and
    // the same rule applies to what that names.
    assert_eq!(
        to_value(&1e20_f32).unwrap_err(),
        EncodeError::IntegerOutOfRange
    );
    // Everything else that is written reads back as the same value.
    for accepted in [
        9_007_199_254_740_991.0_f64,
        -9_007_199_254_740_991.0,
        1e21,
        1.5e22,
        0.5,
        1e-7,
    ] {
        let value = to_value(&accepted).unwrap();
        let bytes = canonical_bytes_of(&accepted).unwrap();
        assert_eq!(
            parse(&bytes, &Limits::DEFAULT).unwrap(),
            value,
            "{accepted}"
        );
    }
}
