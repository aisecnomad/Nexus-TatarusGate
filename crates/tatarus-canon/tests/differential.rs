//! Differential hazards: inputs that two JSON parsers read differently. In a
//! gateway the policy engine would decide on one reading and the backend would
//! execute the other. Each test names the attack the refusal prevents.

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

use tatarus_canon::{Limits, ParseError, Value, parse, to_canonical_string};

fn read(bytes: &[u8]) -> Result<Value, ParseError> {
    parse(bytes, &Limits::DEFAULT)
}

#[test]
fn duplicate_names_are_refused() {
    // Attack: `{"amount":10,"amount":10000}`. A parser that keeps the first
    // member shows policy 10, one that keeps the last pays 10000.
    assert!(matches!(
        read(br#"{"a":1,"a":2}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    assert!(matches!(
        read(br#"{"a":1,"a":1}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    // In a nested object, in an array of objects, and after other members.
    assert!(matches!(
        read(br#"{"x":{"a":1,"b":2,"a":3}}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    assert!(matches!(
        read(br#"[{"a":1},{"b":1,"b":2}]"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    // The same name in two different objects is not a duplicate.
    assert!(read(br#"[{"a":1},{"a":2}]"#).is_ok());
    assert!(read(br#"{"a":{"a":1}}"#).is_ok());
}

#[test]
fn names_are_compared_after_unescaping() {
    // Attack: hide the second `a` behind an escape so that a byte-wise
    // duplicate check passes while the backend, which unescapes, sees two.
    assert!(matches!(
        read(br#"{"a":1,"\u0061":2}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    assert!(matches!(
        read(br#"{"\u0061":1,"a":2}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    assert!(matches!(
        read(br#"{"\u0061":1,"\u0061":2}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    assert!(matches!(
        read(br#"{"a\/b":1,"a/b":2}"#),
        Err(ParseError::DuplicateKey { .. })
    ));
    // A surrogate pair and the character itself are one name.
    assert!(matches!(
        read("{\"\\ud83d\\ude00\":1,\"\u{1f600}\":2}".as_bytes()),
        Err(ParseError::DuplicateKey { .. })
    ));
    // A name with an embedded NUL differs from the one without it: no C-string
    // truncation is applied.
    assert!(read(br#"{"a\u0000":1,"a":2}"#).is_ok());
}

#[test]
fn integers_beyond_two_to_the_53_are_refused_unless_they_are_the_canonical_spelling() {
    // Attack: 9007199254740993 is 2^53 + 1. A parser that reads doubles
    // sees 9007199254740992, one that keeps 64-bit integers sees ...993, so
    // two checks of "amount <= limit" can give opposite answers.
    for text in [
        "9007199254740993",
        "-9007199254740993",
        "9007199254740995",
        "9223372036854775807",
        "18446744073709551615",
        "18446744073709551616",
        "123456789012345678901234567890",
        // Every one of these is a double, and the digits are not what the
        // canonical form of that double says.
        "1152921504606846976",
        "1180591620717411303424",
    ] {
        assert!(
            matches!(
                read(text.as_bytes()),
                Err(ParseError::NumberOutOfRange { .. })
            ),
            "{text}"
        );
    }
    // From 2^53 up to 10^21 a number is refused however it is written (V9,
    // `Range`), including the plain-digit integers that are the canonical
    // form of their double: the pinned Nexus-Symbiote reader refuses the
    // canonical form of every number in that band, so a document that held
    // one could not be read by both.
    for text in [
        "9007199254740992",
        "-9007199254740992",
        "100000000000000000",
        "1152921504606847000",
        "100000000000000000000",
    ] {
        assert!(
            matches!(
                read(text.as_bytes()),
                Err(ParseError::NumberOutOfRange { .. })
            ),
            "{text}"
        );
    }
    assert_eq!(
        read(b"9007199254740991").unwrap().as_i64(),
        Some(9_007_199_254_740_991)
    );
    assert_eq!(
        read(b"-9007199254740991").unwrap().as_i64(),
        Some(-9_007_199_254_740_991)
    );
}

#[test]
fn a_fraction_or_an_exponent_does_not_make_a_different_integer_acceptable() {
    // Attack: write the same too-precise integer with a ".0" or as a
    // mantissa and an exponent, hoping the double rule that applies to
    // fractions waves it through. `9007199254740993.0` must not read as
    // `9007199254740992`: a reader that keeps the digits would read ...993.
    for text in [
        "9007199254740993.0",
        "9.007199254740993e15",
        "9007199254740992.5",
        "1152921504606846976.0",
        "1.152921504606846976e18",
        "1.23456789012345678e30",
    ] {
        assert!(
            matches!(
                read(text.as_bytes()),
                Err(ParseError::NumberOutOfRange { .. })
            ),
            "{text}"
        );
    }
    // These say exactly what the canonical form of their double says, and
    // are at or above 10^21. The ones that were accepted below it before V9
    // are refused: `9007199254740992.0`, `1e17`, `1152921504606847000.0`.
    for text in ["9007199254740992.0", "1e17", "1152921504606847000.0"] {
        assert!(
            matches!(
                read(text.as_bytes()),
                Err(ParseError::NumberOutOfRange { .. })
            ),
            "{text}"
        );
    }
    for (text, canonical) in [
        ("1E30", "1e+30"),
        ("1e+21", "1e+21"),
        ("1e23", "1e+23"),
        ("1e300", "1e+300"),
        ("1.1805916207174113e+21", "1.1805916207174113e+21"),
    ] {
        assert_eq!(
            to_canonical_string(&read(text.as_bytes()).unwrap()),
            canonical,
            "{text}"
        );
    }
}

#[test]
fn what_is_accepted_is_written_in_a_form_that_is_accepted_and_written_again() {
    // Attack: a verifier that re-reads canonical bytes. If it refused what
    // this parser wrote, or wrote something else the second time, the same
    // document would have two digests, one for the signer and one for the
    // verifier.
    for text in [
        "[1e+21]",
        "[1.1805916207174113e+21]",
        "[1e23]",
        "[1e300]",
        "[1.7976931348623157e308]",
        "[-1e21]",
    ] {
        let first = to_canonical_string(&read(text.as_bytes()).unwrap());
        let second = to_canonical_string(&read(first.as_bytes()).unwrap());
        assert_eq!(first, second, "{text}");
    }
}

#[test]
fn numbers_that_overflow_a_double_are_refused() {
    // Attack: 1E400 is infinity to one parser, an error to another, and a
    // big decimal to a third; a policy comparing it with a limit is wrong in
    // two of the three.
    for text in [
        "1E400",
        "1e400",
        "-1e400",
        "1.8e308",
        "[1e999]",
        "1e99999999999999999999",
    ] {
        assert!(
            matches!(
                read(text.as_bytes()),
                Err(ParseError::NumberOutOfRange { .. })
            ),
            "{text}"
        );
    }
    assert!(read(b"1.7976931348623157e308").is_ok());
}

#[test]
fn equal_numbers_are_equal_values_whatever_their_spelling() {
    // Attack: a rule that compares spellings treats 1, 1.0 and 1e0 as three
    // different amounts.
    let one = read(b"1").unwrap();
    for text in [
        "1.0",
        "1e0",
        "1E0",
        "10e-1",
        "0.1e1",
        "1.00000000000000000000",
    ] {
        assert_eq!(read(text.as_bytes()).unwrap(), one, "{text}");
    }
    assert_eq!(read(b"-0").unwrap(), read(b"0").unwrap());
    assert_eq!(read(b"-0.0").unwrap(), read(b"0e5").unwrap());
    assert_eq!(read(b"100").unwrap(), read(b"1e2").unwrap());
    assert_eq!(to_canonical_string(&read(b"-0").unwrap()), "0");
    assert_ne!(read(b"1").unwrap(), read(b"1.5").unwrap());
}

#[test]
fn a_leading_byte_order_mark_is_refused() {
    // Attack: some parsers skip the BOM and some fail on it, so a request
    // that one rejects is executed by another.
    assert_eq!(read(b"\xEF\xBB\xBF{}"), Err(ParseError::ByteOrderMark));
    assert_eq!(read(b"\xEF\xBB\xBF"), Err(ParseError::ByteOrderMark));
    // A BOM in the middle is just a character inside a string, and outside a
    // string it is not whitespace.
    assert!(read("\"\u{feff}\"".as_bytes()).is_ok());
    assert!(read("[\u{feff}1]".as_bytes()).is_err());
    // UTF-16 text starts with a BOM too, and is not UTF-8.
    assert!(read(b"\xFF\xFE{\x00}\x00").is_err());
}

#[test]
fn two_values_in_one_input_are_refused() {
    // Attack: request smuggling by concatenation. A streaming parser acts on
    // the first value and a second reader on the last.
    for text in [
        "{}{}",
        "{} {}",
        "1 2",
        "[]\n[]",
        "null null",
        "{}x",
        "{}\u{0}",
        "\"a\"\"b\"",
        "[1]]",
        "{}}",
    ] {
        let result = read(text.as_bytes());
        assert!(
            matches!(
                result,
                Err(ParseError::TrailingData { .. }) | Err(ParseError::Syntax { .. })
            ),
            "{text:?}: {result:?}"
        );
    }
    assert!(matches!(
        read(b"{} {}"),
        Err(ParseError::TrailingData { .. })
    ));
    assert!(read(b" {} \n\t\r ").is_ok());
    // Only the four JSON whitespace characters count.
    assert!(read(b"{}\x0b").is_err());
    assert!(read(b"{}\x0c").is_err());
    assert!(read("{}\u{a0}".as_bytes()).is_err());
    assert!(read("{}\u{2028}".as_bytes()).is_err());
}

#[test]
fn nan_and_infinity_literals_are_refused() {
    // Attack: JavaScript-ish parsers read NaN and Infinity, which have no
    // JSON form. A comparison with NaN is false for every rule, so a limit
    // check written as "not over the limit" would pass it.
    for text in [
        "NaN",
        "Infinity",
        "-Infinity",
        "[NaN]",
        "{\"a\":Infinity}",
        "nan",
        "inf",
        "+Infinity",
        "-NaN",
        "[1,Infinity]",
    ] {
        assert!(read(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn other_non_json_number_forms_are_refused() {
    for text in [
        "01",
        "-01",
        "+1",
        "1.",
        ".5",
        "-.5",
        "0x10",
        "1e",
        "1e+",
        "--1",
        "1_000",
        "0b1",
        "1,5",
        "００１",
        "٣",
    ] {
        assert!(read(text.as_bytes()).is_err(), "{text}");
    }
}

#[test]
fn invalid_utf8_is_refused_everywhere() {
    // Attack: a parser that replaces invalid bytes with U+FFFD, and another
    // that keeps them, decide different things about the same name or value.
    for bytes in [
        &b"\"\xFF\""[..],
        b"\"\xC0\xAF\"",         // overlong '/'
        b"\"\xED\xA0\x80\"",     // an encoded surrogate
        b"\"\xF4\x90\x80\x80\"", // above U+10FFFF
        b"\"\xC3\"",             // truncated
        b"{\"\xFF\":1}",         // in a name
        b"[1,\xFF]",             // outside a string
        b"\xFF",
    ] {
        assert!(
            matches!(read(bytes), Err(ParseError::InvalidUtf8 { .. })),
            "{bytes:?}"
        );
    }
    assert_eq!(
        read(b"\"ab\xFF\""),
        Err(ParseError::InvalidUtf8 { offset: 3 })
    );
}

#[test]
fn lone_surrogate_escapes_are_refused() {
    // Attack: a lone surrogate cannot be held by a UTF-8 string. Parsers
    // replace it by U+FFFD, drop it or keep it as invalid data, and two
    // names that differ in the surrogate could collapse into one.
    for text in [
        r#""\ud800""#,
        r#""\udc00""#,
        r#""\ud800x""#,
        r#""\ud800\u0041""#,
        r#""\udc00\ud800""#,
        r#""\ud800\ud800""#,
        r#"{"\ud800":1}"#,
        r#"{"a":"\udfff"}"#,
    ] {
        assert!(
            matches!(read(text.as_bytes()), Err(ParseError::Syntax { .. })),
            "{text}"
        );
    }
    // A valid pair is one character.
    assert_eq!(
        read(br#""\ud83d\ude00""#).unwrap().as_str(),
        Some("\u{1f600}")
    );
    assert_eq!(
        read(br#""\uD83D\uDE00""#).unwrap().as_str(),
        Some("\u{1f600}")
    );
}

#[test]
fn other_grammar_that_parsers_accept_is_refused() {
    for text in [
        "[1,]",
        "{\"a\":1,}",
        "[,1]",
        "{'a':1}",
        "['a']",
        "// c\n1",
        "/* c */ 1",
        "[1 /* c */]",
        "{a:1}",
        "[undefined]",
        "\"a\nb\"",  // raw newline in a string
        "\"a\tb\"",  // raw tab in a string
        "\"\\x41\"", // not a JSON escape
        "\"\\'\"",
        "\"\\u12\"",
        "tru",
        "True",
        "NULL",
        "[1 2]",
        "{\"a\" 1}",
        "{\"a\":1 \"b\":2}",
        "{1:1}",
        "{null:1}",
    ] {
        assert!(read(text.as_bytes()).is_err(), "{text:?}");
    }
    // A raw DEL and raw non-ASCII characters are fine in a string.
    assert!(read("\"\u{7f}\u{e9}\"".as_bytes()).is_ok());
}

#[test]
fn error_messages_never_contain_the_input() {
    let hostile = [
        &br#"{"SECRET-NAME":1,"SECRET-NAME":2}"#[..],
        br#"{"k":SECRET-VALUE}"#,
        b"\"SECRET\xFF\"",
        br#"[1, 2, "SECRET"] SECRET"#,
        br#"{"SECRET":1e999}"#,
    ];
    for bytes in hostile {
        let error = read(bytes).unwrap_err();
        for shown in [error.to_string(), format!("{error:?}")] {
            assert!(!shown.contains("SECRET"), "{shown}");
            assert!(shown.is_ascii(), "{shown}");
        }
    }
}

/// Attack: Cargo unifies the features of `serde_json` across the whole build.
/// A dependency that switches on `arbitrary_precision` makes the tokenizer
/// report each number that is not a small integer as a one-member object
/// named `$serde_json::private::Number` whose value is the digits as a
/// string. Without a guard the parser would store that object, and `1e400`,
/// `500.5` or a 40-digit integer would all pass every number rule as "a
/// string inside an object". The guard refuses the name, so such a build
/// refuses these numbers instead of misreading them. This test cannot turn
/// the feature on, so it checks the guard from the document side: the name
/// is refused wherever a member can stand, and the refusal is not a
/// duplicate-key or number error that could be mistaken for something else.
#[test]
fn the_name_serde_json_uses_to_hand_over_a_number_is_refused() {
    for text in [
        r#"{"$serde_json::private::Number":"1e400"}"#,
        r#"{"$serde_json::private::Number":1}"#,
        r#"{"a":{"$serde_json::private::Number":"500.5"}}"#,
        r#"[{"b":1,"$serde_json::private::Number":"x"}]"#,
        // Written with escapes: refused after unescaping, like any name.
        r#"{"\u0024serde_json::private::Number":"1"}"#,
    ] {
        assert!(
            matches!(read(text.as_bytes()), Err(ParseError::Syntax { .. })),
            "{text}: {:?}",
            read(text.as_bytes())
        );
    }
    // Only the exact name is reserved.
    assert!(
        read(br#"{"$serde_json::private::Numbe":1,"x$serde_json::private::Number":2}"#).is_ok()
    );
    // The same rule holds for `Deserialize`, which a caller may use directly.
    assert!(serde_json::from_str::<Value>(r#"{"$serde_json::private::Number":"1"}"#).is_err());
}
