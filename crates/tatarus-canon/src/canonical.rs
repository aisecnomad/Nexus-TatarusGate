//! Canonical JSON: RFC 8785, the JSON Canonicalization Scheme.

use crate::value::Value;

/// The canonical form of a value as bytes (UTF-8), per RFC 8785.
///
/// Equal values give equal bytes and different values give different bytes,
/// so the bytes are what a hash or a signature is computed over. The form has
/// no whitespace, members sorted by the UTF-16 code units of their names,
/// strings with only the escapes RFC 8785 section 3.2.2.2 lists, and numbers
/// as ECMAScript writes them.
#[must_use]
pub fn to_canonical_bytes(value: &Value) -> Vec<u8> {
    to_canonical_string(value).into_bytes()
}

/// The canonical form of a value as a string. See [`to_canonical_bytes`].
#[must_use]
pub fn to_canonical_string(value: &Value) -> String {
    let mut out = String::new();
    write_value(&mut out, value);
    out
}

fn write_value(out: &mut String, value: &Value) {
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(number) => out.push_str(number.canonical_text(&mut ryu_js::Buffer::new())),
        Value::String(text) => write_string(out, text),
        Value::Array(items) => {
            out.push('[');
            let mut separator = "";
            for item in items {
                out.push_str(separator);
                separator = ",";
                write_value(out, item);
            }
            out.push(']');
        }
        Value::Object(object) => {
            out.push('{');
            let mut separator = "";
            // An `Object` iterates in the order RFC 8785 section 3.2.3 asks
            // for, so there is nothing to sort here.
            for (name, member) in object {
                out.push_str(separator);
                separator = ",";
                write_string(out, name);
                out.push(':');
                write_value(out, member);
            }
            out.push('}');
        }
    }
}

/// Writes a string as RFC 8785 section 3.2.2.2 requires: the quotation mark,
/// the backslash and the control characters below U+0020 are escaped, and
/// every other character is written as it is, in UTF-8.
fn write_string(out: &mut String, text: &str) {
    out.push('"');
    // Each piece ends with at most one character that needs an escape, so
    // the text between escapes is copied in whole runs.
    for piece in text.split_inclusive(needs_escape) {
        let mut chars = piece.chars();
        match chars.next_back() {
            Some(last) if needs_escape(last) => {
                out.push_str(chars.as_str());
                write_escape(out, last);
            }
            Some(_) | None => out.push_str(piece),
        }
    }
    out.push('"');
}

fn needs_escape(c: char) -> bool {
    c == '"' || c == '\\' || c < '\u{20}'
}

/// Writes one character that [`needs_escape`].
fn write_escape(out: &mut String, c: char) {
    match c {
        '"' => out.push_str("\\\""),
        '\\' => out.push_str("\\\\"),
        '\u{8}' => out.push_str("\\b"),
        '\t' => out.push_str("\\t"),
        '\n' => out.push_str("\\n"),
        '\u{c}' => out.push_str("\\f"),
        '\r' => out.push_str("\\r"),
        // The remaining control characters have no short form. They are
        // below U+0020, so the code is two hexadecimal digits, which RFC 8785
        // wants in lower case.
        other => {
            let code = u32::from(other);
            out.push_str("\\u00");
            out.push(hex_digit(code >> 4));
            out.push(hex_digit(code & 0xF));
        }
    }
}

fn hex_digit(nibble: u32) -> char {
    // `from_digit` gives lower case. It has no digit for 16 and above, which
    // the callers never pass.
    char::from_digit(nibble & 0xF, 16).unwrap_or('0')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::number::Number;
    use crate::object::Object;

    fn string(text: &str) -> String {
        to_canonical_string(&Value::from(text))
    }

    #[test]
    fn literals_and_empty_containers() {
        assert_eq!(to_canonical_string(&Value::Null), "null");
        assert_eq!(to_canonical_string(&Value::Bool(true)), "true");
        assert_eq!(to_canonical_string(&Value::Bool(false)), "false");
        assert_eq!(to_canonical_string(&Value::Array(vec![])), "[]");
        assert_eq!(to_canonical_string(&Value::Object(Object::new())), "{}");
        assert_eq!(to_canonical_string(&Value::from("")), "\"\"");
        assert_eq!(to_canonical_bytes(&Value::from(10u8)), b"10");
    }

    #[test]
    fn the_seven_short_escapes() {
        assert_eq!(string("\""), "\"\\\"\"");
        assert_eq!(string("\\"), "\"\\\\\"");
        assert_eq!(string("\u{8}"), "\"\\b\"");
        assert_eq!(string("\t"), "\"\\t\"");
        assert_eq!(string("\n"), "\"\\n\"");
        assert_eq!(string("\u{c}"), "\"\\f\"");
        assert_eq!(string("\r"), "\"\\r\"");
    }

    #[test]
    fn every_other_control_character_is_a_lower_case_hex_escape() {
        for code in 0u32..0x20 {
            let c = char::from_u32(code).unwrap();
            let written = string(&c.to_string());
            let expected = match c {
                '\u{8}' => "\"\\b\"".to_owned(),
                '\t' => "\"\\t\"".to_owned(),
                '\n' => "\"\\n\"".to_owned(),
                '\u{c}' => "\"\\f\"".to_owned(),
                '\r' => "\"\\r\"".to_owned(),
                _ => format!("\"\\u{code:04x}\""),
            };
            assert_eq!(written, expected, "U+{code:04X}");
        }
        assert_eq!(string("\u{1f}"), "\"\\u001f\"");
        assert_eq!(string("\u{0}"), "\"\\u0000\"");
    }

    #[test]
    fn nothing_else_is_escaped() {
        // The solidus, DEL, the C1 controls, the line separators, a
        // noncharacter and a character outside the BMP are all written raw.
        let raw = "/\u{7f}\u{80}\u{9f}\u{2028}\u{2029}\u{e9}\u{ffff}\u{1f600}";
        assert_eq!(string(raw), format!("\"{raw}\""));
    }

    #[test]
    fn escapes_between_and_around_ordinary_runs() {
        assert_eq!(string("a\"b"), "\"a\\\"b\"");
        assert_eq!(string("\"\""), "\"\\\"\\\"\"");
        assert_eq!(string("ab\n"), "\"ab\\n\"");
        assert_eq!(string("\nab"), "\"\\nab\"");
        assert_eq!(
            string("\u{e9}\\\u{1f600}\u{1}z"),
            "\"\u{e9}\\\\\u{1f600}\\u0001z\""
        );
    }

    #[test]
    fn arrays_keep_their_order_and_objects_are_sorted() {
        let mut object = Object::new();
        object.insert("b", Value::from(2u8)).unwrap();
        object
            .insert("a", Value::Array(vec![Value::from(3u8), Value::from(1u8)]))
            .unwrap();
        object.insert("", Value::Null).unwrap();
        assert_eq!(
            to_canonical_string(&Value::Object(object)),
            "{\"\":null,\"a\":[3,1],\"b\":2}"
        );
    }

    #[test]
    fn member_names_are_escaped_like_strings() {
        let object = Object::single("a\"\n", Value::Bool(true));
        assert_eq!(
            to_canonical_string(&Value::Object(object)),
            "{\"a\\\"\\n\":true}"
        );
    }

    #[test]
    fn numbers_are_written_the_ecmascript_way() {
        let number = |x: f64| to_canonical_string(&Value::Number(Number::from_f64(x).unwrap()));
        assert_eq!(number(1e21), "1e+21");
        assert_eq!(number(1e-7), "1e-7");
        assert_eq!(number(-0.0), "0");
        assert_eq!(number(4.5), "4.5");
        assert_eq!(number(100.0), "100");
    }
}
