use std::cmp::Ordering;
use std::fmt::{self, Write as _};

use crate::value::Value;

/// Values deeper than this cannot be serialised. Parsed values are bounded by
/// [`crate::Limits::max_depth`]; this cap protects the stack against values
/// built in code.
const MAX_WRITE_DEPTH: usize = 512;

/// Why a value cannot be serialised canonically.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanonicalError {
    /// Nesting deeper than the writer's fixed cap.
    TooDeep,
}

impl fmt::Display for CanonicalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("value nests too deeply to serialise")
    }
}

impl std::error::Error for CanonicalError {}

/// The RFC 8785 canonical UTF-8 bytes of `value`.
///
/// # Errors
/// [`CanonicalError::TooDeep`] for values nested beyond a fixed cap.
pub fn canonical_bytes(value: &Value) -> Result<Vec<u8>, CanonicalError> {
    canonical_string(value).map(String::into_bytes)
}

/// The RFC 8785 canonical form of `value` as a string.
///
/// # Errors
/// [`CanonicalError::TooDeep`] for values nested beyond a fixed cap.
pub fn canonical_string(value: &Value) -> Result<String, CanonicalError> {
    let mut out = String::new();
    write_value(&mut out, value, 0)?;
    Ok(out)
}

fn write_value(out: &mut String, value: &Value, depth: usize) -> Result<(), CanonicalError> {
    if depth > MAX_WRITE_DEPTH {
        return Err(CanonicalError::TooDeep);
    }
    let next = depth.saturating_add(1);
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(true) => out.push_str("true"),
        Value::Bool(false) => out.push_str("false"),
        Value::Number(n) => out.push_str(&format_es_number(n.as_f64())),
        Value::String(s) => write_string(out, s),
        Value::Array(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_value(out, item, next)?;
            }
            out.push(']');
        }
        Value::Object(object) => {
            let mut members: Vec<&(String, Value)> = object.members().iter().collect();
            members.sort_by(|a, b| cmp_utf16(&a.0, &b.0));
            out.push('{');
            for (i, (key, member)) in members.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_string(out, key);
                out.push(':');
                write_value(out, member, next)?;
            }
            out.push('}');
        }
    }
    Ok(())
}

/// RFC 8785 §3.2.3: member names sort by their UTF-16 code units.
fn cmp_utf16(a: &str, b: &str) -> Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

/// RFC 8785 §3.2.2.2: escape `"`, `\` and C0 controls; nothing else.
fn write_string(out: &mut String, s: &str) {
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if u32::from(c) < 0x20 => {
                // Infallible: writing to a String.
                let _ = write!(out, "\\u{:04x}", u32::from(c));
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// ECMAScript `Number.prototype.toString()` for a finite double
/// (ECMA-262 §6.1.6.1.20), as RFC 8785 §3.2.2.3 requires.
///
/// Rust's `{:e}` formatting yields the shortest digit string that round-trips,
/// which is exactly the `k`-digit significand ECMA-262 asks for; this function
/// only chooses the layout.
pub(crate) fn format_es_number(value: f64) -> String {
    if value == 0.0 {
        return "0".to_owned(); // also -0
    }
    let (digits, exponent) = shortest_digits(value.abs());
    let k = i32::try_from(digits.len()).unwrap_or(i32::MAX);
    // n: position of the decimal point relative to the digit string.
    let n = exponent.saturating_add(1);

    let mut out = String::new();
    if value.is_sign_negative() {
        out.push('-');
    }
    if k <= n && n <= 21 {
        out.push_str(&digits);
        out.extend(std::iter::repeat_n(
            '0',
            usize::try_from(n.saturating_sub(k)).unwrap_or(0),
        ));
    } else if 0 < n && n <= 21 {
        let split = usize::try_from(n).unwrap_or(0);
        let (int_part, frac_part) = digits.split_at(split.min(digits.len()));
        out.push_str(int_part);
        out.push('.');
        out.push_str(frac_part);
    } else if -6 < n && n <= 0 {
        out.push_str("0.");
        out.extend(std::iter::repeat_n(
            '0',
            usize::try_from(n.saturating_neg()).unwrap_or(0),
        ));
        out.push_str(&digits);
    } else {
        let (first, rest) = digits.split_at(1.min(digits.len()));
        out.push_str(first);
        if !rest.is_empty() {
            out.push('.');
            out.push_str(rest);
        }
        out.push('e');
        let e = n.saturating_sub(1);
        if e >= 0 {
            out.push('+');
        }
        let _ = write!(out, "{e}");
    }
    out
}

/// Splits Rust's `{:e}` rendering into significant digits and exponent.
fn split_sci(sci: &str) -> (String, i32) {
    let (mantissa, exponent) = sci.split_once('e').unwrap_or((sci, "0"));
    let digits: String = mantissa.chars().filter(char::is_ascii_digit).collect();
    (digits, exponent.parse().unwrap_or(0))
}

/// The shortest round-tripping significand of a positive finite double, with
/// ECMAScript's tie rule.
///
/// Rust already returns the shortest digit string closest to the value. When
/// the value lies exactly halfway between two shortest candidates, ECMA-262
/// picks the even one, while Rust may pick the other (RFC 8785 Appendix B
/// vector `43143ff3c1cb0959`: 1424953923781206.25 must print as `.2`). A tie
/// is detectable exactly: the value's full decimal expansion then has one
/// more digit than the shortest form, and that digit is 5.
fn shortest_digits(value: f64) -> (String, i32) {
    let (digits, exponent) = split_sci(&format!("{value:e}"));
    // A double's exact decimal expansion has at most 767 significant digits.
    let (exact, exact_exponent) = split_sci(&format!("{value:.800e}"));
    let exact = exact.trim_end_matches('0');
    let k = digits.len();
    let is_tie =
        exact_exponent == exponent && exact.len() == k.saturating_add(1) && exact.ends_with('5');
    if !is_tie {
        return (digits, exponent);
    }
    let Some(lower) = exact.get(..k) else {
        return (digits, exponent);
    };
    // ASCII '0' is even, so a digit byte has the parity of its digit.
    let lower_is_even = lower.bytes().last().is_some_and(|b| b % 2 == 0);
    let candidate = if lower_is_even {
        lower.to_owned()
    } else {
        increment_digits(lower)
    };
    // Keep Rust's answer if the even candidate changes length (carry) or does
    // not read back as the same double (possible just above a power of two).
    if candidate.len() != k || candidate == digits {
        return (digits, exponent);
    }
    let (first, rest) = candidate.split_at(1);
    let round_trips = format!("{first}.{rest}e{exponent}")
        .parse::<f64>()
        .is_ok_and(|v| v == value);
    if round_trips {
        (candidate, exponent)
    } else {
        (digits, exponent)
    }
}

/// Adds one unit in the last place to a decimal digit string.
fn increment_digits(digits: &str) -> String {
    let mut bytes = digits.as_bytes().to_vec();
    for b in bytes.iter_mut().rev() {
        if *b == b'9' {
            *b = b'0';
        } else {
            *b = b.saturating_add(1);
            return String::from_utf8(bytes).unwrap_or_default();
        }
    }
    let mut out = String::from("1");
    out.push_str(&String::from_utf8(bytes).unwrap_or_default());
    out
}
