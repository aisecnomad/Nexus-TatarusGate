//! Whether two spellings of a JSON number denote the same value.
//!
//! The judgement of a large number (see [`parse`](crate::parse)) compares what
//! the sender wrote with what the canonical form says. A double cannot do
//! that comparison: `9007199254740993` and `9007199254740992` read as the same
//! double, and that is the whole problem. So the two spellings are compared
//! as decimals, digit for digit, and no floating-point value takes part.

/// A decimal in a form that two equal values share: the value is
/// `digits * 10^exponent`, `digits` has no leading and no trailing zero, and
/// zero has no digits, no sign and exponent 0.
#[derive(Debug, PartialEq, Eq)]
struct Normal {
    negative: bool,
    digits: Vec<u8>,
    exponent: i64,
}

/// Whether `a` and `b` are spellings of one and the same decimal value.
///
/// Both must be JSON numbers as RFC 8259 writes them (`-`, digits, an
/// optional fraction, an optional exponent). Anything else is not the same
/// as anything, so a caller that passes something else gets `false`, which
/// is a refusal. So does an exponent too large for 64 bits, which no number
/// a double can hold needs.
///
/// ```text
/// same_value("1E30", "1e+30")                         // true
/// same_value("9007199254740993.0", "9007199254740992") // false
/// ```
pub(crate) fn same_value(a: &str, b: &str) -> bool {
    match (normalise(a), normalise(b)) {
        (Some(a), Some(b)) => a == b,
        (None, _) | (_, None) => false,
    }
}

/// Whether `text` is written as digits only: no fraction and no exponent.
/// A leading minus sign is allowed.
pub(crate) fn is_plain_integer(text: &str) -> bool {
    !text.bytes().any(|byte| matches!(byte, b'.' | b'e' | b'E'))
}

fn normalise(text: &str) -> Option<Normal> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    let (mantissa, exponent_text) = match unsigned.split_once(['e', 'E']) {
        Some((mantissa, exponent)) => (mantissa, Some(exponent)),
        None => (unsigned, None),
    };
    let (whole, fraction) = match mantissa.split_once('.') {
        Some((whole, fraction)) => (whole, fraction),
        None => (mantissa, ""),
    };
    // JSON needs a digit before the point, and one after it if there is a
    // point. `mantissa.split_once` has already taken the point out.
    let has_point = mantissa.contains('.');
    if whole.is_empty() || (has_point && fraction.is_empty()) {
        return None;
    }
    if !whole
        .bytes()
        .chain(fraction.bytes())
        .all(|b| b.is_ascii_digit())
    {
        return None;
    }

    let written_exponent = match exponent_text {
        Some(exponent) => parse_exponent(exponent)?,
        None => 0,
    };
    // Moving the point past the fraction digits lowers the exponent by one
    // for each of them.
    let mut exponent = written_exponent.checked_sub(i64::try_from(fraction.len()).ok()?)?;

    let all = whole.bytes().chain(fraction.bytes());
    let mut digits: Vec<u8> = all.skip_while(|byte| *byte == b'0').collect();
    while digits.last() == Some(&b'0') {
        digits.pop();
        exponent = exponent.checked_add(1)?;
    }
    if digits.is_empty() {
        // Zero is zero in any spelling, and its sign does not matter.
        return Some(Normal {
            negative: false,
            digits,
            exponent: 0,
        });
    }
    Some(Normal {
        negative,
        digits,
        exponent,
    })
}

/// The value of the text after `e` or `E`: an optional sign and digits.
/// `None` for anything else and for a value that does not fit in an `i64`.
fn parse_exponent(text: &str) -> Option<i64> {
    let (negative, digits) = match text.as_bytes().split_first() {
        Some((b'-', rest)) => (true, rest),
        Some((b'+', rest)) => (false, rest),
        Some(_) => (false, text.as_bytes()),
        None => return None,
    };
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let mut value: i64 = 0;
    for digit in digits {
        // A leading zero keeps the value at zero, so `1e0000000000000000000001`
        // is read as 1e1 and does not overflow.
        value = value
            .checked_mul(10)?
            .checked_add(i64::from(digit.checked_sub(b'0')?))?;
    }
    if negative {
        value.checked_neg()
    } else {
        Some(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_value_has_many_spellings() {
        for (a, b) in [
            ("1E30", "1e+30"),
            ("1e30", "1000000000000000000000000000000"),
            ("1e+21", "1000000000000000000000"),
            ("100000000000000000", "1e17"),
            ("1.0", "1"),
            ("0.5e1", "5"),
            ("12.5e1", "125"),
            ("1.1805916207174113e+21", "1180591620717411300000"),
            ("9007199254740992.0", "9007199254740992"),
            ("1e0000000000000000000017", "1e17"),
            ("-1e21", "-1000000000000000000000"),
            ("0", "-0"),
            ("0.000", "0e99"),
        ] {
            assert!(same_value(a, b), "{a} and {b}");
            assert!(same_value(b, a), "{b} and {a}");
        }
    }

    #[test]
    fn different_values_are_different_however_close() {
        for (a, b) in [
            // The motivating pair: one double, two integers.
            ("9007199254740993", "9007199254740992"),
            ("9007199254740993.0", "9007199254740992"),
            ("1152921504606846976", "1152921504606847000"),
            ("1e30", "1e31"),
            ("1e30", "-1e30"),
            ("1.2345e30", "1.23450000000000000001e30"),
            ("1", "10"),
            ("1e-5", "1e5"),
            ("-1e21", "1e21"),
        ] {
            assert!(!same_value(a, b), "{a} and {b}");
            assert!(!same_value(b, a), "{b} and {a}");
        }
    }

    #[test]
    fn what_is_not_a_number_is_not_the_same_as_anything() {
        for text in [
            "", "-", "e5", "1e", "1e+", "1.", ".5", "+1", "1,5", "0x10", "1 ", " 1", "1e5.5", "١٢٣",
        ] {
            assert!(!same_value(text, text), "{text:?}");
            assert!(!same_value(text, "1"), "{text:?}");
        }
    }

    #[test]
    fn an_exponent_beyond_64_bits_is_refused_not_wrapped() {
        // i64::MAX is 9223372036854775807: that exponent is read, the next
        // one is not. A text that cannot be read is not the same even as
        // itself, which is what makes it a refusal.
        let largest = "1e9223372036854775807";
        assert!(same_value(largest, largest));
        for exponent in [
            "9223372036854775808",
            "-9223372036854775809",
            "99999999999999999999999999",
        ] {
            let text = format!("1e{exponent}");
            assert!(!same_value(&text, &text), "{text}");
        }
        // The exponent is adjusted for the digits as well. A trailing zero
        // would push the largest exponent past the top, and a second fraction
        // digit would push the smallest past the bottom; neither may wrap.
        let pushed_up = "10e9223372036854775807";
        assert!(!same_value(pushed_up, pushed_up));
        let at_the_bottom = "0.1e-9223372036854775807";
        assert!(same_value(at_the_bottom, at_the_bottom));
        let pushed_down = "0.01e-9223372036854775807";
        assert!(!same_value(pushed_down, pushed_down));
    }

    #[test]
    fn plain_integers_are_told_from_the_rest() {
        assert!(is_plain_integer("100000000000000000"));
        assert!(is_plain_integer("-9007199254740992"));
        for text in ["1e17", "1E17", "1.0", "1.5e+3", "-1e-5"] {
            assert!(!is_plain_integer(text), "{text}");
        }
    }
}
