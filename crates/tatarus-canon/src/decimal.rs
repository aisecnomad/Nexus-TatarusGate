//! Exact decimals for policy comparisons.

use std::fmt;

use crate::number::Number;

/// The most significant digits a number may have for [`Decimal4::from_number`]
/// to read it.
///
/// # Why a number of up to 15 digits is read exactly
///
/// A JSON number reaches this crate as a double. A decimal with at most 15
/// significant digits survives the trip into a double and back: doubles have
/// 53 bits, which is more than 15 decimal digits (10^15 < 2^53), so two
/// different decimals of at most 15 digits never round to the same double, and
/// the shortest decimal that reads back as a double (what ECMAScript prints,
/// and what [`ryu_js`] produces) is the very decimal the sender wrote. Past 15
/// digits several decimals share one double, the digits printed are only the
/// shortest of them, and the sender's intent cannot be recovered. That case
/// is refused, and a refusal is a deny.
///
/// The count is of the digits of the double that reached this type, not of the
/// digits that the sender wrote. [`parse`](crate::parse) reads a spelling as
/// the nearest double, as ECMAScript does (decision V9), so `500.00000000000001`
/// arrives as `500` and is accepted as 500. Policy and a backend that reads
/// doubles see the same value; a backend that keeps the written digits does
/// not, and for amounts that must be exact the schema should say so with a
/// string, not a number.
const MAX_SIGNIFICANT_DIGITS: usize = 15;

/// The number of fractional digits a [`Decimal4`] holds.
const FRACTION_DIGITS: u32 = 4;

/// Ten to the [`FRACTION_DIGITS`].
const UNITS_PER_ONE: u64 = 10_000;

/// Why a value is not a [`Decimal4`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DecimalError {
    /// The shortest decimal form of the number has more than 15 significant
    /// digits, so the sender's decimal cannot be recovered from the double.
    #[error("the number has more than 15 significant digits")]
    TooManySignificantDigits,
    /// The number has digits below the fourth fractional place that are not
    /// zeros. Rounding it would change an amount.
    #[error("the number has more than 4 fractional digits")]
    TooManyFractionalDigits,
    /// The number does not fit in a count of ten-thousandths in 64 bits.
    #[error("the number is outside the range of a decimal with 4 fractional digits")]
    OutOfRange,
}

/// A signed decimal with four fractional digits, held exactly.
///
/// The value is an `i64` count of ten-thousandths, which is the range and the
/// precision of the `decimal` type of the Cedar policy language: from
/// -922337203685477.5808 to 922337203685477.5807. Policy compares amounts, and
/// a comparison of doubles would put 500.50 and 500.5000000000001 on
/// different sides of a threshold by accident. Here equal amounts are equal
/// values, and an amount that cannot be held exactly is an error, which the
/// caller turns into a deny.
///
/// ```
/// use tatarus_canon::{Decimal4, Number};
///
/// let amount = Decimal4::from_number(&Number::from_f64(500.50)?)?;
/// assert_eq!(amount.to_string(), "500.5000");
/// assert!(amount > Decimal4::from_minor_units(50_000, 2)?);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Decimal4(i64);

impl Decimal4 {
    /// Zero.
    pub const ZERO: Self = Self(0);
    /// The smallest value: -922337203685477.5808.
    pub const MIN: Self = Self(i64::MIN);
    /// The largest value: 922337203685477.5807.
    pub const MAX: Self = Self(i64::MAX);

    /// A decimal from a count of ten-thousandths: `5_000_500` is 500.0500.
    #[must_use]
    pub const fn from_ten_thousandths(units: i64) -> Self {
        Self(units)
    }

    /// The count of ten-thousandths.
    #[must_use]
    pub const fn ten_thousandths(self) -> i64 {
        self.0
    }

    /// Reads a JSON number as a decimal, only if that is exact and
    /// unambiguous.
    ///
    /// The number is taken as the shortest decimal that reads back as the
    /// same double (what ECMAScript and RFC 8785 print). It is accepted when
    /// that decimal has at most 15 significant digits, at most 4 fractional
    /// digits, and fits the range. So `500.50` is `500.5000` and `0.1` is
    /// `0.1000`, while `0.12345`, `1e-7`, `1e300` and `0.30000000000000004`
    /// are errors.
    ///
    /// # Errors
    /// [`DecimalError`] for each way the number is not a decimal of this
    /// kind.
    pub fn from_number(number: &Number) -> Result<Self, DecimalError> {
        let mut buffer = ryu_js::Buffer::new();
        parse_shortest(buffer.format_finite(number.as_f64()))
    }

    /// A decimal from integer minor units and the scale they are counted in:
    /// `from_minor_units(50050, 2)` is 500.50, as 50050 cents.
    ///
    /// A scale above 4 is accepted only when the digits below the fourth
    /// place are zeros.
    ///
    /// # Errors
    /// [`DecimalError::OutOfRange`] when the value does not fit, and
    /// [`DecimalError::TooManyFractionalDigits`] when it would have to be
    /// rounded.
    pub fn from_minor_units(minor: i64, scale: u32) -> Result<Self, DecimalError> {
        if scale <= FRACTION_DIGITS {
            let factor = power_of_ten(FRACTION_DIGITS.saturating_sub(scale))
                .ok_or(DecimalError::OutOfRange)?;
            return minor
                .checked_mul(factor)
                .map(Self)
                .ok_or(DecimalError::OutOfRange);
        }
        match power_of_ten(scale.saturating_sub(FRACTION_DIGITS)) {
            // A divisor beyond the range of `i64` divides no non-zero `i64`.
            None if minor == 0 => Ok(Self::ZERO),
            None => Err(DecimalError::TooManyFractionalDigits),
            Some(divisor) => {
                let remainder = minor.checked_rem(divisor).ok_or(DecimalError::OutOfRange)?;
                if remainder != 0 {
                    return Err(DecimalError::TooManyFractionalDigits);
                }
                minor
                    .checked_div(divisor)
                    .map(Self)
                    .ok_or(DecimalError::OutOfRange)
            }
        }
    }

    /// The sum, or `None` if it does not fit.
    #[must_use]
    pub const fn checked_add(self, other: Self) -> Option<Self> {
        match self.0.checked_add(other.0) {
            Some(units) => Some(Self(units)),
            None => None,
        }
    }

    /// The difference, or `None` if it does not fit.
    #[must_use]
    pub const fn checked_sub(self, other: Self) -> Option<Self> {
        match self.0.checked_sub(other.0) {
            Some(units) => Some(Self(units)),
            None => None,
        }
    }

    /// The negation, or `None` for [`Decimal4::MIN`], whose negation does not
    /// fit.
    #[must_use]
    pub const fn checked_neg(self) -> Option<Self> {
        match self.0.checked_neg() {
            Some(units) => Some(Self(units)),
            None => None,
        }
    }

    /// The product with a whole number, or `None` if it does not fit. A
    /// product of two decimals is not offered, because it would need
    /// rounding.
    #[must_use]
    pub const fn checked_mul_int(self, factor: i64) -> Option<Self> {
        match self.0.checked_mul(factor) {
            Some(units) => Some(Self(units)),
            None => None,
        }
    }
}

/// `10^exponent` as an `i64`, if it fits.
fn power_of_ten(exponent: u32) -> Option<i64> {
    10_i64.checked_pow(exponent)
}

/// Reads the text ECMAScript prints for a finite double: an optional minus
/// sign, digits with an optional fraction, and an optional exponent.
fn parse_shortest(text: &str) -> Result<Decimal4, DecimalError> {
    let (negative, unsigned) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    // `ryu_js` writes only the forms read here. A text that does not fit them
    // is not a decimal, and the answer is the same as for a value too large.
    let (mantissa, exponent) = match unsigned.split_once('e') {
        Some((mantissa, exponent)) => (
            mantissa,
            exponent
                .parse::<i64>()
                .map_err(|_| DecimalError::OutOfRange)?,
        ),
        None => (unsigned, 0),
    };
    let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));

    // The value is 0.DIGITS x 10^point.
    let mut digits: Vec<u8> = whole.bytes().chain(fraction.bytes()).collect();
    let mut point = i64::try_from(whole.len())
        .ok()
        .and_then(|len| len.checked_add(exponent))
        .ok_or(DecimalError::OutOfRange)?;
    let leading_zeros = digits.iter().take_while(|digit| **digit == b'0').count();
    digits.drain(..leading_zeros);
    point = i64::try_from(leading_zeros)
        .ok()
        .and_then(|zeros| point.checked_sub(zeros))
        .ok_or(DecimalError::OutOfRange)?;
    while digits.last() == Some(&b'0') {
        digits.pop();
    }
    if digits.is_empty() {
        return Ok(Decimal4::ZERO);
    }
    if digits.len() > MAX_SIGNIFICANT_DIGITS {
        return Err(DecimalError::TooManySignificantDigits);
    }

    let mut significand: u64 = 0;
    for digit in &digits {
        let digit = char::from(*digit)
            .to_digit(10)
            .ok_or(DecimalError::OutOfRange)?;
        significand = significand
            .checked_mul(10)
            .and_then(|so_far| so_far.checked_add(u64::from(digit)))
            .ok_or(DecimalError::OutOfRange)?;
    }

    // value = significand x 10^exponent10, and the count of ten-thousandths
    // is significand x 10^(exponent10 + 4). A negative power would drop
    // digits that are not zero, because the trailing zeros are already gone.
    let exponent10 = i64::try_from(digits.len())
        .ok()
        .and_then(|len| point.checked_sub(len))
        .ok_or(DecimalError::OutOfRange)?;
    let scale = exponent10
        .checked_add(i64::from(FRACTION_DIGITS))
        .ok_or(DecimalError::OutOfRange)?;
    if scale < 0 {
        return Err(DecimalError::TooManyFractionalDigits);
    }
    // A significand of at least 1 times 10^19 is beyond `i64` already.
    let scale = u32::try_from(scale).map_err(|_| DecimalError::OutOfRange)?;
    let factor = 10_u64.checked_pow(scale).ok_or(DecimalError::OutOfRange)?;
    let magnitude = significand
        .checked_mul(factor)
        .ok_or(DecimalError::OutOfRange)?;
    let units = if negative {
        0_i64.checked_sub_unsigned(magnitude)
    } else {
        i64::try_from(magnitude).ok()
    };
    units.map(Decimal4).ok_or(DecimalError::OutOfRange)
}

/// Writes the Cedar `decimal` literal form: an optional minus sign, the whole
/// part, a point and exactly four fractional digits. `500.5000`, `-0.0100`.
impl fmt::Display for Decimal4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // `unsigned_abs` is defined for `i64::MIN`, which has no positive
        // counterpart in `i64`.
        let magnitude = self.0.unsigned_abs();
        let sign = if self.0 < 0 { "-" } else { "" };
        write!(
            f,
            "{sign}{}.{:04}",
            magnitude / UNITS_PER_ONE,
            magnitude % UNITS_PER_ONE
        )
    }
}

impl fmt::Debug for Decimal4 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Decimal4({self})")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn from_f64(x: f64) -> Result<Decimal4, DecimalError> {
        Decimal4::from_number(&Number::from_f64(x).unwrap())
    }

    fn shown(x: f64) -> String {
        from_f64(x).unwrap().to_string()
    }

    #[test]
    fn amounts_with_at_most_four_fractional_digits_are_exact() {
        assert_eq!(shown(500.50), "500.5000");
        assert_eq!(shown(0.1), "0.1000");
        assert_eq!(shown(-0.01), "-0.0100");
        assert_eq!(shown(0.0001), "0.0001");
        assert_eq!(shown(0.0), "0.0000");
        assert_eq!(shown(-0.0), "0.0000");
        assert_eq!(shown(123.4567), "123.4567");
        assert_eq!(shown(1000.0), "1000.0000");
        assert_eq!(shown(1e14), "100000000000000.0000");
        assert_eq!(from_f64(500.50).unwrap().ten_thousandths(), 5_005_000);
        assert_eq!(from_f64(500.5), from_f64(500.50));
    }

    #[test]
    fn integers_are_decimals_too() {
        let number = Number::from(42u8);
        assert_eq!(
            Decimal4::from_number(&number).unwrap().to_string(),
            "42.0000"
        );
        let number = Number::from_i64(-9_007_199_254_740_991).unwrap();
        // 16 digits: more than a double can carry unambiguously.
        assert_eq!(
            Decimal4::from_number(&number),
            Err(DecimalError::TooManySignificantDigits)
        );
        let number = Number::from_i64(922_337_203_685_477).unwrap();
        assert_eq!(
            Decimal4::from_number(&number).unwrap().to_string(),
            "922337203685477.0000"
        );
        // 15 digits, but 10^4 times it is beyond 2^63.
        let number = Number::from_i64(922_337_203_685_478).unwrap();
        assert_eq!(
            Decimal4::from_number(&number),
            Err(DecimalError::OutOfRange)
        );
    }

    #[test]
    fn more_than_four_fractional_digits_is_refused() {
        for x in [0.12345, 1e-7, 0.00001, 5e-324, 1.00005, 123456.78901] {
            assert_eq!(
                from_f64(x),
                Err(DecimalError::TooManyFractionalDigits),
                "{x}"
            );
        }
    }

    #[test]
    fn more_than_fifteen_significant_digits_is_refused() {
        // 0.1 + 0.2 is the double 0.30000000000000004: the decimal the
        // sender had in mind is not recoverable from it.
        assert_eq!(
            from_f64(0.1 + 0.2),
            Err(DecimalError::TooManySignificantDigits)
        );
        assert_eq!(
            from_f64(1.2345678901234567),
            Err(DecimalError::TooManySignificantDigits)
        );
        assert_eq!(
            from_f64(123456789012345.67),
            Err(DecimalError::TooManySignificantDigits)
        );
        // 15 digits is the most.
        assert_eq!(shown(12345678901.2345), "12345678901.2345");
    }

    #[test]
    fn values_beyond_the_range_are_refused() {
        for x in [
            1e300,
            1e21,
            1e19,
            1e15,
            -1e15,
            9.3e14,
            -1e300,
            1e-300 * 1e300 * 1e300,
        ] {
            assert_eq!(from_f64(x), Err(DecimalError::OutOfRange), "{x}");
        }
        // The largest whole amount of 15 digits that fits.
        assert_eq!(shown(922_337_203_685_477.0), "922337203685477.0000");
        assert_eq!(shown(-922_337_203_685_477.0), "-922337203685477.0000");
        // One digit passes the digit rule, but 10^15 x 10^4 is beyond 2^63.
        assert_eq!(from_f64(1e15), Err(DecimalError::OutOfRange));
        // The largest double has 17 digits, so the digit rule comes first.
        assert_eq!(
            from_f64(f64::MAX),
            Err(DecimalError::TooManySignificantDigits)
        );
    }

    #[test]
    fn minor_units_follow_their_scale() {
        let d = |minor, scale| Decimal4::from_minor_units(minor, scale).map(|d| d.to_string());
        assert_eq!(d(50_050, 2).unwrap(), "500.5000");
        assert_eq!(d(-1, 2).unwrap(), "-0.0100");
        assert_eq!(d(7, 0).unwrap(), "7.0000");
        assert_eq!(d(5, 4).unwrap(), "0.0005");
        assert_eq!(d(12_300, 5).unwrap(), "0.1230");
        assert_eq!(d(100, 6).unwrap(), "0.0001");
        assert_eq!(d(0, 40).unwrap(), "0.0000");
        assert_eq!(d(12_345, 5), Err(DecimalError::TooManyFractionalDigits));
        assert_eq!(d(1, 40), Err(DecimalError::TooManyFractionalDigits));
        assert_eq!(d(i64::MAX, 0), Err(DecimalError::OutOfRange));
        assert_eq!(d(i64::MIN, 0), Err(DecimalError::OutOfRange));
        assert_eq!(d(i64::MAX, 4).unwrap(), "922337203685477.5807");
        assert_eq!(d(i64::MIN, 4).unwrap(), "-922337203685477.5808");
        assert_eq!(d(1, 100_000), Err(DecimalError::TooManyFractionalDigits));
    }

    #[test]
    fn the_extremes_print_in_cedar_form() {
        assert_eq!(Decimal4::MAX.to_string(), "922337203685477.5807");
        assert_eq!(Decimal4::MIN.to_string(), "-922337203685477.5808");
        assert_eq!(Decimal4::ZERO.to_string(), "0.0000");
        assert_eq!(Decimal4::from_ten_thousandths(-100).to_string(), "-0.0100");
        assert_eq!(
            format!("{:?}", Decimal4::from_ten_thousandths(5)),
            "Decimal4(0.0005)"
        );
    }

    #[test]
    fn order_is_the_order_of_the_amounts() {
        let small = from_f64(499.9999).unwrap();
        let limit = from_f64(500.0).unwrap();
        let over = from_f64(500.0001).unwrap();
        assert!(small < limit && limit < over);
        assert!(Decimal4::MIN < Decimal4::ZERO && Decimal4::ZERO < Decimal4::MAX);
        assert_eq!(from_f64(500.0), Decimal4::from_minor_units(500, 0));
    }

    #[test]
    fn arithmetic_is_checked() {
        let one = Decimal4::from_ten_thousandths(10_000);
        assert_eq!(
            one.checked_add(one),
            Some(Decimal4::from_ten_thousandths(20_000))
        );
        assert_eq!(one.checked_sub(one), Some(Decimal4::ZERO));
        assert_eq!(
            Decimal4::MAX.checked_add(Decimal4::from_ten_thousandths(1)),
            None
        );
        assert_eq!(
            Decimal4::MIN.checked_sub(Decimal4::from_ten_thousandths(1)),
            None
        );
        assert_eq!(Decimal4::MIN.checked_neg(), None);
        assert_eq!(
            one.checked_neg(),
            Some(Decimal4::from_ten_thousandths(-10_000))
        );
        assert_eq!(
            one.checked_mul_int(3),
            Some(Decimal4::from_ten_thousandths(30_000))
        );
        assert_eq!(Decimal4::MAX.checked_mul_int(2), None);
    }

    #[test]
    fn the_text_reader_handles_every_shape_ecmascript_prints() {
        for (text, expected) in [
            ("0", Ok(0)),
            ("5", Ok(50_000)),
            ("-5", Ok(-50_000)),
            ("0.5", Ok(5_000)),
            ("0.000001", Err(DecimalError::TooManyFractionalDigits)),
            ("1e-7", Err(DecimalError::TooManyFractionalDigits)),
            ("1.5e+3", Ok(15_000_000)),
            ("1e+21", Err(DecimalError::OutOfRange)),
            (
                "123456789012345680000",
                Err(DecimalError::TooManySignificantDigits),
            ),
            ("100000", Ok(1_000_000_000)),
            ("1e+14", Ok(1_000_000_000_000_000_000)),
        ] {
            assert_eq!(
                parse_shortest(text).map(Decimal4::ten_thousandths),
                expected,
                "{text}"
            );
        }
        assert_eq!(
            parse_shortest("1e+99999999999999999999"),
            Err(DecimalError::OutOfRange)
        );
    }

    /// Every decimal of at most 15 significant digits and at most 4
    /// fractional digits that fits, as ten-thousandths: a significand of up
    /// to 15 digits, followed by up to four zeros that are not significant.
    fn decimal_units() -> impl Strategy<Value = i64> {
        (0_i64..1_000_000_000_000_000, 0u32..=4, any::<bool>()).prop_filter_map(
            "the amount must fit in an i64",
            |(significand, zeros, negative)| {
                let units = significand.checked_mul(10_i64.pow(zeros))?;
                if negative {
                    units.checked_neg()
                } else {
                    Some(units)
                }
            },
        )
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 4096,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7303),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn a_decimal_of_at_most_fifteen_digits_survives_a_double(units in decimal_units()) {
            // `units` ten-thousandths has at most 15 significant digits.
            let decimal = Decimal4::from_ten_thousandths(units);
            // Through the text the Cedar literal form gives, read as a double
            // by the standard library, which is correctly rounded.
            let x: f64 = decimal.to_string().parse().unwrap();
            let number = Number::from_f64(x).unwrap();
            prop_assert_eq!(Decimal4::from_number(&number), Ok(decimal));
        }

        #[test]
        fn display_has_exactly_four_fractional_digits(units in any::<i64>()) {
            let text = Decimal4::from_ten_thousandths(units).to_string();
            let (whole, fraction) = text.split_once('.').unwrap();
            prop_assert_eq!(fraction.len(), 4);
            prop_assert!(fraction.bytes().all(|b| b.is_ascii_digit()));
            prop_assert!(whole.trim_start_matches('-').bytes().all(|b| b.is_ascii_digit()));
            // Reading the text back as ten-thousandths gives the value.
            let digits: String = text.chars().filter(char::is_ascii_digit).collect();
            let magnitude: u64 = digits.parse().unwrap();
            prop_assert_eq!(magnitude, units.unsigned_abs());
            prop_assert_eq!(text.starts_with('-'), units < 0);
        }

        #[test]
        fn order_agrees_with_the_double_when_both_are_exact(a in decimal_units(), b in decimal_units()) {
            let (da, db) = (Decimal4::from_ten_thousandths(a), Decimal4::from_ten_thousandths(b));
            prop_assert_eq!(da.cmp(&db), a.cmp(&b));
        }

        #[test]
        fn any_double_is_exact_or_refused_never_rounded(bits in any::<u64>()) {
            let x = f64::from_bits(bits);
            prop_assume!(x.is_finite());
            let number = Number::from_f64(x).unwrap();
            if let Ok(decimal) = Decimal4::from_number(&number) {
                // An accepted number is the decimal its shortest form spells.
                let back: f64 = decimal.to_string().parse().unwrap();
                prop_assert_eq!(back.to_bits(), number.as_f64().to_bits());
            }
        }
    }
}
