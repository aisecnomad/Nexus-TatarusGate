//! JSON numbers.

use std::fmt;

/// 2^53 - 1: the largest integer `n` for which `n` and `n + 1` are both exact
/// as IEEE 754 doubles.
const MAX_SAFE: i64 = 9_007_199_254_740_991;

/// [`MAX_SAFE`] as a double. The conversion is exact.
const MAX_SAFE_AS_DOUBLE: f64 = 9_007_199_254_740_991.0;

/// Why a value cannot be a [`Number`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NumberError {
    /// The value is NaN or infinite. JSON has no way to write either.
    #[error("the number is NaN or infinite")]
    NotFinite,
    /// The value is an integer beyond 2^53 - 1 in magnitude. A parser that
    /// reads numbers as doubles cannot tell it from its neighbours.
    #[error("the integer is outside the range -(2^53 - 1) to 2^53 - 1")]
    OutOfSafeRange,
}

/// A JSON number: a finite IEEE 754 double.
///
/// Every JSON implementation this product talks to reads a number as a
/// double, and canonical JSON (RFC 8785) is defined over doubles. A `Number`
/// is therefore always exactly one finite double, and each double has exactly
/// one `Number`:
///
/// - an integer between `-(2^53 - 1)` and `2^53 - 1` is held as an integer,
///   whatever its spelling was, so `1`, `1.0` and `1e0` are the same number
///   and `-0` is `0`;
/// - every other finite double is held as that double.
///
/// The representation is private, so a `Number` that breaks those rules
/// cannot be built. Two numbers are equal exactly when they denote the same
/// value.
#[derive(Clone, Copy, PartialEq)]
pub struct Number(Repr);

#[derive(Clone, Copy, PartialEq)]
enum Repr {
    /// An integer between `-MAX_SAFE` and `MAX_SAFE`.
    Integer(i64),
    /// A finite double that is not an integer in that range. In particular it
    /// is never NaN and never a zero, so `==` on it is an equivalence.
    Double(f64),
}

// `PartialEq` is derived over a double, which is only a partial equivalence
// because of NaN. A `Number` never holds NaN, so equality is reflexive.
impl Eq for Number {}

impl Number {
    /// The largest integer a `Number` holds as an integer: 2^53 - 1.
    pub const MAX_SAFE_INTEGER: i64 = MAX_SAFE;
    /// The smallest integer a `Number` holds as an integer: -(2^53 - 1).
    pub const MIN_SAFE_INTEGER: i64 = -9_007_199_254_740_991;

    /// Builds a number from a signed integer.
    ///
    /// # Errors
    /// Returns [`NumberError::OutOfSafeRange`] when `n` is beyond 2^53 - 1 in
    /// magnitude. An integer type promises an exact value, and a double
    /// cannot keep that promise outside the range.
    pub const fn from_i64(n: i64) -> Result<Self, NumberError> {
        if n >= Self::MIN_SAFE_INTEGER && n <= Self::MAX_SAFE_INTEGER {
            Ok(Self(Repr::Integer(n)))
        } else {
            Err(NumberError::OutOfSafeRange)
        }
    }

    /// Builds a number from an unsigned integer.
    ///
    /// # Errors
    /// Returns [`NumberError::OutOfSafeRange`] when `n` is above 2^53 - 1.
    pub fn from_u64(n: u64) -> Result<Self, NumberError> {
        match i64::try_from(n) {
            Ok(n) => Self::from_i64(n),
            Err(_) => Err(NumberError::OutOfSafeRange),
        }
    }

    /// Builds a number from a double. An integral value within the safe
    /// range becomes an integer, and negative zero becomes zero.
    ///
    /// # Errors
    /// Returns [`NumberError::NotFinite`] for NaN and the infinities.
    pub fn from_f64(x: f64) -> Result<Self, NumberError> {
        if !x.is_finite() {
            return Err(NumberError::NotFinite);
        }
        Ok(Self(match safe_integer(x) {
            Some(n) => Repr::Integer(n),
            None => Repr::Double(x),
        }))
    }

    /// The value as a signed integer, when it is an integer within the safe
    /// range.
    ///
    /// A double such as `1e30` is integral as well, but it is one of many
    /// integers that share that double, so it is not offered as an exact one.
    #[must_use]
    pub const fn as_i64(self) -> Option<i64> {
        match self.0 {
            Repr::Integer(n) => Some(n),
            Repr::Double(_) => None,
        }
    }

    /// The value as an unsigned integer, when it is a non-negative integer
    /// within the safe range.
    #[must_use]
    pub fn as_u64(self) -> Option<u64> {
        match self.0 {
            Repr::Integer(n) => u64::try_from(n).ok(),
            Repr::Double(_) => None,
        }
    }

    /// The value as a double. Always exact.
    #[must_use]
    pub const fn as_f64(self) -> f64 {
        match self.0 {
            // Exact: every integer up to 2^53 in magnitude is a double.
            Repr::Integer(n) => n as f64,
            Repr::Double(x) => x,
        }
    }

    /// Whether the value is an integer within the safe range.
    #[must_use]
    pub const fn is_integer(self) -> bool {
        matches!(self.0, Repr::Integer(_))
    }

    /// The number as RFC 8785 section 3.2.2.3 writes it: the ECMAScript
    /// `Number::toString` of the double, which is the shortest digit string
    /// that reads back as the same double.
    pub(crate) fn canonical_text(self, buffer: &mut ryu_js::Buffer) -> &str {
        // `format_finite` requires a finite value, which is the invariant of
        // this type.
        buffer.format_finite(self.as_f64())
    }
}

/// The integer `x` denotes, if `x` is an integer between `-MAX_SAFE` and
/// `MAX_SAFE`.
///
/// The conversion reads the bits of the double. A cast would do the same
/// here, but the bit arithmetic cannot round or saturate, so nothing rests on
/// the range check above it being right.
fn safe_integer(x: f64) -> Option<i64> {
    const FRACTION_BITS: u64 = 0x000F_FFFF_FFFF_FFFF;
    const IMPLICIT_BIT: u64 = 0x0010_0000_0000_0000;
    // The biased exponent of a double whose lowest fraction bit is worth 1.
    const EXPONENT_OF_UNIT_ULP: u64 = 1075;

    // `fract` of NaN and of an infinity is NaN, which is not zero.
    if x.fract() != 0.0 || x.abs() > MAX_SAFE_AS_DOUBLE {
        return None;
    }
    if x == 0.0 {
        return Some(0);
    }
    // A non-zero integer is at least 1 in magnitude, so it is a normal double:
    // magnitude = (2^52 + fraction) * 2^(exponent - 1075). It is below 2^53,
    // so the power of two is at most 1, and being an integer means the bits
    // shifted out below are all zero.
    let bits = x.abs().to_bits();
    let shift = EXPONENT_OF_UNIT_ULP.checked_sub(bits >> 52)?;
    let magnitude =
        (IMPLICIT_BIT | (bits & FRACTION_BITS)).checked_shr(u32::try_from(shift).ok()?)?;
    let magnitude = i64::try_from(magnitude).ok()?;
    if x.is_sign_negative() {
        magnitude.checked_neg()
    } else {
        Some(magnitude)
    }
}

macro_rules! from_small_integer {
    ($($integer:ty),*) => {$(
        impl From<$integer> for Number {
            fn from(n: $integer) -> Self {
                Self(Repr::Integer(i64::from(n)))
            }
        }
    )*};
}

// Every value of these types is within the safe range.
from_small_integer!(i8, i16, i32, u8, u16, u32);

impl TryFrom<i64> for Number {
    type Error = NumberError;
    fn try_from(n: i64) -> Result<Self, Self::Error> {
        Self::from_i64(n)
    }
}

impl TryFrom<u64> for Number {
    type Error = NumberError;
    fn try_from(n: u64) -> Result<Self, Self::Error> {
        Self::from_u64(n)
    }
}

impl TryFrom<f64> for Number {
    type Error = NumberError;
    fn try_from(x: f64) -> Result<Self, Self::Error> {
        Self::from_f64(x)
    }
}

/// Writes the number as canonical JSON does.
impl fmt::Display for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.canonical_text(&mut ryu_js::Buffer::new()))
    }
}

impl fmt::Debug for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Number({self})")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const TWO_POW_53: f64 = 9_007_199_254_740_992.0;

    #[test]
    fn integers_are_accepted_exactly_up_to_the_safe_bound() {
        for n in [0, 1, -1, MAX_SAFE, -MAX_SAFE] {
            let number = Number::from_i64(n).unwrap();
            assert_eq!(number.as_i64(), Some(n));
            assert!(number.is_integer());
        }
        for n in [MAX_SAFE + 1, -MAX_SAFE - 1, i64::MAX, i64::MIN] {
            assert_eq!(Number::from_i64(n), Err(NumberError::OutOfSafeRange));
        }
        assert_eq!(
            Number::from_u64(9_007_199_254_740_991).unwrap().as_u64(),
            Some(9_007_199_254_740_991)
        );
        assert_eq!(
            Number::from_u64(9_007_199_254_740_992),
            Err(NumberError::OutOfSafeRange)
        );
        assert_eq!(Number::from_u64(u64::MAX), Err(NumberError::OutOfSafeRange));
        assert_eq!(
            Number::try_from(MAX_SAFE + 1),
            Err(NumberError::OutOfSafeRange)
        );
    }

    #[test]
    fn non_finite_doubles_are_refused() {
        for x in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
            assert_eq!(Number::from_f64(x), Err(NumberError::NotFinite));
        }
    }

    #[test]
    fn an_integral_double_in_the_safe_range_is_the_integer() {
        // Equal numbers must be equal values whatever their spelling was.
        assert_eq!(Number::from_f64(1.0).unwrap(), Number::from(1u8));
        assert_eq!(Number::from_f64(100.0).unwrap(), Number::from(100u8));
        assert_eq!(Number::from_f64(-0.0).unwrap(), Number::from(0u8));
        assert_eq!(Number::from_f64(0.0).unwrap().as_i64(), Some(0));
        assert_eq!(
            Number::from_f64(MAX_SAFE_AS_DOUBLE).unwrap().as_i64(),
            Some(MAX_SAFE)
        );
        assert_eq!(
            Number::from_f64(-MAX_SAFE_AS_DOUBLE).unwrap().as_i64(),
            Some(-MAX_SAFE)
        );
        assert!(Number::from_f64(-0.0).unwrap().as_f64().is_sign_positive());
    }

    #[test]
    fn other_doubles_stay_doubles() {
        for x in [
            0.5,
            -1.5,
            5e-324,
            1e-7,
            TWO_POW_53,
            -TWO_POW_53,
            1e21,
            1e300,
            f64::MAX,
        ] {
            let number = Number::from_f64(x).unwrap();
            assert!(!number.is_integer(), "{x}");
            assert_eq!(number.as_i64(), None, "{x}");
            assert_eq!(number.as_u64(), None, "{x}");
            assert_eq!(number.as_f64().to_bits(), x.to_bits(), "{x}");
        }
    }

    #[test]
    fn a_negative_integer_has_no_unsigned_reading() {
        assert_eq!(Number::from(-1i8).as_u64(), None);
        assert_eq!(Number::from(-1i8).as_i64(), Some(-1));
        assert_eq!(Number::from(7u32).as_u64(), Some(7));
    }

    #[test]
    fn display_and_debug_use_the_canonical_spelling() {
        assert_eq!(Number::from(42u8).to_string(), "42");
        assert_eq!(Number::from_f64(-0.0).unwrap().to_string(), "0");
        assert_eq!(Number::from_f64(1e21).unwrap().to_string(), "1e+21");
        assert_eq!(Number::from_f64(4.5).unwrap().to_string(), "4.5");
        assert_eq!(
            format!("{:?}", Number::from_f64(1e-7).unwrap()),
            "Number(1e-7)"
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig {
            cases: 4096,
            rng_seed: proptest::test_runner::RngSeed::Fixed(0x7461_7461_7275_7302),
            failure_persistence: None,
            ..ProptestConfig::default()
        })]

        #[test]
        fn every_safe_integer_survives_the_trip_through_a_double(n in -MAX_SAFE..=MAX_SAFE) {
            let from_double = Number::from_f64(n as f64).unwrap();
            prop_assert_eq!(from_double.as_i64(), Some(n));
            prop_assert_eq!(from_double, Number::from_i64(n).unwrap());
        }

        #[test]
        fn a_safe_integer_is_written_as_its_decimal_digits(n in -MAX_SAFE..=MAX_SAFE) {
            // The canonical writer sends integers through the same formatter
            // as doubles. For a safe integer that must be plain digits.
            prop_assert_eq!(Number::from_i64(n).unwrap().to_string(), n.to_string());
        }

        #[test]
        fn every_finite_double_is_held_exactly(bits in any::<u64>()) {
            let x = f64::from_bits(bits);
            prop_assume!(x.is_finite());
            let number = Number::from_f64(x).unwrap();
            // Negative zero is the one double that is not kept bit for bit.
            if x == 0.0 {
                prop_assert_eq!(number.as_i64(), Some(0));
            } else {
                prop_assert_eq!(number.as_f64().to_bits(), bits);
            }
            prop_assert_eq!(number.is_integer(), x.fract() == 0.0 && x.abs() <= MAX_SAFE_AS_DOUBLE);
            // The canonical spelling reads back as the same double.
            prop_assert_eq!(number.to_string().parse::<f64>().unwrap(), number.as_f64());
        }
    }
}
