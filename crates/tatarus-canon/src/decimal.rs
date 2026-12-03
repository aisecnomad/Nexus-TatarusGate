use std::fmt;

use crate::number::Number;

/// A fixed-point decimal with four fractional places, matching Cedar's
/// `decimal` type (spec: *Authorization and policy*, typed values).
///
/// Money must never pass through a double before a limit is compared:
/// `500.50 > 500` has to hold exactly, and a value that cannot be represented
/// is an error, which policy turns into a denial.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Decimal4 {
    /// The value multiplied by 10^4.
    units: i64,
}

/// Why a value is not a four-place decimal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DecimalError {
    /// Not decimal number syntax.
    Syntax,
    /// More than four non-zero fractional digits.
    TooPrecise,
    /// Outside the i64 range of 10^-4 units.
    Overflow,
}

impl fmt::Display for DecimalError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Syntax => "not a decimal number",
            Self::TooPrecise => "more than four fractional digits",
            Self::Overflow => "decimal out of range",
        })
    }
}

impl std::error::Error for DecimalError {}

const SCALE: u32 = 4;

impl Decimal4 {
    /// Zero.
    pub const ZERO: Self = Self { units: 0 };

    /// Builds from units of 10^-4.
    #[must_use]
    pub const fn from_units(units: i64) -> Self {
        Self { units }
    }

    /// The value in units of 10^-4.
    #[must_use]
    pub const fn units(self) -> i64 {
        self.units
    }

    /// Converts a JSON number exactly, from its source lexeme.
    ///
    /// # Errors
    /// See [`DecimalError`].
    pub fn from_number(n: &Number) -> Result<Self, DecimalError> {
        Self::parse(n.lexeme())
    }

    /// Parses JSON number syntax (`-12.5`, `5e2`, `1.25E-2`) exactly.
    ///
    /// # Errors
    /// See [`DecimalError`].
    pub fn parse(text: &str) -> Result<Self, DecimalError> {
        let (negative, rest) = match text.strip_prefix('-') {
            Some(r) => (true, r),
            None => (false, text),
        };
        let (mantissa, exponent) = match rest.find(['e', 'E']) {
            Some(i) => {
                let (m, e) = rest.split_at(i);
                let e = e.get(1..).ok_or(DecimalError::Syntax)?;
                let e: i32 = e.parse().map_err(|_| DecimalError::Syntax)?;
                (m, e)
            }
            None => (rest, 0),
        };
        let (int_part, frac_part) = match mantissa.split_once('.') {
            Some((i, f)) if !f.is_empty() => (i, f),
            Some(_) => return Err(DecimalError::Syntax),
            None => (mantissa, ""),
        };
        if int_part.is_empty()
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(DecimalError::Syntax);
        }
        // All digits as one integer string with an implied decimal point.
        let digits: String = int_part.chars().chain(frac_part.chars()).collect();
        let frac_len = i32::try_from(frac_part.len()).map_err(|_| DecimalError::Overflow)?;
        // Value = digits * 10^(exponent - frac_len); we want units = value * 10^4.
        let shift = exponent
            .checked_sub(frac_len)
            .and_then(|s| s.checked_add(4))
            .ok_or(DecimalError::Overflow)?;
        let digits = digits.trim_start_matches('0');
        let units: i128 = if digits.is_empty() {
            0
        } else if shift >= 0 {
            let base: i128 = digits.parse().map_err(|_| DecimalError::Overflow)?;
            let factor = 10_i128
                .checked_pow(u32::try_from(shift).map_err(|_| DecimalError::Overflow)?)
                .ok_or(DecimalError::Overflow)?;
            base.checked_mul(factor).ok_or(DecimalError::Overflow)?
        } else {
            let drop = usize::try_from(shift.unsigned_abs()).map_err(|_| DecimalError::Overflow)?;
            if drop >= digits.len() {
                // Every significant digit sits past the fourth place.
                return Err(DecimalError::TooPrecise);
            }
            let (kept, dropped) = digits.split_at(digits.len().saturating_sub(drop));
            if dropped.bytes().any(|b| b != b'0') {
                return Err(DecimalError::TooPrecise);
            }
            kept.parse().map_err(|_| DecimalError::Overflow)?
        };
        let signed = if negative {
            units.checked_neg().ok_or(DecimalError::Overflow)?
        } else {
            units
        };
        let units = i64::try_from(signed).map_err(|_| DecimalError::Overflow)?;
        Ok(Self { units })
    }

    /// Checked addition (running totals for cumulative limits).
    #[must_use]
    pub fn checked_add(self, other: Self) -> Option<Self> {
        self.units
            .checked_add(other.units)
            .map(|units| Self { units })
    }

    /// Checked subtraction.
    #[must_use]
    pub fn checked_sub(self, other: Self) -> Option<Self> {
        self.units
            .checked_sub(other.units)
            .map(|units| Self { units })
    }
}

impl fmt::Display for Decimal4 {
    /// Cedar's `decimal("…")` literal form: always four places.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let sign = if self.units < 0 { "-" } else { "" };
        let abs = self.units.unsigned_abs();
        let scale = 10_u64.pow(SCALE);
        // scale is a non-zero constant, so division and remainder cannot fail.
        #[allow(clippy::arithmetic_side_effects)]
        let (whole, frac) = (abs / scale, abs % scale);
        write!(f, "{sign}{whole}.{frac:04}")
    }
}
