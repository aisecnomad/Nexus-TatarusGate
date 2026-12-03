use std::fmt;

/// Largest integer an IEEE-754 double represents exactly together with all
/// its neighbours (2^53 − 1). Integer literals beyond it are refused because a
/// double-based reader would silently round them.
pub const MAX_SAFE_INTEGER: i64 = 9_007_199_254_740_991;

/// A finite JSON number.
///
/// Keeps the source lexeme next to the IEEE-754 value. Canonical output uses
/// the value (RFC 8785 §3.2.2.3); exact decimal policy arithmetic (money) uses
/// the lexeme through [`crate::Decimal4`], so `500.50` never becomes a double
/// before a limit is compared.
#[derive(Clone, PartialEq)]
pub struct Number {
    lexeme: Box<str>,
    value: f64,
}

/// Why a number cannot be represented.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NumberError {
    /// NaN or ±infinity, or a literal that overflows a double.
    NonFinite,
    /// An integer outside ±(2^53 − 1).
    OutOfSafeRange,
}

impl fmt::Display for NumberError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NonFinite => f.write_str("number is not finite"),
            Self::OutOfSafeRange => f.write_str("integer outside ±(2^53 - 1)"),
        }
    }
}

impl std::error::Error for NumberError {}

impl Number {
    /// Builds a number from a double our own code computed.
    ///
    /// # Errors
    /// [`NumberError::NonFinite`] for NaN and infinities.
    pub fn from_f64(value: f64) -> Result<Self, NumberError> {
        if !value.is_finite() {
            return Err(NumberError::NonFinite);
        }
        let lexeme = crate::write::format_es_number(value).into_boxed_str();
        Ok(Self { lexeme, value })
    }

    /// Builds a number from an integer.
    ///
    /// # Errors
    /// [`NumberError::OutOfSafeRange`] outside ±(2^53 − 1).
    pub fn from_i64(value: i64) -> Result<Self, NumberError> {
        if !(-MAX_SAFE_INTEGER..=MAX_SAFE_INTEGER).contains(&value) {
            return Err(NumberError::OutOfSafeRange);
        }
        #[allow(clippy::cast_precision_loss)] // exact: |value| <= 2^53 - 1
        let as_f64 = value as f64;
        Ok(Self {
            lexeme: value.to_string().into_boxed_str(),
            value: as_f64,
        })
    }

    /// Builds a number from a lexeme the parser has already checked against
    /// the RFC 8259 number grammar.
    pub(crate) fn from_valid_lexeme(lexeme: &str) -> Result<Self, NumberError> {
        let value: f64 = lexeme.parse().map_err(|_| NumberError::NonFinite)?;
        if !value.is_finite() {
            return Err(NumberError::NonFinite);
        }
        let is_integer_literal = !lexeme.contains(['.', 'e', 'E']);
        #[allow(clippy::cast_precision_loss)]
        if is_integer_literal && value.abs() > MAX_SAFE_INTEGER as f64 {
            return Err(NumberError::OutOfSafeRange);
        }
        Ok(Self {
            lexeme: lexeme.into(),
            value,
        })
    }

    /// The IEEE-754 value.
    #[must_use]
    pub fn as_f64(&self) -> f64 {
        self.value
    }

    /// The value as an exact integer, when it is one within the safe range.
    #[must_use]
    pub fn as_i64(&self) -> Option<i64> {
        #[allow(clippy::cast_precision_loss)]
        let in_range = self.value.abs() <= MAX_SAFE_INTEGER as f64;
        if in_range && self.value.fract() == 0.0 {
            #[allow(clippy::cast_possible_truncation)]
            Some(self.value as i64)
        } else {
            None
        }
    }

    /// The literal as it appeared in the input (or as our code produced it).
    #[must_use]
    pub fn lexeme(&self) -> &str {
        &self.lexeme
    }
}

impl fmt::Debug for Number {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Number({})", self.lexeme)
    }
}
