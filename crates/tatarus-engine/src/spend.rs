//! The amount a call spends against a cumulative limit (specification,
//! *Rules that hold everywhere*, "Limits are cumulative"; *Typed values*;
//! work package WP-TS1).
//!
//! A per-call threshold is policy, and a hundred calls just under it would
//! each pass. The other half is a running total that the Token Service
//! reserves in its mint transaction. The Token Service holds the limit
//! itself, so a request never sets its own cap. What it cannot know without
//! the request is the amount, so the Engine reads it here, from the request
//! it will forward, and passes it with the mint.
//!
//! The rules (WP-TS1):
//!
//! * The amount is the value the backend will receive. A JSON number is read
//!   in its canonical spelling, which is what the Engine forwards, so a value
//!   that the canonical form rounds is reserved as the backend will read it.
//!   A string must be a plain decimal (`250.00`): no sign other than `-`, no
//!   exponent, no leading zeros, no spaces.
//! * The conversion is exact. It goes through [`Decimal4`], as policy's
//!   per-call comparisons do, and then to the currency's minor units. A value
//!   with more decimal places than the currency has is an error, not a
//!   rounding.
//! * An amount of zero or less is an error. So is a missing amount, one that
//!   does not convert, one too large for the counters, and a currency member
//!   that does not name the rule's currency. The caller turns every error
//!   into a `policy_error` deny before a dispatch intent is written.

use std::fmt;

use tatarus_canon::{Decimal4, Number, Value};

/// The largest number of minor-unit digits a currency has (ISO 4217 uses at
/// most four), and the scale of [`Decimal4`].
pub const MAX_MINOR_DIGITS: u8 = 4;

/// How to read the amount a tool's call spends. It names no ceiling: the
/// Token Service holds the limit and looks it up by tenant and tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpendRule {
    amount: String,
    currency: String,
    minor_digits: u8,
    currency_member: Option<String>,
}

/// Why a [`SpendRule`] cannot be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpendRuleError {
    /// A member path is empty, or has an empty segment.
    #[error("invalid argument path")]
    Path,
    /// The currency is not three upper-case ASCII letters.
    #[error("invalid currency code")]
    Currency,
    /// More minor-unit digits than [`MAX_MINOR_DIGITS`].
    #[error("too many minor-unit digits")]
    MinorDigits,
}

impl SpendRule {
    /// The amount is at `amount`, a dotted path of member names under the
    /// call's `arguments` (`"amount"`, `"payment.total"`), and is always in
    /// `currency`, as an argument named `amount_usd` is. `minor_digits` is
    /// the currency's number of minor-unit digits: 2 for EUR, 0 for JPY.
    ///
    /// # Errors
    /// [`SpendRuleError`].
    pub fn fixed(amount: &str, currency: &str, minor_digits: u8) -> Result<Self, SpendRuleError> {
        if !is_path(amount) {
            return Err(SpendRuleError::Path);
        }
        if !(currency.len() == 3 && currency.bytes().all(|b| b.is_ascii_uppercase())) {
            return Err(SpendRuleError::Currency);
        }
        if minor_digits > MAX_MINOR_DIGITS {
            return Err(SpendRuleError::MinorDigits);
        }
        Ok(Self {
            amount: amount.to_owned(),
            currency: currency.to_owned(),
            minor_digits,
            currency_member: None,
        })
    }

    /// The call also names its currency at `path`, which must then equal the
    /// rule's currency exactly. A call in another currency is refused: it
    /// cannot be added to this limit's running total.
    ///
    /// # Errors
    /// [`SpendRuleError::Path`].
    pub fn with_currency_member(mut self, path: &str) -> Result<Self, SpendRuleError> {
        if !is_path(path) {
            return Err(SpendRuleError::Path);
        }
        self.currency_member = Some(path.to_owned());
        Ok(self)
    }

    /// The currency the amount is in.
    #[must_use]
    pub fn currency(&self) -> &str {
        &self.currency
    }
}

/// What a call spends, as the Engine passes it to the Token Service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spending {
    /// The amount, in the currency's minor units. Always above zero.
    pub amount_minor: u64,
    /// The ISO 4217 code.
    pub currency: String,
}

/// Why a call's amount could not be read. Every variant is a deny with the
/// reason `policy_error`; the variants exist for tests and receipts, and are
/// never shown to the caller.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SpendError {
    /// The amount member is absent.
    #[error("amount missing")]
    Missing,
    /// The amount is neither a JSON number nor a plain decimal string.
    #[error("amount is not a decimal")]
    NotDecimal,
    /// The amount has more decimal places than the currency.
    #[error("amount is more precise than the currency")]
    TooPrecise,
    /// The amount does not fit the counters.
    #[error("amount too large")]
    Overflow,
    /// The amount is zero or less.
    #[error("amount is not positive")]
    NotPositive,
    /// The currency member is absent or not a string.
    #[error("currency missing")]
    CurrencyMissing,
    /// The currency member names another currency.
    #[error("currency differs from the limit's")]
    CurrencyMismatch,
}

/// Reads the amount `rule` describes from a call's `arguments`.
///
/// # Errors
/// [`SpendError`].
pub(crate) fn read(rule: &SpendRule, arguments: &Value) -> Result<Spending, SpendError> {
    if let Some(path) = &rule.currency_member {
        match arguments.pointer_dotted(path) {
            None => return Err(SpendError::CurrencyMissing),
            Some(Value::String(code)) if *code == rule.currency => {}
            Some(Value::String(_)) => return Err(SpendError::CurrencyMismatch),
            Some(_) => return Err(SpendError::CurrencyMissing),
        }
    }
    let decimal = match arguments.pointer_dotted(&rule.amount) {
        None => return Err(SpendError::Missing),
        // The canonical spelling is what the Engine forwards, so it is what
        // the backend reads.
        Some(Value::Number(n)) => {
            let canonical = Number::from_f64(n.as_f64()).map_err(|_| SpendError::NotDecimal)?;
            Decimal4::from_number(&canonical).map_err(decimal_error)?
        }
        Some(Value::String(text)) if is_plain_decimal(text) => {
            Decimal4::parse(text).map_err(decimal_error)?
        }
        Some(_) => return Err(SpendError::NotDecimal),
    };
    let units = decimal.units();
    if units <= 0 {
        return Err(SpendError::NotPositive);
    }
    // Decimal4 holds 10^-4 units; the currency's minor unit is
    // 10^-minor_digits, so each minor unit is 10^(4 - minor_digits) units.
    let per_minor = 10_i64
        .checked_pow(u32::from(
            MAX_MINOR_DIGITS.saturating_sub(rule.minor_digits),
        ))
        .ok_or(SpendError::Overflow)?;
    if units.checked_rem(per_minor) != Some(0) {
        return Err(SpendError::TooPrecise);
    }
    let minor = units.checked_div(per_minor).ok_or(SpendError::Overflow)?;
    let amount_minor = u64::try_from(minor).map_err(|_| SpendError::Overflow)?;
    Ok(Spending {
        amount_minor,
        currency: rule.currency.clone(),
    })
}

fn decimal_error(e: tatarus_canon::DecimalError) -> SpendError {
    match e {
        tatarus_canon::DecimalError::Syntax => SpendError::NotDecimal,
        tatarus_canon::DecimalError::TooPrecise => SpendError::TooPrecise,
        tatarus_canon::DecimalError::Overflow => SpendError::Overflow,
    }
}

/// A dotted path with no empty segment.
fn is_path(path: &str) -> bool {
    !path.is_empty() && path.split('.').all(|s| !s.is_empty())
}

/// `-?(0|[1-9][0-9]*)(\.[0-9]+)?`: one spelling per value, apart from
/// trailing fractional zeros, which a currency's precision makes harmless.
fn is_plain_decimal(text: &str) -> bool {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (int, frac) = match unsigned.split_once('.') {
        Some((i, f)) => (i, Some(f)),
        None => (unsigned, None),
    };
    let int_ok = match int.as_bytes() {
        [] => false,
        [b'0'] => true,
        [first, rest @ ..] => (b'1'..=b'9').contains(first) && rest.iter().all(u8::is_ascii_digit),
    };
    let frac_ok = frac.is_none_or(|f| !f.is_empty() && f.bytes().all(|b| b.is_ascii_digit()));
    int_ok && frac_ok
}

impl fmt::Display for Spending {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} minor units of {}", self.amount_minor, self.currency)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use tatarus_canon::{Limits, parse};

    use super::*;

    fn args(json: &str) -> Value {
        parse(json.as_bytes(), &Limits::default()).unwrap()
    }

    fn eur() -> SpendRule {
        SpendRule::fixed("amount", "EUR", 2).unwrap()
    }

    #[test]
    fn numbers_and_plain_decimal_strings_convert_exactly() {
        for (json, minor) in [
            (r#"{"amount":250}"#, 25_000),
            (r#"{"amount":"250.00"}"#, 25_000),
            (r#"{"amount":"250.5"}"#, 25_050),
            (r#"{"amount":0.01}"#, 1),
            (r#"{"amount":"0.01"}"#, 1),
            // The canonical spelling of 2.5e2 is 250, which is what the
            // backend receives.
            (r#"{"amount":2.5e2}"#, 25_000),
            (r#"{"amount":500.50}"#, 50_050),
        ] {
            assert_eq!(
                read(&eur(), &args(json)),
                Ok(Spending {
                    amount_minor: minor,
                    currency: "EUR".to_owned()
                }),
                "{json}"
            );
        }
    }

    #[test]
    fn the_currency_sets_the_precision() {
        let jpy = SpendRule::fixed("amount", "JPY", 0).unwrap();
        assert_eq!(
            read(&jpy, &args(r#"{"amount":1200}"#))
                .unwrap()
                .amount_minor,
            1200
        );
        assert_eq!(
            read(&jpy, &args(r#"{"amount":"1200.5"}"#)),
            Err(SpendError::TooPrecise)
        );
        let bhd = SpendRule::fixed("amount", "BHD", 3).unwrap();
        assert_eq!(
            read(&bhd, &args(r#"{"amount":"1.234"}"#))
                .unwrap()
                .amount_minor,
            1234
        );
        assert_eq!(
            read(&eur(), &args(r#"{"amount":"1.234"}"#)),
            Err(SpendError::TooPrecise)
        );
    }

    #[test]
    fn an_amount_that_does_not_convert_is_an_error() {
        for (json, error) in [
            (r#"{}"#, SpendError::Missing),
            (r#"{"amount":null}"#, SpendError::NotDecimal),
            (r#"{"amount":true}"#, SpendError::NotDecimal),
            (r#"{"amount":["1"]}"#, SpendError::NotDecimal),
            (r#"{"amount":{"value":1}}"#, SpendError::NotDecimal),
            (r#"{"amount":""}"#, SpendError::NotDecimal),
            (r#"{"amount":"1e2"}"#, SpendError::NotDecimal),
            (r#"{"amount":"+1.00"}"#, SpendError::NotDecimal),
            (r#"{"amount":" 1.00"}"#, SpendError::NotDecimal),
            (r#"{"amount":"01.00"}"#, SpendError::NotDecimal),
            (r#"{"amount":"1."}"#, SpendError::NotDecimal),
            (r#"{"amount":".5"}"#, SpendError::NotDecimal),
            (r#"{"amount":"1,00"}"#, SpendError::NotDecimal),
            (r#"{"amount":"0x10"}"#, SpendError::NotDecimal),
            (r#"{"amount":"١٢"}"#, SpendError::NotDecimal),
            (r#"{"amount":0}"#, SpendError::NotPositive),
            (r#"{"amount":"0.00"}"#, SpendError::NotPositive),
            (r#"{"amount":-5}"#, SpendError::NotPositive),
            (r#"{"amount":"-5.00"}"#, SpendError::NotPositive),
            (r#"{"amount":0.001}"#, SpendError::TooPrecise),
            (r#"{"amount":"0.00001"}"#, SpendError::TooPrecise),
            (r#"{"amount":1e300}"#, SpendError::Overflow),
            (
                r#"{"amount":"99999999999999999999.00"}"#,
                SpendError::Overflow,
            ),
        ] {
            assert_eq!(read(&eur(), &args(json)), Err(error), "{json}");
        }
    }

    #[test]
    fn a_named_currency_must_be_the_limits_currency() {
        let rule = eur().with_currency_member("currency").unwrap();
        assert_eq!(
            read(&rule, &args(r#"{"amount":"5.00","currency":"EUR"}"#))
                .unwrap()
                .amount_minor,
            500
        );
        for (json, error) in [
            (r#"{"amount":"5.00"}"#, SpendError::CurrencyMissing),
            (
                r#"{"amount":"5.00","currency":7}"#,
                SpendError::CurrencyMissing,
            ),
            (
                r#"{"amount":"5.00","currency":"USD"}"#,
                SpendError::CurrencyMismatch,
            ),
            (
                r#"{"amount":"5.00","currency":"eur"}"#,
                SpendError::CurrencyMismatch,
            ),
        ] {
            assert_eq!(read(&rule, &args(json)), Err(error), "{json}");
        }
    }

    #[test]
    fn nested_members_are_read_by_path() {
        let rule = SpendRule::fixed("payment.total", "EUR", 2).unwrap();
        assert_eq!(
            read(&rule, &args(r#"{"payment":{"total":"12.34"}}"#))
                .unwrap()
                .amount_minor,
            1234
        );
        assert_eq!(
            read(&rule, &args(r#"{"payment":"12.34"}"#)),
            Err(SpendError::Missing)
        );
    }

    #[test]
    fn rules_are_checked_when_built() {
        assert_eq!(SpendRule::fixed("", "EUR", 2), Err(SpendRuleError::Path));
        assert_eq!(
            SpendRule::fixed("a..b", "EUR", 2),
            Err(SpendRuleError::Path)
        );
        assert_eq!(
            SpendRule::fixed("amount", "eur", 2),
            Err(SpendRuleError::Currency)
        );
        assert_eq!(
            SpendRule::fixed("amount", "EURO", 2),
            Err(SpendRuleError::Currency)
        );
        assert_eq!(
            SpendRule::fixed("amount", "EUR", 5),
            Err(SpendRuleError::MinorDigits)
        );
        assert_eq!(eur().with_currency_member("."), Err(SpendRuleError::Path));
    }
}
