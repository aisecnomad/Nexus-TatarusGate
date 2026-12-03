//! Converts `serde_json::Value`s built by our own code into [`Value`]s.
//!
//! This is for trusted, in-process construction (receipts, intents). It is not
//! a parser: `serde_json` silently keeps the last of duplicate keys, so it must
//! never see untrusted bytes on a security path.

use std::fmt;

use crate::number::{Number, NumberError};
use crate::value::{Object, Value};

/// A `serde_json` value that has no faithful canonical form.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FromSerdeError {
    /// A number outside ±(2^53 − 1) or not finite.
    Number(NumberError),
}

impl fmt::Display for FromSerdeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Number(e) => write!(f, "number cannot be canonicalised: {e}"),
        }
    }
}

impl std::error::Error for FromSerdeError {}

/// Converts a trusted `serde_json::Value`.
///
/// # Errors
/// [`FromSerdeError`] for numbers without an exact canonical form.
pub fn from_serde(value: &serde_json::Value) -> Result<Value, FromSerdeError> {
    Ok(match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::String(s) => Value::String(s.clone()),
        serde_json::Value::Number(n) => Value::Number(convert_number(n)?),
        serde_json::Value::Array(items) => {
            Value::Array(items.iter().map(from_serde).collect::<Result<_, _>>()?)
        }
        serde_json::Value::Object(map) => {
            let mut object = Object::new();
            for (k, v) in map {
                // serde_json maps cannot hold duplicate keys.
                object.push_unchecked(k.clone(), from_serde(v)?);
            }
            Value::Object(object)
        }
    })
}

fn convert_number(n: &serde_json::Number) -> Result<Number, FromSerdeError> {
    if let Some(i) = n.as_i64() {
        return Number::from_i64(i).map_err(FromSerdeError::Number);
    }
    if n.as_u64().is_some() {
        return Err(FromSerdeError::Number(NumberError::OutOfSafeRange));
    }
    let f = n
        .as_f64()
        .ok_or(FromSerdeError::Number(NumberError::NonFinite))?;
    Number::from_f64(f).map_err(FromSerdeError::Number)
}
