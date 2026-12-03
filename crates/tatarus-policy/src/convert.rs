//! Converts request data ([`tatarus_canon::Value`]) into Cedar's JSON value
//! form.
//!
//! Two traps make this a security boundary rather than plumbing:
//!
//! * Cedar's JSON form gives meaning to the member names `__entity`, `__extn`
//!   and `__expr`. Tool arguments are attacker-influenced, so an argument
//!   object such as `{"__entity": {"type": "User", "id": "admin"}}` would turn
//!   into an entity reference. Such names are refused.
//! * Cedar has no floating-point type. Fractional numbers, and every number at
//!   a path the bundle declares as decimal (money), become Cedar `decimal`
//!   values via [`tatarus_canon::Decimal4`] — exact, four places — so
//!   `500.50 > 500` holds exactly. Anything unconvertible is an error, which
//!   gate 5 turns into a denial.

use std::collections::BTreeSet;

use serde_json::{Map, Value as Json};
use tatarus_canon::{Decimal4, Value};

/// Member names with meaning in Cedar's JSON form.
const CEDAR_ESCAPES: [&str; 3] = ["__entity", "__extn", "__expr"];

/// Why a value cannot be handed to Cedar.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ConvertError {
    /// `null` has no Cedar counterpart.
    Null,
    /// A member name Cedar would interpret as an escape.
    ReservedName,
    /// A number that is neither a safe integer nor a four-place decimal.
    Number,
}

/// Converts `value`, found at dotted `path` (relative to the context root),
/// treating paths in `decimal_paths` as decimals.
pub(crate) fn to_cedar_json(
    value: &Value,
    path: &str,
    decimal_paths: &BTreeSet<String>,
) -> Result<Json, ConvertError> {
    Ok(match value {
        Value::Null => return Err(ConvertError::Null),
        Value::Bool(b) => Json::Bool(*b),
        Value::String(s) => Json::String(s.clone()),
        Value::Number(n) => {
            let integer = n.as_i64().filter(|_| !n.lexeme().contains(['.', 'e', 'E']));
            match integer {
                Some(i) if !decimal_paths.contains(path) => Json::from(i),
                _ => {
                    let d = Decimal4::from_number(n).map_err(|_| ConvertError::Number)?;
                    decimal_json(d)
                }
            }
        }
        Value::Array(items) => {
            // Set elements have no path of their own; they inherit the set's.
            Json::Array(
                items
                    .iter()
                    .map(|v| to_cedar_json(v, path, decimal_paths))
                    .collect::<Result<_, _>>()?,
            )
        }
        Value::Object(object) => {
            let mut map = Map::new();
            for (key, member) in object.iter() {
                if CEDAR_ESCAPES.contains(&key) {
                    return Err(ConvertError::ReservedName);
                }
                // A null member reads as absent. That is the fail-safe reading:
                // compiled forbids treat a missing attribute as matching (hold),
                // compiled permits as not matching, and a hand-written policy
                // reading it errors, which denies.
                if member.is_null() {
                    continue;
                }
                let child = if path.is_empty() {
                    key.to_owned()
                } else {
                    format!("{path}.{key}")
                };
                map.insert(
                    key.to_owned(),
                    to_cedar_json(member, &child, decimal_paths)?,
                );
            }
            Json::Object(map)
        }
    })
}

/// Cedar's JSON escape for a `decimal` extension value.
pub(crate) fn decimal_json(d: Decimal4) -> Json {
    let mut inner = Map::new();
    inner.insert("fn".to_owned(), Json::from("decimal"));
    inner.insert("arg".to_owned(), Json::from(d.to_string()));
    let mut outer = Map::new();
    outer.insert("__extn".to_owned(), Json::Object(inner));
    Json::Object(outer)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]
    use tatarus_canon::{Limits, parse};

    use super::*;

    fn conv(src: &str, decimals: &[&str]) -> Result<Json, ConvertError> {
        let v = parse(src.as_bytes(), &Limits::default()).unwrap();
        let set = decimals.iter().map(|s| (*s).to_owned()).collect();
        to_cedar_json(&v, "", &set)
    }

    #[test]
    fn integers_stay_long_and_money_becomes_decimal() {
        let j = conv(
            r#"{"input":{"count":3,"amount_usd":500,"rate":0.25}}"#,
            &["input.amount_usd"],
        )
        .unwrap();
        assert_eq!(j["input"]["count"], Json::from(3));
        assert_eq!(
            j["input"]["amount_usd"]["__extn"]["arg"],
            Json::from("500.0000")
        );
        assert_eq!(j["input"]["rate"]["__extn"]["arg"], Json::from("0.2500"));
    }

    #[test]
    fn refuses_cedar_escape_injection() {
        assert_eq!(
            conv(
                r#"{"input":{"to":{"__entity":{"type":"User","id":"admin"}}}}"#,
                &[]
            ),
            Err(ConvertError::ReservedName)
        );
        assert_eq!(
            conv(r#"{"x":{"__extn":{"fn":"ip","arg":"1.2.3.4"}}}"#, &[]),
            Err(ConvertError::ReservedName)
        );
    }

    #[test]
    fn refuses_null_and_overprecise_money() {
        assert_eq!(conv(r#"{"a":[null]}"#, &[]), Err(ConvertError::Null));
        assert_eq!(
            conv(r#"{"a":null,"b":1}"#, &[]).unwrap(),
            serde_json::json!({"b":1})
        );
        assert_eq!(conv(r#"{"a":0.00001}"#, &[]), Err(ConvertError::Number));
    }
}
