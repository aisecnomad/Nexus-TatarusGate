//! The typed bridge: Rust types to and from [`Value`], and `Value` to and
//! from `serde_json::Value`.

use serde::de::{DeserializeOwned, DeserializeSeed as _};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::canonical::to_canonical_bytes;
use crate::error::{DecodeError, EncodeError, ParseAsError};
use crate::limits::Limits;
use crate::number::Number;
use crate::parse::parse;
use crate::ser::ValueSerializer;
use crate::value::Value;
use crate::visit::{Session, Source, ValueSeed};

/// Turns a Rust value into a [`Value`].
///
/// # Errors
/// Returns [`EncodeError`] for a NaN or infinite float, an integer beyond
/// 2^53 - 1 in magnitude, a map key that is not text, an object that would
/// have two members of one name, and nesting deeper than 126 levels. Nothing
/// is replaced by a default: a value that this crate cannot write exactly is
/// refused.
pub fn to_value<T: Serialize + ?Sized>(value: &T) -> Result<Value, EncodeError> {
    value.serialize(ValueSerializer::root())
}

/// Turns a [`Value`] into a Rust value.
///
/// Numbers are handed to `T` as `serde` converts them, and `serde` narrows
/// a double to an `f32` with `as`: `1e300` becomes infinity and `1e-60`
/// becomes zero, without an error. A type that must not lose a number this
/// way has to use `f64`, or [`Decimal4`](crate::Decimal4) for an amount. An
/// integer field is safe: `serde` refuses a number that does not fit it.
///
/// # Errors
/// Returns [`DecodeError::Mismatch`] when the value does not have the shape
/// the type asks for, and [`DecodeError::TooDeep`] for a value nested deeper
/// than 126 levels.
pub fn from_value<T: DeserializeOwned>(value: &Value) -> Result<T, DecodeError> {
    let json = to_serde_json(value).map_err(|fault| match fault {
        EncodeError::TooDeep { max } => DecodeError::TooDeep { max },
        // `to_serde_json` fails in no other way. Whatever it reports is
        // refused as a value that does not fit.
        EncodeError::NotFinite
        | EncodeError::IntegerOutOfRange
        | EncodeError::KeyNotString
        | EncodeError::DuplicateKey
        | EncodeError::Custom(_) => DecodeError::Mismatch,
    })?;
    serde_json::from_value(json).map_err(|_| DecodeError::Mismatch)
}

/// The canonical bytes (RFC 8785) of a Rust value: [`to_value`] followed by
/// [`to_canonical_bytes`].
///
/// This is the form that is hashed and signed.
///
/// # Errors
/// The same as [`to_value`].
pub fn canonical_bytes_of<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, EncodeError> {
    to_value(value).map(|value| to_canonical_bytes(&value))
}

/// Reads a JSON text strictly and turns it into a Rust value: [`parse`]
/// followed by [`from_value`].
///
/// A signed document (a policy bundle, a registry file, a certificate) is
/// read through this function, so a duplicate member name or an integer a
/// double cannot hold is refused there as it is everywhere else.
///
/// # Errors
/// [`ParseAsError::Parse`] when the text is refused, and
/// [`ParseAsError::Decode`] when it is JSON of another shape than `T`.
pub fn parse_as<T: DeserializeOwned>(bytes: &[u8], limits: &Limits) -> Result<T, ParseAsError> {
    let value = parse(bytes, limits)?;
    Ok(from_value(&value)?)
}

/// Converts a [`Value`] to a `serde_json::Value`, for handing it to another
/// library such as a JSON Schema validator.
///
/// The conversion is exact: integers stay integers and doubles stay the same
/// double. Object order is the order of `serde_json`'s own map.
///
/// # Errors
/// [`EncodeError::TooDeep`] for a value nested deeper than 126 levels. A
/// value that [`parse`] produced never is.
pub fn to_serde_json(value: &Value) -> Result<serde_json::Value, EncodeError> {
    to_json(value, 0)
}

/// Converts a `serde_json::Value` to a [`Value`], applying this crate's
/// rules for numbers.
///
/// # Errors
/// [`EncodeError::IntegerOutOfRange`] for an integer beyond 2^53 - 1 in
/// magnitude, for a double from 2^53 up to 10^21, and
/// [`EncodeError::TooDeep`] for nesting beyond 126 levels.
pub fn from_serde_json(value: &serde_json::Value) -> Result<Value, EncodeError> {
    from_json(value, 0)
}

/// 2^53: the first double that `parse` refuses as an integer (decision V9).
const TWO_POW_53: f64 = 9_007_199_254_740_992.0;
/// 10^21: from here on a double is written with an exponent, which `parse`
/// reads back.
const TEN_POW_21: f64 = 1e21;

fn enter(depth: usize) -> Result<usize, EncodeError> {
    match depth.checked_add(1) {
        Some(inner) if inner <= Limits::MAX_DEPTH => Ok(inner),
        Some(_) | None => Err(EncodeError::TooDeep {
            max: Limits::MAX_DEPTH,
        }),
    }
}

fn to_json(value: &Value, depth: usize) -> Result<serde_json::Value, EncodeError> {
    Ok(match value {
        Value::Null => serde_json::Value::Null,
        Value::Bool(b) => serde_json::Value::Bool(*b),
        Value::Number(number) => serde_json::Value::Number(match number.as_i64() {
            Some(n) => serde_json::Number::from(n),
            None => serde_json::Number::from_f64(number.as_f64()).ok_or(EncodeError::NotFinite)?,
        }),
        Value::String(text) => serde_json::Value::String(text.clone()),
        Value::Array(items) => {
            let inner = enter(depth)?;
            serde_json::Value::Array(
                items
                    .iter()
                    .map(|item| to_json(item, inner))
                    .collect::<Result<_, _>>()?,
            )
        }
        Value::Object(object) => {
            let inner = enter(depth)?;
            let mut map = serde_json::Map::new();
            for (name, member) in object {
                map.insert(name.to_owned(), to_json(member, inner)?);
            }
            serde_json::Value::Object(map)
        }
    })
}

fn from_json(value: &serde_json::Value, depth: usize) -> Result<Value, EncodeError> {
    Ok(match value {
        serde_json::Value::Null => Value::Null,
        serde_json::Value::Bool(b) => Value::Bool(*b),
        serde_json::Value::Number(number) => {
            // Without `arbitrary_precision` a `serde_json` number is exactly
            // one of these three.
            let result = if let Some(n) = number.as_i64() {
                Number::from_i64(n)
            } else if let Some(n) = number.as_u64() {
                Number::from_u64(n)
            } else if let Some(x) = number.as_f64() {
                // A double in this band is written as plain digits that name
                // an integer `parse` refuses, so the value would not read back.
                if x.abs() >= TWO_POW_53 && x.abs() < TEN_POW_21 {
                    return Err(EncodeError::IntegerOutOfRange);
                }
                Number::from_f64(x)
            } else {
                return Err(EncodeError::NotFinite);
            };
            Value::Number(result.map_err(|error| match error {
                crate::number::NumberError::NotFinite => EncodeError::NotFinite,
                crate::number::NumberError::OutOfSafeRange => EncodeError::IntegerOutOfRange,
            })?)
        }
        serde_json::Value::String(text) => Value::String(text.clone()),
        serde_json::Value::Array(items) => {
            let inner = enter(depth)?;
            Value::Array(
                items
                    .iter()
                    .map(|item| from_json(item, inner))
                    .collect::<Result<_, _>>()?,
            )
        }
        serde_json::Value::Object(map) => {
            let inner = enter(depth)?;
            let mut object = crate::object::Object::new();
            for (name, member) in map {
                // `serde_json`'s map has unique names, so `insert` cannot
                // fail. If it ever did, the document would be refused.
                object
                    .insert(name.as_str(), from_json(member, inner)?)
                    .map_err(|_| EncodeError::DuplicateKey)?;
            }
            Value::Object(object)
        }
    })
}

impl Serialize for Number {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.as_i64() {
            Some(n) => serializer.serialize_i64(n),
            None => serializer.serialize_f64(self.as_f64()),
        }
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{SerializeMap as _, SerializeSeq as _};
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(b) => serializer.serialize_bool(*b),
            Self::Number(number) => number.serialize(serializer),
            Self::String(text) => serializer.serialize_str(text),
            Self::Array(items) => {
                let mut seq = serializer.serialize_seq(Some(items.len()))?;
                for item in items {
                    seq.serialize_element(item)?;
                }
                seq.end()
            }
            Self::Object(object) => {
                let mut map = serializer.serialize_map(Some(object.len()))?;
                for (name, member) in object {
                    map.serialize_entry(name, member)?;
                }
                map.end()
            }
        }
    }
}

/// Reads a `Value` from any `serde` deserializer, with this crate's rules
/// for numbers (finite, integers within 2^53 - 1), names (unique) and
/// nesting (at most 126 levels).
///
/// This is how a typed struct holds a free-form `Value` field when it is read
/// through [`from_value`] or [`parse_as`]. It is not a way to read untrusted
/// text: a deserializer that has already turned a number into a double cannot
/// say how it was spelled, so `serde_json::from_str::<Value>` accepts
/// `100000000000000000001`, which [`parse`] refuses because the double it
/// reads as is `1e20`. Untrusted text goes through [`parse`].
impl<'de> Deserialize<'de> for Value {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let session = Session::new(Limits::MAX_DEPTH, usize::MAX, Source::Typed);
        ValueSeed::root(&session).deserialize(deserializer)
    }
}
