//! Small helpers for building and strictly reading canonical JSON objects.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use tatarus_canon::{Number, Object, Value};

use crate::RevocationError;

pub(crate) fn num(n: u64) -> Result<Value, RevocationError> {
    let i = i64::try_from(n).map_err(|_| RevocationError::Invalid("number out of range"))?;
    Number::from_i64(i)
        .map(Value::Number)
        .map_err(|_| RevocationError::Invalid("number out of range"))
}

pub(crate) fn opt_num(n: Option<u64>) -> Result<Value, RevocationError> {
    n.map_or(Ok(Value::Null), num)
}

pub(crate) fn opt_str(s: Option<&str>) -> Value {
    s.map_or(Value::Null, Value::from)
}

pub(crate) fn object<const N: usize>(pairs: [(&str, Value); N]) -> Result<Object, RevocationError> {
    Object::from_pairs(pairs).map_err(|_| RevocationError::Malformed("duplicate field"))
}

/// Refuses an object whose member names are not exactly `fields`. Unknown
/// fields are refused rather than ignored: a signer and a verifier must never
/// disagree about what a signed document says.
pub(crate) fn exact_fields<'a>(
    value: &'a Value,
    fields: &[&str],
) -> Result<&'a Object, RevocationError> {
    let object = value
        .as_object()
        .ok_or(RevocationError::Malformed("expected an object"))?;
    if object.len() != fields.len() || !fields.iter().all(|f| object.contains_key(f)) {
        return Err(RevocationError::Malformed("unexpected field set"));
    }
    Ok(object)
}

pub(crate) fn get<'a>(object: &'a Object, key: &str) -> Result<&'a Value, RevocationError> {
    object
        .get(key)
        .ok_or(RevocationError::Malformed("missing field"))
}

pub(crate) fn get_str<'a>(object: &'a Object, key: &str) -> Result<&'a str, RevocationError> {
    get(object, key)?
        .as_str()
        .ok_or(RevocationError::Malformed("expected a string"))
}

pub(crate) fn get_opt_str(object: &Object, key: &str) -> Result<Option<String>, RevocationError> {
    let v = get(object, key)?;
    if v.is_null() {
        return Ok(None);
    }
    v.as_str()
        .map(|s| Some(s.to_owned()))
        .ok_or(RevocationError::Malformed("expected a string or null"))
}

pub(crate) fn get_u64(object: &Object, key: &str) -> Result<u64, RevocationError> {
    as_u64(get(object, key)?)
}

pub(crate) fn get_opt_u64(object: &Object, key: &str) -> Result<Option<u64>, RevocationError> {
    let v = get(object, key)?;
    if v.is_null() {
        return Ok(None);
    }
    as_u64(v).map(Some)
}

pub(crate) fn as_u64(v: &Value) -> Result<u64, RevocationError> {
    v.as_number()
        .and_then(Number::as_i64)
        .and_then(|i| u64::try_from(i).ok())
        .ok_or(RevocationError::Malformed(
            "expected a non-negative integer",
        ))
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn unb64_64(text: &str) -> Result<[u8; 64], RevocationError> {
    let bytes = URL_SAFE_NO_PAD
        .decode(text)
        .map_err(|_| RevocationError::Malformed("bad base64url"))?;
    bytes
        .try_into()
        .map_err(|_| RevocationError::Malformed("signature must be 64 bytes"))
}
