//! JSON-RPC 2.0, read strictly.
//!
//! A gateway that reads a message differently from the server behind it can be
//! made to authorise one call and forward another. So the envelope is read
//! once, by `tatarus-canon` (which refuses duplicate members at every depth,
//! a byte order mark, trailing data, invalid UTF-8 and numbers a double cannot
//! hold), and then held to a short list of rules: one object per request, no
//! batches, `jsonrpc` is exactly "2.0", `id` is a string or a safe integer,
//! `method` is a string, `params` is an object, and no other top-level member
//! exists.

use tatarus_canon::{Limits, Object, Value, parse};

use crate::error::{Rejected, RequestError};
use crate::limits::MAX_REQUEST_ID_BYTES;
use crate::wire;

/// A JSON-RPC request identifier: a string or an integer in the safe range.
///
/// `null`, a number that is not an integer, a boolean and any other type are
/// not identifiers. A string `"1"` and the integer `1` are different
/// identifiers.
///
/// A number is read by its value, as `tatarus-canon` reads every number, so
/// `1.0`, `1e0` and `10E-1` are the integer 1 and `-0` is 0. The gateway
/// answers with the integer, in its canonical spelling, and not with what the
/// client wrote: a client that matches identifiers as text should write them
/// as integers or strings. Refusing the other spellings needs the text of the
/// number, which a parsed value does not keep (known limit M10).
///
/// The variants cannot be built outside this crate, because the limits above
/// are held by [`RequestId::number`] and [`RequestId::text`]. A value made
/// with the variant itself could be out of range, and would be written back
/// as `"id": null`.
///
/// ```compile_fail,E0603
/// let _ = tatarus_mcp::RequestId::Number(i64::MAX);
/// ```
///
/// ```
/// use tatarus_mcp::RequestId;
///
/// assert!(RequestId::number(i64::MAX).is_err());
/// assert!(RequestId::number(7).is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RequestId {
    /// An integer between -(2^53 - 1) and 2^53 - 1.
    #[non_exhaustive]
    Number(i64),
    /// A string of at most 256 bytes.
    #[non_exhaustive]
    Text(String),
}

/// Why a value is not a request identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RequestIdError {
    /// The value is `null`, a boolean, an array, an object or a number that
    /// is not an integer in the safe range. A number written with a fraction
    /// or an exponent that denotes such an integer is one, as `1.0` is 1.
    #[error("the id is not a string or an integer in the safe range")]
    NotAnId,
    /// The string is longer than the limit.
    #[error("the id is longer than {MAX_REQUEST_ID_BYTES} bytes")]
    TooLong,
}

impl RequestId {
    /// An integer identifier.
    ///
    /// # Errors
    /// [`RequestIdError::NotAnId`] when `n` is outside -(2^53 - 1) to 2^53 - 1.
    pub fn number(n: i64) -> Result<Self, RequestIdError> {
        if (tatarus_canon::Number::MIN_SAFE_INTEGER..=tatarus_canon::Number::MAX_SAFE_INTEGER)
            .contains(&n)
        {
            Ok(Self::Number(n))
        } else {
            Err(RequestIdError::NotAnId)
        }
    }

    /// A string identifier.
    ///
    /// # Errors
    /// [`RequestIdError::TooLong`] when the string is longer than 256 bytes.
    pub fn text(text: impl Into<String>) -> Result<Self, RequestIdError> {
        let text = text.into();
        if text.len() > MAX_REQUEST_ID_BYTES {
            Err(RequestIdError::TooLong)
        } else {
            Ok(Self::Text(text))
        }
    }

    /// Reads the `id` member of a message.
    ///
    /// # Errors
    /// [`RequestIdError`] for anything that is not an identifier.
    pub fn from_value(value: &Value) -> Result<Self, RequestIdError> {
        match value {
            Value::String(text) => Self::text(text.as_str()),
            Value::Number(number) => match number.as_i64() {
                Some(n) => Self::number(n),
                None => Err(RequestIdError::NotAnId),
            },
            Value::Null | Value::Bool(_) | Value::Array(_) | Value::Object(_) => {
                Err(RequestIdError::NotAnId)
            }
        }
    }

    /// The identifier as a JSON value.
    #[must_use]
    pub fn to_value(&self) -> Value {
        match self {
            Self::Number(n) => wire::int(*n),
            Self::Text(text) => Value::String(text.clone()),
        }
    }
}

/// One JSON-RPC message from a client, with the pieces separated.
#[derive(Debug)]
pub(crate) struct Envelope {
    pub(crate) id: Option<RequestId>,
    pub(crate) method: String,
    pub(crate) params: Option<Object>,
}

/// Reads a request body.
///
/// The body is parsed with the request limits of `tatarus-canon`
/// (1 MiB, 64 levels, 200,000 values). When the id can be read, it is kept in
/// the error so that a refusal can name it.
pub(crate) fn parse_envelope(body: &[u8]) -> Result<Envelope, Rejected> {
    let value = parse(body, &Limits::DEFAULT).map_err(|fault| {
        let error = match fault {
            tatarus_canon::ParseError::TooLarge { .. } => RequestError::TooLarge,
            tatarus_canon::ParseError::ByteOrderMark
            | tatarus_canon::ParseError::InvalidUtf8 { .. }
            | tatarus_canon::ParseError::TooDeep { .. }
            | tatarus_canon::ParseError::TooManyNodes { .. }
            | tatarus_canon::ParseError::DuplicateKey { .. }
            | tatarus_canon::ParseError::NumberOutOfRange { .. }
            | tatarus_canon::ParseError::Syntax { .. }
            | tatarus_canon::ParseError::TrailingData { .. } => RequestError::NotStrictJson,
        };
        Rejected::new(error, None)
    })?;
    let mut object = match value {
        Value::Object(object) => object,
        Value::Array(_) => return Err(Rejected::new(RequestError::Batch, None)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
            return Err(Rejected::new(RequestError::NotAnObject, None));
        }
    };

    let id = match object.get("id") {
        None => None,
        Some(value) => match RequestId::from_value(value) {
            Ok(id) => Some(id),
            Err(_) => return Err(Rejected::new(RequestError::BadId, None)),
        },
    };

    let mut has_response_member = false;
    for (name, _) in &object {
        match name {
            "jsonrpc" | "id" | "method" | "params" => {}
            "result" | "error" => has_response_member = true,
            _ => return Err(Rejected::new(RequestError::UnknownMember, id)),
        }
    }
    if has_response_member {
        // A message with a method and a result is neither a request nor a
        // response. Another parser might read it as either, so it is refused
        // as malformed. A message without a method is a response from the
        // client, which this gateway never asked for.
        let error = if object.contains_key("method") {
            RequestError::UnknownMember
        } else {
            RequestError::ClientResponse
        };
        return Err(Rejected::new(error, id));
    }

    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(Rejected::new(RequestError::JsonRpcVersion, id));
    }
    let method = match object.remove("method") {
        Some(Value::String(method)) => method,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        )
        | None => return Err(Rejected::new(RequestError::BadMethod, id)),
    };
    let params = match object.remove("params") {
        None => None,
        Some(Value::Object(params)) => Some(params),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(Rejected::new(RequestError::BadParams, id));
        }
    };
    Ok(Envelope { id, method, params })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn refused(body: &str) -> RequestError {
        *parse_envelope(body.as_bytes()).unwrap_err().error()
    }

    fn accepted(body: &str) -> Envelope {
        parse_envelope(body.as_bytes()).unwrap()
    }

    #[test]
    fn a_plain_request_is_read() {
        let envelope = accepted(r#"{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}"#);
        assert_eq!(envelope.id, Some(RequestId::Number(7)));
        assert_eq!(envelope.method, "tools/list");
        assert!(envelope.params.is_some());
    }

    #[test]
    fn a_batch_is_refused() {
        assert_eq!(
            refused(r#"[{"jsonrpc":"2.0","id":1,"method":"tools/list"}]"#),
            RequestError::Batch
        );
        assert_eq!(refused("[]"), RequestError::Batch);
    }

    #[test]
    fn a_body_that_is_not_an_object_is_refused() {
        for body in ["1", "\"x\"", "null", "true"] {
            assert_eq!(refused(body), RequestError::NotAnObject, "{body}");
        }
    }

    #[test]
    fn ids_must_be_strings_or_safe_integers() {
        for id in ["null", "1.5", "true", "[]", "{}", "1e300"] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":{id},"method":"tools/list"}}"#);
            assert_eq!(refused(&body), RequestError::BadId, "{id}");
        }
        // Outside the safe range the strict parser itself refuses the number.
        let body = r#"{"jsonrpc":"2.0","id":9007199254740993,"method":"tools/list"}"#;
        assert_eq!(refused(body), RequestError::NotStrictJson);
        let long = "a".repeat(MAX_REQUEST_ID_BYTES + 1);
        let body = format!(r#"{{"jsonrpc":"2.0","id":"{long}","method":"tools/list"}}"#);
        assert_eq!(refused(&body), RequestError::BadId);
        let edge = "a".repeat(MAX_REQUEST_ID_BYTES);
        let body = format!(r#"{{"jsonrpc":"2.0","id":"{edge}","method":"tools/list"}}"#);
        assert!(parse_envelope(body.as_bytes()).is_ok());
    }

    #[test]
    fn a_string_id_and_an_integer_id_are_different() {
        let text = accepted(r#"{"jsonrpc":"2.0","id":"1","method":"m"}"#).id;
        let number = accepted(r#"{"jsonrpc":"2.0","id":1,"method":"m"}"#).id;
        assert_ne!(text, number);
    }

    #[test]
    fn the_version_must_be_exactly_two_point_zero() {
        for version in ["\"1.0\"", "2", "2.0", "null", "\"2.0 \""] {
            let body = format!(r#"{{"jsonrpc":{version},"id":1,"method":"m"}}"#);
            assert_eq!(refused(&body), RequestError::JsonRpcVersion, "{version}");
        }
        assert_eq!(
            refused(r#"{"id":1,"method":"m"}"#),
            RequestError::JsonRpcVersion
        );
    }

    #[test]
    fn the_method_must_be_a_string() {
        for method in ["1", "null", "[]", "{}", "true"] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":{method}}}"#);
            assert_eq!(refused(&body), RequestError::BadMethod, "{method}");
        }
        assert_eq!(
            refused(r#"{"jsonrpc":"2.0","id":1}"#),
            RequestError::BadMethod
        );
    }

    #[test]
    fn params_must_be_an_object_when_present() {
        for params in ["null", "[]", "1", "\"x\"", "true"] {
            let body = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"m","params":{params}}}"#);
            assert_eq!(refused(&body), RequestError::BadParams, "{params}");
        }
    }

    #[test]
    fn an_unknown_top_level_member_is_refused() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"m","extra":1}"#;
        assert_eq!(refused(body), RequestError::UnknownMember);
    }

    #[test]
    fn duplicate_members_are_refused_at_every_depth() {
        let top = r#"{"jsonrpc":"2.0","id":1,"method":"a","method":"b"}"#;
        assert_eq!(refused(top), RequestError::NotStrictJson);
        let inner =
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","name":"b"}}"#;
        assert_eq!(refused(inner), RequestError::NotStrictJson);
        // A duplicate hidden behind an escape is still a duplicate: `\u006d` is `m`.
        let escaped = r#"{"jsonrpc":"2.0","id":1,"method":"a","\u006dethod":"b"}"#;
        assert_eq!(refused(escaped), RequestError::NotStrictJson);
        let escaped_inner = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"a","\u006eame":"b"}}"#;
        assert_eq!(refused(escaped_inner), RequestError::NotStrictJson);
    }

    #[test]
    fn a_body_over_the_limit_is_too_large() {
        let mut body = String::from(r#"{"jsonrpc":"2.0","id":1,"method":"m","params":{"x":""#);
        body.push_str(&"a".repeat(tatarus_core::limits::size::MCP_REQUEST_MAX));
        body.push_str(r#""}}"#);
        assert_eq!(refused(&body), RequestError::TooLarge);
    }

    #[test]
    fn a_client_response_is_not_a_request() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{}}"#;
        assert_eq!(refused(body), RequestError::ClientResponse);
        let body = r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x"}}"#;
        assert_eq!(refused(body), RequestError::ClientResponse);
    }

    #[test]
    fn a_message_that_is_both_a_request_and_a_response_is_malformed() {
        let body = r#"{"jsonrpc":"2.0","id":1,"method":"m","result":{}}"#;
        assert_eq!(refused(body), RequestError::UnknownMember);
    }

    #[test]
    fn the_id_is_kept_in_the_error_when_it_is_valid() {
        let rejected = parse_envelope(br#"{"jsonrpc":"2.0","id":"abc","method":5}"#).unwrap_err();
        assert_eq!(rejected.id(), Some(&RequestId::Text("abc".to_owned())));
        let rejected = parse_envelope(br#"{"jsonrpc":"2.0","id":null,"method":"m"}"#).unwrap_err();
        assert_eq!(rejected.id(), None);
    }

    #[test]
    fn ids_round_trip_through_json() {
        for id in [
            RequestId::Number(-5),
            RequestId::Number(0),
            RequestId::Text("x".to_owned()),
        ] {
            assert_eq!(RequestId::from_value(&id.to_value()), Ok(id));
        }
        assert_eq!(RequestId::number(1 << 53), Err(RequestIdError::NotAnId));
    }
}
