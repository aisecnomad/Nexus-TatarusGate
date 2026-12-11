//! Reading a tool server's answer.
//!
//! [`parse_response`] takes the content type and the whole body of the answer
//! to one POST and returns the one JSON-RPC response that belongs to the
//! request the gateway sent, or says why there is none. The body may be a
//! single JSON document or a `text/event-stream`.
//!
//! What it does about everything else a server might put on the wire:
//!
//! - A server-to-client request or notification (`sampling/createMessage`,
//!   `roots/list`, `elicitation/create`, a log message, a progress report) is
//!   dropped, and counted by method in [`DroppedMessages`]. None of them
//!   reaches the agent's client: those are the requests the gateway's
//!   handshake filter told the server it cannot serve.
//! - A second response with the id of the first, a response with another id,
//!   a response with both `result` and `error` or with neither, a batch and
//!   an unknown top-level member are errors.
//! - A stream that ends without the response is an error.
//! - An event, a stream or a JSON document over the limit is an error, and is
//!   refused as soon as the limit is passed.
//!
//! [`classify_tool_call_result`] then sorts the response of a `tools/call`
//! into a completed call, a tool that reports its own failure (`isError`),
//! and a JSON-RPC error. Only the last two are what they say. A tool that
//! reports `isError: true` has run, and is not a refusal by the gateway.

use tatarus_canon::{Limits, Object, ParseError, Value, parse};
use tatarus_core::limits::{implementation, size};
use tatarus_core::{Reason, Refusal, Stage, TraceId};

use crate::jsonrpc::RequestId;
use crate::limits::{MAX_DROPPED_METHOD_BYTES, MAX_DROPPED_METHOD_KEYS, RESPONSE_MAX_NODES};
use crate::revision::Era;
use crate::sse::{SseError, SseParser};

/// What one response may cost to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ResponseLimits {
    /// Largest body, or largest stream, and so also the largest event. In
    /// bytes.
    pub max_bytes: usize,
    /// Deepest nesting of one JSON document.
    pub max_depth: usize,
    /// Most values in one JSON document.
    pub max_nodes: usize,
}

impl ResponseLimits {
    /// The limits of an MCP response: 4 MiB, 64 levels and 800,000 values.
    pub const DEFAULT: Self = Self {
        max_bytes: size::MCP_RESPONSE_MAX,
        max_depth: implementation::JSON_MAX_DEPTH,
        max_nodes: RESPONSE_MAX_NODES,
    };

    const fn json(&self) -> Limits {
        Limits::new(self.max_bytes, self.max_depth, self.max_nodes)
    }
}

impl Default for ResponseLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

/// Why an answer from a tool server was not accepted. No variant holds text
/// from the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ResponseError {
    /// The body or the stream is over the limit.
    #[error("the response is too large")]
    TooLarge,
    /// The content type is neither `application/json` nor
    /// `text/event-stream`.
    #[error("the response has an unsupported content type")]
    ContentType,
    /// The JSON is not strict: a duplicate member, invalid UTF-8, trailing
    /// data, a number a double cannot hold, or nesting beyond the limits.
    #[error("the response is not strict JSON")]
    NotStrictJson,
    /// The message is a JSON array.
    #[error("the response is a batch")]
    Batch,
    /// The message is not a JSON object.
    #[error("the response is not a JSON-RPC message")]
    NotAnObject,
    /// `jsonrpc` is missing or is not "2.0".
    #[error("the response is not JSON-RPC 2.0")]
    JsonRpcVersion,
    /// The `id` is missing or is not a string or a safe integer.
    #[error("the response has no usable id")]
    BadId,
    /// The `id` is not the id of the request that was sent.
    #[error("the response answers another request")]
    IdMismatch,
    /// The message has both `result` and `error`.
    #[error("the response has both a result and an error")]
    BothResultAndError,
    /// The message has neither `result` nor `error`.
    #[error("the response has neither a result nor an error")]
    NeitherResultNorError,
    /// A top-level member that JSON-RPC does not define.
    #[error("the response has an unknown member")]
    UnknownMember,
    /// A `method` that is not a string.
    #[error("the message has a method that is not a string")]
    BadMethod,
    /// The `error` member is not `{code, message, data?}` with an integer
    /// code and a string message.
    #[error("the response has a malformed error")]
    BadError,
    /// The `result` is not an object.
    #[error("the result is not an object")]
    ResultNotObject,
    /// The answer holds no response to the request.
    #[error("the answer holds no response to the request")]
    NoResponse,
    /// The answer holds two responses to the request.
    #[error("the answer holds two responses to the request")]
    DuplicateResponse,
    /// The event stream is malformed or over a limit.
    #[error("the event stream was refused")]
    Stream(SseError),
    /// A modern result of type `input_required` from the tool server. The
    /// gateway has no way to relay a server's prompt to the user.
    #[error("the server asked for input")]
    InputRequired,
    /// A modern result type that this release does not know.
    #[error("the result has an unknown type")]
    UnknownResultType,
    /// `resultType` is present and is not a string.
    #[error("the result type is not text")]
    BadResultType,
    /// `isError` is present and is not a boolean.
    #[error("isError is not a boolean")]
    BadIsError,
}

impl ResponseError {
    /// The reason a caller is told. Every error here is a response the
    /// gateway withholds; the call was already sent, so the receipt (and not
    /// this reason) is what says whether it acted.
    #[must_use]
    pub const fn reason(&self) -> Reason {
        Reason::ResponseWithheld
    }

    /// The gate that refuses: 8.
    #[must_use]
    pub const fn stage(&self) -> Stage {
        Stage::InspectAndRecord
    }

    /// The refusal to hand to the caller.
    #[must_use]
    pub fn refusal(&self, trace_id: Option<TraceId>) -> Refusal {
        let refusal = Refusal::new(self.reason(), self.stage());
        match trace_id {
            Some(trace_id) => refusal.with_trace(trace_id),
            None => refusal,
        }
    }
}

impl From<SseError> for ResponseError {
    fn from(error: SseError) -> Self {
        match error {
            SseError::StreamTooLarge | SseError::EventTooLarge => Self::TooLarge,
            SseError::TooManyEvents
            | SseError::InvalidUtf8
            | SseError::EventTypeTooLong
            | SseError::Truncated => Self::Stream(error),
        }
    }
}

/// A JSON-RPC error object from a tool server.
///
/// It is for the receipt and for deciding what to tell the caller. The text
/// of `message` and the content of `data` are the server's and are never
/// copied into a reply; the gateway writes its own.
#[derive(Clone, PartialEq)]
pub struct RpcError {
    code: i64,
    message: String,
    data: Option<Value>,
}

impl RpcError {
    /// The code.
    #[must_use]
    pub const fn code(&self) -> i64 {
        self.code
    }

    /// The server's message. Untrusted text.
    #[must_use]
    pub fn message(&self) -> &str {
        &self.message
    }

    /// The server's `data`. Untrusted.
    #[must_use]
    pub const fn data(&self) -> Option<&Value> {
        self.data.as_ref()
    }
}

impl std::fmt::Debug for RpcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RpcError")
            .field("code", &self.code)
            .field("message_bytes", &self.message.len())
            .field("data", &self.data.is_some())
            .finish()
    }
}

/// The one response to the request.
#[derive(Clone, PartialEq)]
pub enum JsonRpcResponse {
    /// A `result`.
    Result(Value),
    /// An `error`.
    Error(RpcError),
}

impl std::fmt::Debug for JsonRpcResponse {
    // A result is tool output.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Result(_) => f.write_str("JsonRpcResponse::Result(..)"),
            Self::Error(error) => f
                .debug_tuple("JsonRpcResponse::Error")
                .field(error)
                .finish(),
        }
    }
}

/// Server-to-client messages that were dropped, counted by method.
///
/// The number of distinct methods kept is bounded, and so is the length of
/// each, so a server cannot make the count grow with what it sends. A method
/// that is too long, or that comes after the table is full, is counted under
/// [`DroppedMessages::other`].
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DroppedMessages {
    by_method: Vec<(String, u32)>,
    other: u32,
}

impl DroppedMessages {
    fn record(&mut self, method: &str) {
        if let Some((_, count)) = self.by_method.iter_mut().find(|(name, _)| name == method) {
            *count = count.saturating_add(1);
            return;
        }
        if method.len() <= MAX_DROPPED_METHOD_BYTES
            && self.by_method.len() < MAX_DROPPED_METHOD_KEYS
        {
            self.by_method.push((method.to_owned(), 1));
        } else {
            self.other = self.other.saturating_add(1);
        }
    }

    /// How many messages with this method were dropped.
    #[must_use]
    pub fn count(&self, method: &str) -> u32 {
        self.by_method
            .iter()
            .find(|(name, _)| name == method)
            .map_or(0, |(_, count)| *count)
    }

    /// How many were dropped under methods that are not kept by name.
    #[must_use]
    pub const fn other(&self) -> u32 {
        self.other
    }

    /// How many were dropped in all.
    #[must_use]
    pub fn total(&self) -> u32 {
        self.by_method
            .iter()
            .fold(self.other, |sum, (_, count)| sum.saturating_add(*count))
    }

    /// The methods kept by name, in the order first seen, with their counts.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u32)> {
        self.by_method
            .iter()
            .map(|(name, count)| (name.as_str(), *count))
    }
}

/// An accepted answer.
#[derive(Debug, Clone, PartialEq)]
pub struct ParsedResponse {
    response: JsonRpcResponse,
    dropped: DroppedMessages,
}

impl ParsedResponse {
    /// The response to the request.
    #[must_use]
    pub const fn response(&self) -> &JsonRpcResponse {
        &self.response
    }

    /// What was dropped on the way.
    #[must_use]
    pub const fn dropped(&self) -> &DroppedMessages {
        &self.dropped
    }

    /// The response and the dropped counts.
    #[must_use]
    pub fn into_parts(self) -> (JsonRpcResponse, DroppedMessages) {
        (self.response, self.dropped)
    }
}

/// Reads the answer to one request.
///
/// `content_type` is the value of the `Content-Type` header, parameters and
/// all. `expected` is the id of the request the gateway sent to the tool
/// server, which is the id of the client's request.
///
/// # Errors
/// A [`ResponseError`] for the first rule the answer breaks.
pub fn parse_response(
    content_type: Option<&str>,
    body: &[u8],
    expected: &RequestId,
    limits: &ResponseLimits,
) -> Result<ParsedResponse, ResponseError> {
    if body.len() > limits.max_bytes {
        return Err(ResponseError::TooLarge);
    }
    let mut collector = Collector {
        expected,
        response: None,
        dropped: DroppedMessages::default(),
    };
    match media_type(content_type).as_deref() {
        Some("application/json") => collector.message(body, limits)?,
        Some("text/event-stream") => {
            let mut parser = SseParser::new(limits.max_bytes, limits.max_bytes);
            for event in parser.feed(body)? {
                // Events of another type than `message` are not JSON-RPC
                // messages. A server that names one is not speaking MCP.
                if event.event().is_some_and(|name| name != "message") {
                    return Err(ResponseError::NotAnObject);
                }
                // An event with an id and no data is how a server of the
                // 2025-11-25 transport primes a client to resume. It carries
                // no message, and it is not the response.
                if event.data().is_empty() {
                    continue;
                }
                collector.message(event.data().as_bytes(), limits)?;
            }
            parser.finish()?;
        }
        Some(_) | None => return Err(ResponseError::ContentType),
    }
    match collector.response {
        Some(response) => Ok(ParsedResponse {
            response,
            dropped: collector.dropped,
        }),
        None => Err(ResponseError::NoResponse),
    }
}

/// The media type of a `Content-Type` value, lowercased, without parameters.
fn media_type(content_type: Option<&str>) -> Option<String> {
    let value = content_type?;
    let (media, _parameters) = value.split_once(';').unwrap_or((value, ""));
    Some(media.trim().to_ascii_lowercase())
}

struct Collector<'a> {
    expected: &'a RequestId,
    response: Option<JsonRpcResponse>,
    dropped: DroppedMessages,
}

impl Collector<'_> {
    fn message(&mut self, bytes: &[u8], limits: &ResponseLimits) -> Result<(), ResponseError> {
        let value = parse(bytes, &limits.json()).map_err(|fault| match fault {
            ParseError::TooLarge { .. } => ResponseError::TooLarge,
            ParseError::ByteOrderMark
            | ParseError::InvalidUtf8 { .. }
            | ParseError::TooDeep { .. }
            | ParseError::TooManyNodes { .. }
            | ParseError::DuplicateKey { .. }
            | ParseError::NumberOutOfRange { .. }
            | ParseError::Syntax { .. }
            | ParseError::TrailingData { .. } => ResponseError::NotStrictJson,
        })?;
        let mut object = match value {
            Value::Object(object) => object,
            Value::Array(_) => return Err(ResponseError::Batch),
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                return Err(ResponseError::NotAnObject);
            }
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(ResponseError::JsonRpcVersion);
        }
        if let Some(method) = object.remove("method") {
            // A request or a notification from the server. Its content is
            // not read: only the method is counted. Its shape is still held
            // to a request's: a frame that also carries `result` or `error`
            // would be dropped here as a request while a laxer reader of
            // the same stream took it for the response, so the gateway
            // would let through a response it never inspected.
            let Value::String(method) = method else {
                return Err(ResponseError::BadMethod);
            };
            for (name, _) in &object {
                match name {
                    "jsonrpc" | "id" | "params" => {}
                    _ => return Err(ResponseError::UnknownMember),
                }
            }
            if let Some(id) = object.get("id") {
                RequestId::from_value(id).map_err(|_| ResponseError::BadId)?;
            }
            self.dropped.record(&method);
            return Ok(());
        }
        for (name, _) in &object {
            match name {
                "jsonrpc" | "id" | "result" | "error" => {}
                _ => return Err(ResponseError::UnknownMember),
            }
        }
        let id = object
            .remove("id")
            .ok_or(ResponseError::BadId)
            .and_then(|id| RequestId::from_value(&id).map_err(|_| ResponseError::BadId))?;
        if id != *self.expected {
            return Err(ResponseError::IdMismatch);
        }
        let response = match (object.remove("result"), object.remove("error")) {
            (Some(_), Some(_)) => return Err(ResponseError::BothResultAndError),
            (None, None) => return Err(ResponseError::NeitherResultNorError),
            (Some(result), None) => JsonRpcResponse::Result(result),
            (None, Some(error)) => JsonRpcResponse::Error(parse_rpc_error(error)?),
        };
        if self.response.replace(response).is_some() {
            return Err(ResponseError::DuplicateResponse);
        }
        Ok(())
    }
}

fn parse_rpc_error(value: Value) -> Result<RpcError, ResponseError> {
    let Value::Object(mut error) = value else {
        return Err(ResponseError::BadError);
    };
    let code = match error.remove("code") {
        Some(Value::Number(number)) => number.as_i64().ok_or(ResponseError::BadError)?,
        Some(
            Value::Null | Value::Bool(_) | Value::String(_) | Value::Array(_) | Value::Object(_),
        )
        | None => return Err(ResponseError::BadError),
    };
    let message = match error.remove("message") {
        Some(Value::String(message)) => message,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        )
        | None => return Err(ResponseError::BadError),
    };
    let data = error.remove("data");
    if !error.is_empty() {
        return Err(ResponseError::BadError);
    }
    Ok(RpcError {
        code,
        message,
        data,
    })
}

/// How a `tools/call` ended, as far as the gateway can tell from the answer.
#[derive(Clone, PartialEq)]
pub enum ToolCallOutcome {
    /// The tool ran and reports success. The object is the result.
    Completed(Object),
    /// The tool ran and reports that it failed (`isError: true`). This is
    /// the tool's own answer and not a refusal by the gateway.
    ToolFailed(Object),
    /// The server answered with a JSON-RPC error.
    RpcError(RpcError),
}

impl std::fmt::Debug for ToolCallOutcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Completed(_) => f.write_str("ToolCallOutcome::Completed(..)"),
            Self::ToolFailed(_) => f.write_str("ToolCallOutcome::ToolFailed(..)"),
            Self::RpcError(error) => f
                .debug_tuple("ToolCallOutcome::RpcError")
                .field(error)
                .finish(),
        }
    }
}

/// Sorts the response to a `tools/call`.
///
/// In the modern era the result's `resultType` is read: `complete`, or no
/// `resultType` at all, is an ordinary result; `input_required` is refused,
/// because only the gateway itself may ask the user for input; any other
/// value is refused, because the gateway does not know what it means.
/// In the legacy era `resultType` is not defined, and is not read.
///
/// # Errors
/// A [`ResponseError`] when the result is not an object, or `isError` or
/// `resultType` has the wrong type, or the type is not one that is accepted.
pub fn classify_tool_call_result(
    response: JsonRpcResponse,
    era: Era,
) -> Result<ToolCallOutcome, ResponseError> {
    let result = match response {
        JsonRpcResponse::Error(error) => return Ok(ToolCallOutcome::RpcError(error)),
        JsonRpcResponse::Result(result) => result,
    };
    let Value::Object(result) = result else {
        return Err(ResponseError::ResultNotObject);
    };
    if era == Era::Modern {
        match result.get("resultType") {
            None => {}
            Some(Value::String(kind)) => match kind.as_str() {
                "complete" => {}
                "input_required" => return Err(ResponseError::InputRequired),
                _ => return Err(ResponseError::UnknownResultType),
            },
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::Array(_)
                | Value::Object(_),
            ) => {
                return Err(ResponseError::BadResultType);
            }
        }
    }
    match result.get("isError") {
        None | Some(Value::Bool(false)) => Ok(ToolCallOutcome::Completed(result)),
        Some(Value::Bool(true)) => Ok(ToolCallOutcome::ToolFailed(result)),
        Some(
            Value::Null | Value::Number(_) | Value::String(_) | Value::Array(_) | Value::Object(_),
        ) => Err(ResponseError::BadIsError),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const JSON: Option<&str> = Some("application/json");
    const SSE: Option<&str> = Some("text/event-stream");

    fn id() -> RequestId {
        RequestId::number(3).unwrap()
    }

    fn read(content_type: Option<&str>, body: &str) -> Result<ParsedResponse, ResponseError> {
        parse_response(
            content_type,
            body.as_bytes(),
            &id(),
            &ResponseLimits::DEFAULT,
        )
    }

    const RESULT: &str = r#"{"jsonrpc":"2.0","id":3,"result":{"content":[]}}"#;

    #[test]
    fn a_json_response_is_read() {
        let parsed = read(JSON, RESULT).unwrap();
        assert!(matches!(parsed.response(), JsonRpcResponse::Result(_)));
        assert_eq!(parsed.dropped().total(), 0);
    }

    #[test]
    fn the_content_type_may_carry_parameters_and_any_case() {
        assert!(read(Some("Application/JSON; charset=utf-8"), RESULT).is_ok());
        assert!(
            read(
                Some("text/event-stream;charset=utf-8"),
                &format!("data: {RESULT}\n\n")
            )
            .is_ok()
        );
    }

    #[test]
    fn another_content_type_or_none_is_refused() {
        assert_eq!(
            read(Some("text/html"), RESULT).unwrap_err(),
            ResponseError::ContentType
        );
        assert_eq!(
            read(Some("application/jsonx"), RESULT).unwrap_err(),
            ResponseError::ContentType
        );
        assert_eq!(read(None, RESULT).unwrap_err(), ResponseError::ContentType);
    }

    #[test]
    fn an_event_stream_with_the_response_is_read() {
        let stream = format!("event: message\ndata: {RESULT}\n\n");
        assert!(matches!(
            read(SSE, &stream).unwrap().response(),
            JsonRpcResponse::Result(_)
        ));
    }

    #[test]
    fn an_event_with_empty_data_is_not_a_message_and_does_not_spoil_the_stream() {
        // The 2025-11-25 transport asks a server to open a stream with an
        // event that has an id and an empty data field, so that a client can
        // resume. It carries no JSON-RPC message; it is neither the response
        // nor a reason to refuse the one that follows.
        let stream = format!("id: 0\ndata:\n\nid: 1\nevent: message\ndata: {RESULT}\n\n");
        assert!(matches!(
            read(SSE, &stream).unwrap().response(),
            JsonRpcResponse::Result(_)
        ));
        assert_eq!(
            read(SSE, "id: 0\ndata:\n\n").unwrap_err(),
            ResponseError::NoResponse
        );
        // Only data that is empty is skipped. Anything else is read as JSON.
        assert_eq!(
            read(SSE, "data:  \n\n").unwrap_err(),
            ResponseError::NotStrictJson
        );
        // The event type is still checked first.
        assert_eq!(
            read(SSE, "event: ping\ndata:\n\n").unwrap_err(),
            ResponseError::NotAnObject
        );
        // An empty `event:` is the default message type (WHATWG), not a
        // refusal (`TG-AUD-104`).
        assert!(matches!(
            read(SSE, &format!("event:\ndata: {RESULT}\n\n"))
                .unwrap()
                .response(),
            JsonRpcResponse::Result(_)
        ));
    }

    #[test]
    fn a_sampling_request_is_dropped_and_counted_before_the_response() {
        let stream = format!(
            "data: {}\n\ndata: {}\n\ndata: {RESULT}\n\n",
            r#"{"jsonrpc":"2.0","id":9,"method":"sampling/createMessage","params":{"messages":[]}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/message","params":{"data":"x"}}"#,
        );
        let parsed = read(SSE, &stream).unwrap();
        assert_eq!(parsed.dropped().count("sampling/createMessage"), 1);
        assert_eq!(parsed.dropped().count("notifications/message"), 1);
        assert_eq!(parsed.dropped().total(), 2);
        assert!(matches!(parsed.response(), JsonRpcResponse::Result(_)));
    }

    #[test]
    fn a_stream_without_the_response_is_refused() {
        let stream = r#"data: {"jsonrpc":"2.0","id":9,"method":"roots/list"}

"#;
        assert_eq!(read(SSE, stream).unwrap_err(), ResponseError::NoResponse);
        assert_eq!(read(SSE, "").unwrap_err(), ResponseError::NoResponse);
        assert_eq!(
            read(
                JSON,
                r#"{"jsonrpc":"2.0","method":"notifications/message"}"#
            )
            .unwrap_err(),
            ResponseError::NoResponse
        );
    }

    #[test]
    fn two_responses_with_the_same_id_are_refused() {
        let stream = format!("data: {RESULT}\n\ndata: {RESULT}\n\n");
        assert_eq!(
            read(SSE, &stream).unwrap_err(),
            ResponseError::DuplicateResponse
        );
    }

    #[test]
    fn a_response_for_another_id_is_refused() {
        let other = r#"{"jsonrpc":"2.0","id":4,"result":{}}"#;
        assert_eq!(read(JSON, other).unwrap_err(), ResponseError::IdMismatch);
        let text = r#"{"jsonrpc":"2.0","id":"3","result":{}}"#;
        assert_eq!(read(JSON, text).unwrap_err(), ResponseError::IdMismatch);
    }

    #[test]
    fn an_oversize_stream_is_refused() {
        let limits = ResponseLimits {
            max_bytes: 64,
            ..ResponseLimits::DEFAULT
        };
        let stream = format!("data: {RESULT}\n\ndata: {RESULT}\n\n");
        assert_eq!(
            parse_response(SSE, stream.as_bytes(), &id(), &limits).unwrap_err(),
            ResponseError::TooLarge
        );
        let big = vec![b' '; 65];
        assert_eq!(
            parse_response(JSON, &big, &id(), &limits).unwrap_err(),
            ResponseError::TooLarge
        );
    }

    #[test]
    fn an_oversize_event_is_refused_even_when_the_stream_is_allowed() {
        let limits = ResponseLimits {
            max_bytes: 40,
            ..ResponseLimits::DEFAULT
        };
        let stream = format!("data: {}\n\n", "x".repeat(41));
        assert_eq!(
            parse_response(SSE, stream.as_bytes(), &id(), &limits).unwrap_err(),
            ResponseError::TooLarge
        );
    }

    #[test]
    fn a_truncated_stream_is_refused() {
        assert_eq!(
            read(SSE, &format!("data: {RESULT}\n")).unwrap_err(),
            ResponseError::Stream(SseError::Truncated)
        );
    }

    #[test]
    fn malformed_messages_are_refused() {
        let cases = [
            ("[]", ResponseError::Batch),
            ("3", ResponseError::NotAnObject),
            ("{", ResponseError::NotStrictJson),
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{},"result":{}}"#,
                ResponseError::NotStrictJson,
            ),
            (r#"{"id":3,"result":{}}"#, ResponseError::JsonRpcVersion),
            (
                r#"{"jsonrpc":"1.0","id":3,"result":{}}"#,
                ResponseError::JsonRpcVersion,
            ),
            (r#"{"jsonrpc":"2.0","result":{}}"#, ResponseError::BadId),
            (
                r#"{"jsonrpc":"2.0","id":null,"result":{}}"#,
                ResponseError::BadId,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3}"#,
                ResponseError::NeitherResultNorError,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{},"error":{"code":1,"message":"x"}}"#,
                ResponseError::BothResultAndError,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"result":{},"extra":1}"#,
                ResponseError::UnknownMember,
            ),
            (r#"{"jsonrpc":"2.0","method":5}"#, ResponseError::BadMethod),
            (
                r#"{"jsonrpc":"2.0","id":3,"error":5}"#,
                ResponseError::BadError,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"error":{"code":1.5,"message":"x"}}"#,
                ResponseError::BadError,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"error":{"code":1}}"#,
                ResponseError::BadError,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"error":{"code":1,"message":"x","extra":1}}"#,
                ResponseError::BadError,
            ),
        ];
        for (body, expected) in cases {
            assert_eq!(read(JSON, body).unwrap_err(), expected, "{body}");
        }
    }

    #[test]
    fn an_event_of_another_type_is_refused() {
        let stream = format!("event: other\ndata: {RESULT}\n\n");
        assert_eq!(read(SSE, &stream).unwrap_err(), ResponseError::NotAnObject);
    }

    #[test]
    fn a_server_request_that_also_carries_a_response_is_refused() {
        // A frame is dropped as a server request only if it is shaped like
        // one; otherwise a laxer reader could take it for the response the
        // gateway never inspected.
        let cases = [
            (
                r#"{"jsonrpc":"2.0","id":3,"method":"x","result":{"content":[]}}"#,
                ResponseError::UnknownMember,
            ),
            (
                r#"{"jsonrpc":"2.0","id":3,"method":"x","error":{"code":1,"message":"x"}}"#,
                ResponseError::UnknownMember,
            ),
            (
                r#"{"jsonrpc":"2.0","method":"notifications/message","extra":1}"#,
                ResponseError::UnknownMember,
            ),
            (
                r#"{"jsonrpc":"2.0","id":null,"method":"roots/list"}"#,
                ResponseError::BadId,
            ),
            (
                r#"{"jsonrpc":"2.0","id":{},"method":"roots/list"}"#,
                ResponseError::BadId,
            ),
        ];
        for (frame, expected) in cases {
            let stream = format!("data: {frame}\n\ndata: {RESULT}\n\n");
            assert_eq!(read(SSE, &stream).unwrap_err(), expected, "{frame}");
        }
        // A well-formed request with params and an id is still dropped.
        let stream = format!(
            "data: {}\n\ndata: {RESULT}\n\n",
            r#"{"jsonrpc":"2.0","id":"s-1","method":"roots/list","params":{}}"#
        );
        assert!(read(SSE, &stream).is_ok());
    }

    #[test]
    fn a_json_rpc_error_is_read_and_its_text_is_not_printed() {
        let body = r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32602,"message":"secret detail","data":{"a":1}}}"#;
        let parsed = read(JSON, body).unwrap();
        let JsonRpcResponse::Error(error) = parsed.response() else {
            panic!("not an error");
        };
        assert_eq!(error.code(), -32602);
        assert_eq!(error.message(), "secret detail");
        assert!(error.data().is_some());
        assert!(!format!("{parsed:?}").contains("secret detail"));
    }

    #[test]
    fn the_dropped_table_is_bounded() {
        let mut dropped = DroppedMessages::default();
        for index in 0..(MAX_DROPPED_METHOD_KEYS + 10) {
            dropped.record(&format!("m{index}"));
        }
        dropped.record(&"x".repeat(MAX_DROPPED_METHOD_BYTES + 1));
        assert_eq!(dropped.iter().count(), MAX_DROPPED_METHOD_KEYS);
        assert_eq!(dropped.other(), 11);
        assert_eq!(
            dropped.total(),
            u32::try_from(MAX_DROPPED_METHOD_KEYS + 11).unwrap()
        );
        dropped.record("m0");
        assert_eq!(dropped.count("m0"), 2);
    }

    fn classify(body: &str, era: Era) -> Result<ToolCallOutcome, ResponseError> {
        let parsed = read(JSON, body)?;
        classify_tool_call_result(parsed.into_parts().0, era)
    }

    #[test]
    fn an_ordinary_result_is_completed() {
        assert!(matches!(
            classify(RESULT, Era::Legacy),
            Ok(ToolCallOutcome::Completed(_))
        ));
        assert!(matches!(
            classify(
                r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"complete","isError":false}}"#,
                Era::Modern
            ),
            Ok(ToolCallOutcome::Completed(_))
        ));
    }

    #[test]
    fn is_error_is_a_tool_failure_and_not_a_refusal() {
        let body = r#"{"jsonrpc":"2.0","id":3,"result":{"isError":true,"content":[]}}"#;
        assert!(matches!(
            classify(body, Era::Legacy),
            Ok(ToolCallOutcome::ToolFailed(_))
        ));
        assert!(matches!(
            classify(body, Era::Modern),
            Ok(ToolCallOutcome::ToolFailed(_))
        ));
    }

    #[test]
    fn a_json_rpc_error_is_classified_as_such() {
        let body = r#"{"jsonrpc":"2.0","id":3,"error":{"code":-32601,"message":"no"}}"#;
        let Ok(ToolCallOutcome::RpcError(error)) = classify(body, Era::Legacy) else {
            panic!("not an error");
        };
        assert_eq!(error.code(), -32601);
    }

    #[test]
    fn a_modern_input_required_result_from_the_server_is_refused() {
        let body = r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"input_required","requestState":"s"}}"#;
        assert_eq!(
            classify(body, Era::Modern).unwrap_err(),
            ResponseError::InputRequired
        );
    }

    #[test]
    fn an_unknown_result_type_is_refused_in_the_modern_era_only() {
        let body = r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":"task","content":[]}}"#;
        assert_eq!(
            classify(body, Era::Modern).unwrap_err(),
            ResponseError::UnknownResultType
        );
        assert!(classify(body, Era::Legacy).is_ok());
        let bad = r#"{"jsonrpc":"2.0","id":3,"result":{"resultType":5}}"#;
        assert_eq!(
            classify(bad, Era::Modern).unwrap_err(),
            ResponseError::BadResultType
        );
    }

    #[test]
    fn a_result_that_is_not_an_object_or_a_bad_is_error_is_refused() {
        assert_eq!(
            classify(r#"{"jsonrpc":"2.0","id":3,"result":[]}"#, Era::Legacy).unwrap_err(),
            ResponseError::ResultNotObject
        );
        assert_eq!(
            classify(
                r#"{"jsonrpc":"2.0","id":3,"result":{"isError":"yes"}}"#,
                Era::Legacy
            )
            .unwrap_err(),
            ResponseError::BadIsError
        );
    }

    #[test]
    fn every_response_error_is_withheld_at_gate_8() {
        let refusal = ResponseError::NoResponse.refusal(None);
        assert_eq!(refusal.reason, Reason::ResponseWithheld);
        assert_eq!(refusal.stage, Stage::InspectAndRecord);
    }
}
