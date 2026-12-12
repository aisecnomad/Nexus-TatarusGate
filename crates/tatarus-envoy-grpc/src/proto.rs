//! The Envoy v3 messages Release 1a speaks, as `prost` types.
//!
//! These are the messages of `envoy.service.auth.v3` (`ext_authz`) and
//! `envoy.service.ext_proc.v3` (`ext_proc`), with the few well-known and
//! `envoy.config.core.v3` messages they carry. Only the fields this server
//! reads or writes are declared. A field that is not declared is skipped on
//! decode, which is how protobuf lets a newer Envoy add fields without
//! breaking an older server, and it is never written.
//!
//! # Where the field numbers come from
//!
//! They are not copied from memory. Each tag below was read out of the
//! generated Go code of `go-control-plane` `envoy` v1.40.0 (the Go module
//! the stock-Envoy rehearsal in `examples/envoy-baseline` pins by hash),
//! and the golden vectors in `tests/golden.rs` were produced by that
//! implementation's encoder, so the declarations here are checked against
//! code this crate shares nothing with. `interop/` drives a live server with
//! the same Go stack.
//!
//! # What does not print
//!
//! Anything that can carry a credential or a request body has a `Debug`
//! that shows its size and never its content: header values (the caller's
//! `Authorization`, the exchanged credential), bodies, and the string
//! values of a `Struct` (the claim that joins the two filters is one).
//! A `{:?}` in a log line or a failed assertion therefore cannot leak them.

use std::collections::BTreeMap;
use std::fmt;

use prost::{Enumeration, Message};

// ---- google.protobuf ------------------------------------------------------

/// `google.protobuf.Struct`.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
pub struct Struct {
    /// `map<string, Value> fields = 1`.
    #[prost(btree_map = "string, message", tag = "1")]
    pub fields: BTreeMap<String, Value>,
}

impl Struct {
    /// A struct with one string field.
    #[must_use]
    pub fn with_string(key: &str, value: &str) -> Self {
        let mut fields = BTreeMap::new();
        fields.insert(key.to_owned(), Value::string(value));
        Self { fields }
    }

    /// The string stored under `key`, when that field is a string.
    #[must_use]
    pub fn string(&self, key: &str) -> Option<&str> {
        match self.fields.get(key)?.kind.as_ref()? {
            value::Kind::StringValue(text) => Some(text),
            value::Kind::NullValue(_)
            | value::Kind::NumberValue(_)
            | value::Kind::BoolValue(_)
            | value::Kind::StructValue(_)
            | value::Kind::ListValue(_) => None,
        }
    }
}

impl fmt::Debug for Struct {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Struct")
            .field("fields", &self.fields.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// `google.protobuf.Value`.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
pub struct Value {
    /// The `oneof kind`.
    #[prost(oneof = "value::Kind", tags = "1, 2, 3, 4, 5, 6")]
    pub kind: Option<value::Kind>,
}

impl Value {
    /// A string value.
    #[must_use]
    pub fn string(text: &str) -> Self {
        Self {
            kind: Some(value::Kind::StringValue(text.to_owned())),
        }
    }
}

impl fmt::Debug for Value {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match &self.kind {
            None => "Value(unset)",
            Some(value::Kind::NullValue(_)) => "Value(null)",
            Some(value::Kind::NumberValue(_)) => "Value(number)",
            Some(value::Kind::StringValue(_)) => "Value(string, not shown)",
            Some(value::Kind::BoolValue(_)) => "Value(bool)",
            Some(value::Kind::StructValue(_)) => "Value(struct)",
            Some(value::Kind::ListValue(_)) => "Value(list)",
        })
    }
}

/// Types for [`Value`].
pub mod value {
    use prost::Oneof;

    /// The kinds of [`Value`](super::Value).
    #[derive(Clone, PartialEq, Oneof)]
    #[prost(skip_debug)]
    pub enum Kind {
        /// `NullValue null_value = 1`.
        #[prost(enumeration = "super::NullValue", tag = "1")]
        NullValue(i32),
        /// `double number_value = 2`.
        #[prost(double, tag = "2")]
        NumberValue(f64),
        /// `string string_value = 3`.
        #[prost(string, tag = "3")]
        StringValue(String),
        /// `bool bool_value = 4`.
        #[prost(bool, tag = "4")]
        BoolValue(bool),
        /// `Struct struct_value = 5`.
        #[prost(message, tag = "5")]
        StructValue(super::Struct),
        /// `ListValue list_value = 6`.
        #[prost(message, tag = "6")]
        ListValue(super::ListValue),
    }

    impl std::fmt::Debug for Kind {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("Kind(not shown)")
        }
    }
}

/// `google.protobuf.ListValue`.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
pub struct ListValue {
    /// `repeated Value values = 1`.
    #[prost(message, repeated, tag = "1")]
    pub values: Vec<Value>,
}

impl fmt::Debug for ListValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ListValue")
            .field("len", &self.values.len())
            .finish()
    }
}

/// `google.protobuf.NullValue`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum NullValue {
    /// `NULL_VALUE = 0`.
    NullValue = 0,
}

/// `google.rpc.Status`, as `CheckResponse.status` carries it.
#[derive(Clone, PartialEq, Message)]
pub struct RpcStatus {
    /// `int32 code = 1`: a gRPC status code, `0` for OK.
    #[prost(int32, tag = "1")]
    pub code: i32,
    /// `string message = 2`.
    #[prost(string, tag = "2")]
    pub message: String,
}

// ---- envoy.config.core.v3 and envoy.type.v3 -------------------------------

/// `envoy.config.core.v3.HeaderValue`.
///
/// `Debug` shows the name only: a value can be a credential.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct HeaderValue {
    /// `string key = 1`.
    #[prost(string, tag = "1")]
    pub key: String,
    /// `string value = 2`. Envoy reads this when `raw_value` is empty.
    #[prost(string, tag = "2")]
    pub value: String,
    /// `bytes raw_value = 3`. Envoy reads this in preference to `value`.
    #[prost(bytes = "vec", tag = "3")]
    pub raw_value: Vec<u8>,
}

impl HeaderValue {
    /// The value as text, whichever of the two fields Envoy filled in.
    /// `None` when it is not UTF-8.
    #[must_use]
    pub fn text(&self) -> Option<&str> {
        if self.raw_value.is_empty() {
            Some(&self.value)
        } else {
            std::str::from_utf8(&self.raw_value).ok()
        }
    }
}

impl fmt::Debug for HeaderValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HeaderValue")
            .field("key", &self.key)
            .field("value", &"<not shown>")
            .finish()
    }
}

/// `envoy.config.core.v3.HeaderMap`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeaderMap {
    /// `repeated HeaderValue headers = 1`, in the order received.
    #[prost(message, repeated, tag = "1")]
    pub headers: Vec<HeaderValue>,
}

/// `envoy.config.core.v3.HeaderValueOption.HeaderAppendAction`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum HeaderAppendAction {
    /// `APPEND_IF_EXISTS_OR_ADD = 0`.
    AppendIfExistsOrAdd = 0,
    /// `ADD_IF_ABSENT = 1`.
    AddIfAbsent = 1,
    /// `OVERWRITE_IF_EXISTS_OR_ADD = 2`.
    OverwriteIfExistsOrAdd = 2,
    /// `OVERWRITE_IF_EXISTS = 3`.
    OverwriteIfExists = 3,
}

/// `envoy.config.core.v3.HeaderValueOption`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeaderValueOption {
    /// `HeaderValue header = 1`.
    #[prost(message, optional, tag = "1")]
    pub header: Option<HeaderValue>,
    /// `HeaderAppendAction append_action = 3`.
    #[prost(enumeration = "HeaderAppendAction", tag = "3")]
    pub append_action: i32,
    /// `bool keep_empty_value = 4`.
    #[prost(bool, tag = "4")]
    pub keep_empty_value: bool,
}

/// `envoy.config.core.v3.Metadata`.
#[derive(Clone, PartialEq, Message)]
pub struct Metadata {
    /// `map<string, Struct> filter_metadata = 1`.
    #[prost(btree_map = "string, message", tag = "1")]
    pub filter_metadata: BTreeMap<String, Struct>,
}

impl Metadata {
    /// Metadata with one namespace that holds one string.
    #[must_use]
    pub fn with_string(namespace: &str, key: &str, value: &str) -> Self {
        let mut filter_metadata = BTreeMap::new();
        filter_metadata.insert(namespace.to_owned(), Struct::with_string(key, value));
        Self { filter_metadata }
    }

    /// The string at `namespace`/`key`, when there is one.
    #[must_use]
    pub fn string(&self, namespace: &str, key: &str) -> Option<&str> {
        self.filter_metadata.get(namespace)?.string(key)
    }
}

/// `envoy.type.v3.HttpStatus`.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct HttpStatus {
    /// `StatusCode code = 1`: the numeric HTTP status.
    #[prost(int32, tag = "1")]
    pub code: i32,
}

// ---- envoy.service.ext_proc.v3 --------------------------------------------

/// `envoy.extensions.filters.http.ext_proc.v3.ProcessingMode.BodySendMode`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum BodySendMode {
    /// `NONE = 0`.
    None = 0,
    /// `STREAMED = 1`.
    Streamed = 1,
    /// `BUFFERED = 2`.
    Buffered = 2,
    /// `BUFFERED_PARTIAL = 3`.
    BufferedPartial = 3,
    /// `FULL_DUPLEX_STREAMED = 4`.
    FullDuplexStreamed = 4,
    /// `GRPC = 5`.
    Grpc = 5,
}

/// `ProtocolConfiguration`: what Envoy says its filter is set to. It is in
/// the first message of a stream only.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct ProtocolConfiguration {
    /// `BodySendMode request_body_mode = 1`.
    #[prost(int32, tag = "1")]
    pub request_body_mode: i32,
    /// `BodySendMode response_body_mode = 2`.
    #[prost(int32, tag = "2")]
    pub response_body_mode: i32,
    /// `bool send_body_without_waiting_for_header_response = 3`.
    #[prost(bool, tag = "3")]
    pub send_body_without_waiting_for_header_response: bool,
}

/// `HttpHeaders`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HttpHeaders {
    /// `HeaderMap headers = 1`.
    #[prost(message, optional, tag = "1")]
    pub headers: Option<HeaderMap>,
    /// `bool end_of_stream = 3`.
    #[prost(bool, tag = "3")]
    pub end_of_stream: bool,
}

/// `HttpBody`. `Debug` shows the length only.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct HttpBody {
    /// `bytes body = 1`.
    #[prost(bytes = "vec", tag = "1")]
    pub body: Vec<u8>,
    /// `bool end_of_stream = 2`.
    #[prost(bool, tag = "2")]
    pub end_of_stream: bool,
    /// `bool end_of_stream_without_message = 3`.
    #[prost(bool, tag = "3")]
    pub end_of_stream_without_message: bool,
    /// `bool grpc_message_compressed = 4`.
    #[prost(bool, tag = "4")]
    pub grpc_message_compressed: bool,
}

impl fmt::Debug for HttpBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpBody")
            .field("body_len", &self.body.len())
            .field("end_of_stream", &self.end_of_stream)
            .finish()
    }
}

/// `HttpTrailers`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HttpTrailers {
    /// `HeaderMap trailers = 1`.
    #[prost(message, optional, tag = "1")]
    pub trailers: Option<HeaderMap>,
}

/// `ProcessingRequest`: one message from Envoy on an `ext_proc` stream.
#[derive(Clone, PartialEq, Message)]
pub struct ProcessingRequest {
    /// The `oneof request`.
    #[prost(oneof = "processing_request::Request", tags = "2, 3, 4, 5, 6, 7")]
    pub request: Option<processing_request::Request>,
    /// `Metadata metadata_context = 8`: dynamic metadata Envoy forwards, in
    /// the namespaces its `forwarding_namespaces` lists.
    #[prost(message, optional, tag = "8")]
    pub metadata_context: Option<Metadata>,
    /// `bool observability_mode = 10`.
    #[prost(bool, tag = "10")]
    pub observability_mode: bool,
    /// `ProtocolConfiguration protocol_config = 11`.
    #[prost(message, optional, tag = "11")]
    pub protocol_config: Option<ProtocolConfiguration>,
}

/// Types for [`ProcessingRequest`].
pub mod processing_request {
    use prost::Oneof;

    use super::{HttpBody, HttpHeaders, HttpTrailers};

    /// The part of the HTTP exchange a [`ProcessingRequest`](super::ProcessingRequest) carries.
    #[derive(Clone, PartialEq, Oneof)]
    pub enum Request {
        /// `HttpHeaders request_headers = 2`.
        #[prost(message, tag = "2")]
        RequestHeaders(HttpHeaders),
        /// `HttpHeaders response_headers = 3`.
        #[prost(message, tag = "3")]
        ResponseHeaders(HttpHeaders),
        /// `HttpBody request_body = 4`.
        #[prost(message, tag = "4")]
        RequestBody(HttpBody),
        /// `HttpBody response_body = 5`.
        #[prost(message, tag = "5")]
        ResponseBody(HttpBody),
        /// `HttpTrailers request_trailers = 6`.
        #[prost(message, tag = "6")]
        RequestTrailers(HttpTrailers),
        /// `HttpTrailers response_trailers = 7`.
        #[prost(message, tag = "7")]
        ResponseTrailers(HttpTrailers),
    }
}

/// `HeaderMutation`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeaderMutation {
    /// `repeated HeaderValueOption set_headers = 1`.
    #[prost(message, repeated, tag = "1")]
    pub set_headers: Vec<HeaderValueOption>,
    /// `repeated string remove_headers = 2`.
    #[prost(string, repeated, tag = "2")]
    pub remove_headers: Vec<String>,
}

/// `BodyMutation`. `Debug` shows the length only.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BodyMutation {
    /// The `oneof mutation`.
    #[prost(oneof = "body_mutation::Mutation", tags = "1, 2")]
    pub mutation: Option<body_mutation::Mutation>,
}

/// Types for [`BodyMutation`].
pub mod body_mutation {
    use prost::Oneof;

    /// What to do to the body.
    #[derive(Clone, PartialEq, Eq, Oneof)]
    #[prost(skip_debug)]
    pub enum Mutation {
        /// `bytes body = 1`: replace the body with these bytes.
        #[prost(bytes = "vec", tag = "1")]
        Body(Vec<u8>),
        /// `bool clear_body = 2`.
        #[prost(bool, tag = "2")]
        ClearBody(bool),
    }

    impl std::fmt::Debug for Mutation {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            match self {
                Self::Body(bytes) => write!(f, "Body({} bytes)", bytes.len()),
                Self::ClearBody(clear) => write!(f, "ClearBody({clear})"),
            }
        }
    }
}

/// `CommonResponse.ResponseStatus`.
///
/// This server only ever sends [`ResponseStatus::Continue`]. `CONTINUE_AND_REPLACE` tells
/// Envoy to send no further messages for the request or response, which would skip the
/// response half of the stream and with it gate 8.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Enumeration)]
#[repr(i32)]
pub enum ResponseStatus {
    /// `CONTINUE = 0`.
    Continue = 0,
    /// `CONTINUE_AND_REPLACE = 1`.
    ContinueAndReplace = 1,
}

/// `CommonResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CommonResponse {
    /// `ResponseStatus status = 1`.
    #[prost(enumeration = "ResponseStatus", tag = "1")]
    pub status: i32,
    /// `HeaderMutation header_mutation = 2`.
    #[prost(message, optional, tag = "2")]
    pub header_mutation: Option<HeaderMutation>,
    /// `BodyMutation body_mutation = 3`.
    #[prost(message, optional, tag = "3")]
    pub body_mutation: Option<BodyMutation>,
    /// `bool clear_route_cache = 5`.
    #[prost(bool, tag = "5")]
    pub clear_route_cache: bool,
}

/// `HeadersResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeadersResponse {
    /// `CommonResponse response = 1`.
    #[prost(message, optional, tag = "1")]
    pub response: Option<CommonResponse>,
}

/// `BodyResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BodyResponse {
    /// `CommonResponse response = 1`.
    #[prost(message, optional, tag = "1")]
    pub response: Option<CommonResponse>,
}

/// `TrailersResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct TrailersResponse {
    /// `HeaderMutation header_mutation = 1`.
    #[prost(message, optional, tag = "1")]
    pub header_mutation: Option<HeaderMutation>,
}

/// `ImmediateResponse`: ends the exchange with an answer of the server's
/// own. `Debug` shows the status and the length of the body.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct ImmediateResponse {
    /// `HttpStatus status = 1`.
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    /// `HeaderMutation headers = 2`.
    #[prost(message, optional, tag = "2")]
    pub headers: Option<HeaderMutation>,
    /// `bytes body = 3`.
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
    /// `string details = 5`: for Envoy's access log, not the caller.
    #[prost(string, tag = "5")]
    pub details: String,
}

impl fmt::Debug for ImmediateResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ImmediateResponse")
            .field("status", &self.status)
            .field("body_len", &self.body.len())
            .field("details", &self.details)
            .finish()
    }
}

/// `ProcessingResponse`: one message to Envoy on an `ext_proc` stream.
///
/// `dynamic_metadata`, `mode_override` and `override_message_timeout` are
/// not declared and so can never be sent: a server that could change the
/// processing mode of its own stream would be a way around the settings
/// `tatarus_envoy` audits (`MODE-084`).
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProcessingResponse {
    /// The `oneof response`.
    #[prost(oneof = "processing_response::Response", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub response: Option<processing_response::Response>,
}

/// Types for [`ProcessingResponse`].
pub mod processing_response {
    use prost::Oneof;

    use super::{BodyResponse, HeadersResponse, ImmediateResponse, TrailersResponse};

    /// The answer to the part Envoy sent.
    #[derive(Clone, PartialEq, Eq, Oneof)]
    pub enum Response {
        /// `HeadersResponse request_headers = 1`.
        #[prost(message, tag = "1")]
        RequestHeaders(HeadersResponse),
        /// `HeadersResponse response_headers = 2`.
        #[prost(message, tag = "2")]
        ResponseHeaders(HeadersResponse),
        /// `BodyResponse request_body = 3`.
        #[prost(message, tag = "3")]
        RequestBody(BodyResponse),
        /// `BodyResponse response_body = 4`.
        #[prost(message, tag = "4")]
        ResponseBody(BodyResponse),
        /// `TrailersResponse request_trailers = 5`.
        #[prost(message, tag = "5")]
        RequestTrailers(TrailersResponse),
        /// `TrailersResponse response_trailers = 6`.
        #[prost(message, tag = "6")]
        ResponseTrailers(TrailersResponse),
        /// `ImmediateResponse immediate_response = 7`.
        #[prost(message, tag = "7")]
        ImmediateResponse(ImmediateResponse),
    }
}

// ---- envoy.service.auth.v3 ------------------------------------------------

/// `AttributeContext.Peer`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Peer {
    /// `string principal = 4`: the peer certificate's URI SAN (for SPIFFE,
    /// the SPIFFE ID), else its subject.
    #[prost(string, tag = "4")]
    pub principal: String,
    /// `string certificate = 5`: the URL-encoded PEM of the peer's leaf
    /// certificate, present when the filter sets `include_peer_certificate`.
    #[prost(string, tag = "5")]
    pub certificate: String,
}

/// `AttributeContext.HttpRequest`. `Debug` hides every header value and the
/// body.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct HttpRequest {
    /// `string id = 1`: Envoy's `x-request-id`.
    #[prost(string, tag = "1")]
    pub id: String,
    /// `string method = 2`.
    #[prost(string, tag = "2")]
    pub method: String,
    /// `map<string, string> headers = 3`: lowercase names. Envoy joins the
    /// values of a repeated header with a comma.
    #[prost(btree_map = "string, string", tag = "3")]
    pub headers: BTreeMap<String, String>,
    /// `string path = 4`: the path with its query string.
    #[prost(string, tag = "4")]
    pub path: String,
    /// `string host = 5`.
    #[prost(string, tag = "5")]
    pub host: String,
    /// `string scheme = 6`.
    #[prost(string, tag = "6")]
    pub scheme: String,
    /// `int64 size = 9`.
    #[prost(int64, tag = "9")]
    pub size: i64,
    /// `string body = 11`.
    #[prost(string, tag = "11")]
    pub body: String,
    /// `bytes raw_body = 12`.
    #[prost(bytes = "vec", tag = "12")]
    pub raw_body: Vec<u8>,
    /// `HeaderMap header_map = 13`: every header, repeats kept apart, when
    /// the filter sets `encode_raw_headers`.
    #[prost(message, optional, tag = "13")]
    pub header_map: Option<HeaderMap>,
}

impl fmt::Debug for HttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpRequest")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("headers", &self.headers.keys().collect::<Vec<_>>())
            .field("path", &"<not shown>")
            .field("host", &self.host)
            .finish()
    }
}

/// `AttributeContext.Request`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct Request {
    /// `HttpRequest http = 2`.
    #[prost(message, optional, tag = "2")]
    pub http: Option<HttpRequest>,
}

/// `AttributeContext`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AttributeContext {
    /// `Peer source = 1`: the downstream client.
    #[prost(message, optional, tag = "1")]
    pub source: Option<Peer>,
    /// `Request request = 4`.
    #[prost(message, optional, tag = "4")]
    pub request: Option<Request>,
    /// `map<string, string> context_extensions = 10`: what the route's
    /// `check_settings` gives. It is the operator's configuration, not the
    /// caller's.
    #[prost(btree_map = "string, string", tag = "10")]
    pub context_extensions: BTreeMap<String, String>,
}

/// `CheckRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CheckRequest {
    /// `AttributeContext attributes = 1`.
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<AttributeContext>,
}

/// `DeniedHttpResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DeniedHttpResponse {
    /// `HttpStatus status = 1`.
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    /// `repeated HeaderValueOption headers = 2`.
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    /// `string body = 3`.
    #[prost(string, tag = "3")]
    pub body: String,
}

/// `OkHttpResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OkHttpResponse {
    /// `repeated HeaderValueOption headers = 2`: set on the request that
    /// goes upstream.
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    /// `repeated string headers_to_remove = 5`: removed from the request
    /// that goes upstream.
    #[prost(string, repeated, tag = "5")]
    pub headers_to_remove: Vec<String>,
}

/// `CheckResponse`.
#[derive(Clone, PartialEq, Message)]
pub struct CheckResponse {
    /// `google.rpc.Status status = 1`: `OK` admits the request; any other
    /// code refuses it.
    #[prost(message, optional, tag = "1")]
    pub status: Option<RpcStatus>,
    /// The `oneof http_response`.
    #[prost(oneof = "check_response::HttpResponse", tags = "2, 3")]
    pub http_response: Option<check_response::HttpResponse>,
    /// `Struct dynamic_metadata = 4`: what Envoy forwards to the filters
    /// after this one, in the namespace of this filter.
    #[prost(message, optional, tag = "4")]
    pub dynamic_metadata: Option<Struct>,
}

/// Types for [`CheckResponse`].
pub mod check_response {
    use prost::Oneof;

    use super::{DeniedHttpResponse, OkHttpResponse};

    /// The HTTP side of the answer.
    #[derive(Clone, PartialEq, Eq, Oneof)]
    pub enum HttpResponse {
        /// `DeniedHttpResponse denied_response = 2`.
        #[prost(message, tag = "2")]
        DeniedResponse(DeniedHttpResponse),
        /// `OkHttpResponse ok_response = 3`.
        #[prost(message, tag = "3")]
        OkResponse(OkHttpResponse),
    }
}
