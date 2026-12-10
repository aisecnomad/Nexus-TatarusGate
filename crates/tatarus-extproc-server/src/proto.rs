//! The Envoy wire messages this server reads and writes, by hand.
//!
//! The messages are the `v3` definitions of Envoy's external authorization
//! and external processing services, written out with their field numbers
//! rather than generated from the `.proto` files: generation would add a
//! build-time dependency on `protoc` and on the Envoy API tree for a few
//! dozen fields that have not changed since the services were declared
//! stable. Only the fields this server reads or writes are declared; a
//! field the message carries and this module does not name is skipped on
//! decode, as the protobuf wire format requires, and never written.
//!
//! Enumerations are carried as the integers they are on the wire, with the
//! values this server uses as constants, so a value Envoy adds later is
//! read as itself and not as a decode failure.
//!
//! Field numbers were taken from Envoy `v1.34.0`:
//! `envoy/service/auth/v3/external_auth.proto`,
//! `envoy/service/auth/v3/attribute_context.proto`,
//! `envoy/service/ext_proc/v3/external_processor.proto`,
//! `envoy/extensions/filters/http/ext_proc/v3/processing_mode.proto`,
//! `envoy/config/core/v3/base.proto` and `envoy/type/v3/http_status.proto`.

#![allow(
    missing_docs,
    reason = "each struct mirrors a documented Envoy message"
)]

use std::collections::BTreeMap;

use prost::Message;

/// The gRPC path of `envoy.service.auth.v3.Authorization/Check`.
pub const CHECK_PATH: &str = "/envoy.service.auth.v3.Authorization/Check";
/// The gRPC path of `envoy.service.ext_proc.v3.ExternalProcessor/Process`.
pub const PROCESS_PATH: &str = "/envoy.service.ext_proc.v3.ExternalProcessor/Process";

// ---------------------------------------------------------------------------
// envoy.config.core.v3
// ---------------------------------------------------------------------------

/// `envoy.config.core.v3.HeaderValue`. Envoy fills `raw_value` on the
/// messages it sends to a processing server, and its `ext_proc` filter reads
/// `raw_value` on the mutations it receives. Its `ext_authz` gRPC client is
/// different: it copies only the string `value` into the request it lets
/// through or the reply it denies with. This server reads whichever field is
/// set, writes `raw_value` to `ext_proc` and writes `value` to `ext_authz`.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct HeaderValue {
    #[prost(string, tag = "1")]
    pub key: String,
    #[prost(string, tag = "2")]
    pub value: String,
    #[prost(bytes = "vec", tag = "3")]
    pub raw_value: Vec<u8>,
}

impl HeaderValue {
    /// The value, from whichever of the two fields Envoy filled.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        if self.raw_value.is_empty() {
            self.value.as_bytes()
        } else {
            &self.raw_value
        }
    }

    /// A header to send to the `ext_proc` filter, in `raw_value`.
    #[must_use]
    pub fn raw(key: &str, value: &[u8]) -> Self {
        Self {
            key: key.to_owned(),
            value: String::new(),
            raw_value: value.to_vec(),
        }
    }

    /// A header to send to the `ext_authz` client, in the string `value`:
    /// the only field that client copies. A value written to `raw_value`
    /// there reaches the request empty.
    #[must_use]
    pub fn text(key: &str, value: &str) -> Self {
        Self {
            key: key.to_owned(),
            value: value.to_owned(),
            raw_value: Vec::new(),
        }
    }
}

impl std::fmt::Debug for HeaderValue {
    // A header value can be a credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HeaderValue")
            .field("key", &self.key)
            .field("value_len", &self.bytes().len())
            .finish()
    }
}

/// `envoy.config.core.v3.HeaderValueOption.HeaderAppendAction`.
pub mod header_append_action {
    pub const APPEND_IF_EXISTS_OR_ADD: i32 = 0;
    pub const ADD_IF_ABSENT: i32 = 1;
    pub const OVERWRITE_IF_EXISTS_OR_ADD: i32 = 2;
    pub const OVERWRITE_IF_EXISTS: i32 = 3;
}

/// `envoy.config.core.v3.HeaderValueOption`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeaderValueOption {
    #[prost(message, optional, tag = "1")]
    pub header: Option<HeaderValue>,
    #[prost(int32, tag = "3")]
    pub append_action: i32,
}

impl HeaderValueOption {
    /// Sets `key` to `value`, replacing any value the request carried: for
    /// the `ext_proc` filter, which reads `raw_value`.
    #[must_use]
    pub fn overwrite(key: &str, value: &[u8]) -> Self {
        Self {
            header: Some(HeaderValue::raw(key, value)),
            append_action: header_append_action::OVERWRITE_IF_EXISTS_OR_ADD,
        }
    }

    /// Sets `key` to `value`, replacing any value the request carried: for
    /// the `ext_authz` client, which reads the string `value`.
    #[must_use]
    pub fn overwrite_text(key: &str, value: &str) -> Self {
        Self {
            header: Some(HeaderValue::text(key, value)),
            append_action: header_append_action::OVERWRITE_IF_EXISTS_OR_ADD,
        }
    }
}

/// `envoy.config.core.v3.HeaderMap`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeaderMap {
    #[prost(message, repeated, tag = "1")]
    pub headers: Vec<HeaderValue>,
}

// ---------------------------------------------------------------------------
// envoy.type.v3
// ---------------------------------------------------------------------------

/// `envoy.type.v3.HttpStatus`. The enumeration's values are the HTTP status
/// codes themselves.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct HttpStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
}

// ---------------------------------------------------------------------------
// envoy.service.auth.v3
// ---------------------------------------------------------------------------

/// `google.rpc.Status`, as `CheckResponse.status` carries it.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct RpcStatus {
    #[prost(int32, tag = "1")]
    pub code: i32,
    #[prost(string, tag = "2")]
    pub message: String,
}

/// `envoy.service.auth.v3.AttributeContext.Peer`. The address is not read:
/// identity is the certificate.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct Peer {
    #[prost(string, tag = "4")]
    pub principal: String,
    /// The peer's leaf certificate, URL-encoded PEM, when the filter is
    /// configured with `include_peer_certificate`.
    #[prost(string, tag = "5")]
    pub certificate: String,
}

impl std::fmt::Debug for Peer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Peer")
            .field("principal", &self.principal)
            .field("certificate_len", &self.certificate.len())
            .finish()
    }
}

/// `envoy.service.auth.v3.AttributeContext.HttpRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct HttpRequest {
    #[prost(string, tag = "1")]
    pub id: String,
    #[prost(string, tag = "2")]
    pub method: String,
    /// The headers as a map. Envoy fills this unless `encode_raw_headers`
    /// is set, in which case it fills `header_map`.
    #[prost(btree_map = "string, string", tag = "3")]
    pub headers: BTreeMap<String, String>,
    #[prost(string, tag = "4")]
    pub path: String,
    #[prost(string, tag = "5")]
    pub host: String,
    #[prost(string, tag = "6")]
    pub scheme: String,
    #[prost(string, tag = "10")]
    pub protocol: String,
    #[prost(message, optional, tag = "13")]
    pub header_map: Option<HeaderMap>,
}

impl std::fmt::Debug for HttpRequest {
    // The headers hold the caller's credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpRequest")
            .field("id", &self.id)
            .field("method", &self.method)
            .field("path", &self.path)
            .field("header_count", &self.header_count())
            .finish()
    }
}

impl HttpRequest {
    fn header_count(&self) -> usize {
        self.header_map
            .as_ref()
            .map_or(self.headers.len(), |map| map.headers.len())
    }

    /// Every header as `(lowercase name, value bytes)`, from whichever form
    /// Envoy sent, with `:method` and `:path` added from their own fields
    /// when the header form left them out.
    #[must_use]
    pub fn header_pairs(&self) -> Vec<(String, Vec<u8>)> {
        let mut pairs: Vec<(String, Vec<u8>)> = match &self.header_map {
            Some(map) => map
                .headers
                .iter()
                .map(|h| (h.key.to_ascii_lowercase(), h.bytes().to_vec()))
                .collect(),
            None => self
                .headers
                .iter()
                .map(|(k, v)| (k.to_ascii_lowercase(), v.as_bytes().to_vec()))
                .collect(),
        };
        for (pseudo, value) in [(":method", &self.method), (":path", &self.path)] {
            if !value.is_empty() && !pairs.iter().any(|(k, _)| k == pseudo) {
                pairs.push((pseudo.to_owned(), value.as_bytes().to_vec()));
            }
        }
        pairs
    }
}

/// `envoy.service.auth.v3.AttributeContext.Request`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AttributeRequest {
    #[prost(message, optional, tag = "2")]
    pub http: Option<HttpRequest>,
}

/// `envoy.service.auth.v3.AttributeContext`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct AttributeContext {
    #[prost(message, optional, tag = "1")]
    pub source: Option<Peer>,
    #[prost(message, optional, tag = "4")]
    pub request: Option<AttributeRequest>,
    /// The filter's per-route `context_extensions`: operator configuration,
    /// which is where the route's name comes from.
    #[prost(btree_map = "string, string", tag = "10")]
    pub context_extensions: BTreeMap<String, String>,
}

/// `envoy.service.auth.v3.CheckRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CheckRequest {
    #[prost(message, optional, tag = "1")]
    pub attributes: Option<AttributeContext>,
}

/// `envoy.service.auth.v3.DeniedHttpResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct DeniedHttpResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    #[prost(string, tag = "3")]
    pub body: String,
}

/// `envoy.service.auth.v3.OkHttpResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct OkHttpResponse {
    #[prost(message, repeated, tag = "2")]
    pub headers: Vec<HeaderValueOption>,
    #[prost(string, repeated, tag = "5")]
    pub headers_to_remove: Vec<String>,
}

/// `envoy.service.auth.v3.CheckResponse.http_response`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum HttpResponse {
    #[prost(message, tag = "2")]
    DeniedResponse(DeniedHttpResponse),
    #[prost(message, tag = "3")]
    OkResponse(OkHttpResponse),
}

/// `envoy.service.auth.v3.CheckResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CheckResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<RpcStatus>,
    #[prost(oneof = "HttpResponse", tags = "2, 3")]
    pub http_response: Option<HttpResponse>,
}

/// `google.rpc.Code` values `CheckResponse.status.code` takes.
pub mod rpc_code {
    pub const OK: i32 = 0;
    pub const PERMISSION_DENIED: i32 = 7;
}

// ---------------------------------------------------------------------------
// envoy.extensions.filters.http.ext_proc.v3.ProcessingMode
// ---------------------------------------------------------------------------

/// `ProcessingMode.HeaderSendMode`.
pub mod header_send_mode {
    pub const DEFAULT: i32 = 0;
    pub const SEND: i32 = 1;
    pub const SKIP: i32 = 2;
}

/// `ProcessingMode.BodySendMode`.
pub mod body_send_mode {
    pub const NONE: i32 = 0;
    pub const STREAMED: i32 = 1;
    pub const BUFFERED: i32 = 2;
    pub const BUFFERED_PARTIAL: i32 = 3;
    pub const FULL_DUPLEX_STREAMED: i32 = 4;
}

// ---------------------------------------------------------------------------
// envoy.service.ext_proc.v3
// ---------------------------------------------------------------------------

/// `envoy.service.ext_proc.v3.ProtocolConfiguration`: what Envoy says the
/// stream's body modes are, on the first message of the stream.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct ProtocolConfiguration {
    #[prost(int32, tag = "1")]
    pub request_body_mode: i32,
    #[prost(int32, tag = "2")]
    pub response_body_mode: i32,
    #[prost(bool, tag = "3")]
    pub send_body_without_waiting_for_header_response: bool,
}

/// `envoy.service.ext_proc.v3.HttpHeaders`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HttpHeaders {
    #[prost(message, optional, tag = "1")]
    pub headers: Option<HeaderMap>,
    #[prost(bool, tag = "3")]
    pub end_of_stream: bool,
}

/// `envoy.service.ext_proc.v3.HttpBody`.
#[derive(Clone, PartialEq, Eq, Message)]
#[prost(skip_debug)]
pub struct HttpBody {
    #[prost(bytes = "vec", tag = "1")]
    pub body: Vec<u8>,
    #[prost(bool, tag = "2")]
    pub end_of_stream: bool,
}

impl std::fmt::Debug for HttpBody {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpBody")
            .field("body_len", &self.body.len())
            .field("end_of_stream", &self.end_of_stream)
            .finish()
    }
}

/// `envoy.service.ext_proc.v3.HttpTrailers`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HttpTrailers {
    #[prost(message, optional, tag = "1")]
    pub trailers: Option<HeaderMap>,
}

/// `envoy.service.ext_proc.v3.ProcessingRequest.request`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum Request {
    #[prost(message, tag = "2")]
    RequestHeaders(HttpHeaders),
    #[prost(message, tag = "3")]
    ResponseHeaders(HttpHeaders),
    #[prost(message, tag = "4")]
    RequestBody(HttpBody),
    #[prost(message, tag = "5")]
    ResponseBody(HttpBody),
    #[prost(message, tag = "6")]
    RequestTrailers(HttpTrailers),
    #[prost(message, tag = "7")]
    ResponseTrailers(HttpTrailers),
}

/// `envoy.service.ext_proc.v3.ProcessingRequest`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProcessingRequest {
    #[prost(oneof = "Request", tags = "2, 3, 4, 5, 6, 7")]
    pub request: Option<Request>,
    #[prost(bool, tag = "10")]
    pub observability_mode: bool,
    #[prost(message, optional, tag = "11")]
    pub protocol_config: Option<ProtocolConfiguration>,
}

/// `envoy.service.ext_proc.v3.HeaderMutation`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeaderMutation {
    #[prost(message, repeated, tag = "1")]
    pub set_headers: Vec<HeaderValueOption>,
    #[prost(string, repeated, tag = "2")]
    pub remove_headers: Vec<String>,
}

/// `envoy.service.ext_proc.v3.BodyMutation.mutation`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum Mutation {
    #[prost(bytes, tag = "1")]
    Body(Vec<u8>),
    #[prost(bool, tag = "2")]
    ClearBody(bool),
}

/// `envoy.service.ext_proc.v3.BodyMutation`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BodyMutation {
    #[prost(oneof = "Mutation", tags = "1, 2")]
    pub mutation: Option<Mutation>,
}

/// `CommonResponse.ResponseStatus`.
pub mod response_status {
    pub const CONTINUE: i32 = 0;
    pub const CONTINUE_AND_REPLACE: i32 = 1;
}

/// `envoy.service.ext_proc.v3.CommonResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct CommonResponse {
    #[prost(int32, tag = "1")]
    pub status: i32,
    #[prost(message, optional, tag = "2")]
    pub header_mutation: Option<HeaderMutation>,
    #[prost(message, optional, tag = "3")]
    pub body_mutation: Option<BodyMutation>,
    #[prost(bool, tag = "5")]
    pub clear_route_cache: bool,
}

/// `envoy.service.ext_proc.v3.HeadersResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct HeadersResponse {
    #[prost(message, optional, tag = "1")]
    pub response: Option<CommonResponse>,
}

/// `envoy.service.ext_proc.v3.BodyResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct BodyResponse {
    #[prost(message, optional, tag = "1")]
    pub response: Option<CommonResponse>,
}

/// `envoy.service.ext_proc.v3.TrailersResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct TrailersResponse {
    #[prost(message, optional, tag = "1")]
    pub header_mutation: Option<HeaderMutation>,
}

/// `envoy.service.ext_proc.v3.GrpcStatus`.
#[derive(Clone, Copy, PartialEq, Eq, Message)]
pub struct GrpcStatus {
    #[prost(uint32, tag = "1")]
    pub status: u32,
}

/// `envoy.service.ext_proc.v3.ImmediateResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ImmediateResponse {
    #[prost(message, optional, tag = "1")]
    pub status: Option<HttpStatus>,
    #[prost(message, optional, tag = "2")]
    pub headers: Option<HeaderMutation>,
    #[prost(bytes = "vec", tag = "3")]
    pub body: Vec<u8>,
    #[prost(message, optional, tag = "4")]
    pub grpc_status: Option<GrpcStatus>,
    #[prost(string, tag = "5")]
    pub details: String,
}

/// `envoy.service.ext_proc.v3.ProcessingResponse.response`.
#[derive(Clone, PartialEq, Eq, prost::Oneof)]
pub enum Response {
    #[prost(message, tag = "1")]
    RequestHeaders(HeadersResponse),
    #[prost(message, tag = "2")]
    ResponseHeaders(HeadersResponse),
    #[prost(message, tag = "3")]
    RequestBody(BodyResponse),
    #[prost(message, tag = "4")]
    ResponseBody(BodyResponse),
    #[prost(message, tag = "5")]
    RequestTrailers(TrailersResponse),
    #[prost(message, tag = "6")]
    ResponseTrailers(TrailersResponse),
    #[prost(message, tag = "7")]
    ImmediateResponse(ImmediateResponse),
}

/// `envoy.service.ext_proc.v3.ProcessingResponse`.
#[derive(Clone, PartialEq, Eq, Message)]
pub struct ProcessingResponse {
    #[prost(oneof = "Response", tags = "1, 2, 3, 4, 5, 6, 7")]
    pub response: Option<Response>,
}

impl ProcessingResponse {
    /// A response with one part.
    #[must_use]
    pub const fn of(response: Response) -> Self {
        Self {
            response: Some(response),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_processing_request_round_trips_through_its_field_numbers() {
        let request = ProcessingRequest {
            request: Some(Request::RequestBody(HttpBody {
                body: b"{}".to_vec(),
                end_of_stream: true,
            })),
            observability_mode: false,
            protocol_config: Some(ProtocolConfiguration {
                request_body_mode: body_send_mode::BUFFERED,
                response_body_mode: body_send_mode::BUFFERED,
                send_body_without_waiting_for_header_response: false,
            }),
        };
        let bytes = request.encode_to_vec();
        // Field 4 (request_body), wire type 2: tag byte 0x22. Field 11
        // (protocol_config), wire type 2: tag byte 0x5a.
        assert_eq!(bytes.first(), Some(&0x22));
        assert!(bytes.contains(&0x5a));
        let decoded = ProcessingRequest::decode(bytes.as_slice()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(decoded, request);
    }

    #[test]
    fn unknown_fields_are_skipped() {
        // A CheckRequest whose AttributeContext carries field 2
        // (destination), which this module does not declare.
        let mut inner = Vec::new();
        prost::encoding::string::encode(2, &"ignored".to_owned(), &mut inner);
        prost::encoding::btree_map::encode(
            prost::encoding::string::encode,
            prost::encoding::string::encoded_len,
            prost::encoding::string::encode,
            prost::encoding::string::encoded_len,
            10,
            &BTreeMap::from([("tatarus.route".to_owned(), "records".to_owned())]),
            &mut inner,
        );
        let mut outer = Vec::new();
        prost::encoding::encode_key(1, prost::encoding::WireType::LengthDelimited, &mut outer);
        prost::encoding::encode_varint(inner.len() as u64, &mut outer);
        outer.extend_from_slice(&inner);
        let decoded = CheckRequest::decode(outer.as_slice()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            decoded
                .attributes
                .and_then(|a| a.context_extensions.get("tatarus.route").cloned()),
            Some("records".to_owned())
        );
    }

    #[test]
    fn header_pairs_come_from_either_form_and_carry_the_pseudo_headers() {
        let from_map = HttpRequest {
            method: "POST".to_owned(),
            path: "/mcp".to_owned(),
            headers: BTreeMap::from([("Authorization".to_owned(), "Bearer t".to_owned())]),
            ..HttpRequest::default()
        };
        let pairs = from_map.header_pairs();
        assert!(pairs.contains(&("authorization".to_owned(), b"Bearer t".to_vec())));
        assert!(pairs.contains(&(":method".to_owned(), b"POST".to_vec())));
        assert!(pairs.contains(&(":path".to_owned(), b"/mcp".to_vec())));

        let from_raw = HttpRequest {
            header_map: Some(HeaderMap {
                headers: vec![
                    HeaderValue::raw(":method", b"POST"),
                    HeaderValue::raw(":path", b"/mcp"),
                    HeaderValue::raw("X-Thing", b"v"),
                ],
            }),
            ..HttpRequest::default()
        };
        let pairs = from_raw.header_pairs();
        assert_eq!(pairs.len(), 3);
        assert!(pairs.contains(&("x-thing".to_owned(), b"v".to_vec())));
    }
}
