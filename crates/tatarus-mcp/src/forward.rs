//! The request the gateway sends to the tool server.
//!
//! It is not the client's request passed along. It is built again from the
//! values that were parsed and checked, and written as canonical JSON (RFC
//! 8785), so what the tool server reads is exactly what the gateway decided
//! about, in one spelling: no duplicate member, no number written two ways,
//! no member the gateway did not read.
//!
//! What goes in, per method:
//!
//! - `initialize`: the gateway's own identity and no capabilities.
//! - `tools/list`: the cursor.
//! - `tools/call`: the name and the arguments, and nothing else of the
//!   client's `params`. The client's answer to the gateway's own approval
//!   prompt (`inputResponses`) is for the gateway and is never sent, and
//!   there is no `requestState` to send: the gateway refuses every request
//!   for input that a tool server makes, so a tool server never issued one
//!   that a client could return.
//! - Modern `_meta`: the protocol version, empty client capabilities, the
//!   gateway as client, and the client's validated trace keys. Nothing else
//!   from the client's `_meta` is sent, and `_meta.tatarus` never is: the
//!   approval ticket is for the gateway.
//!
//! The headers are rebuilt too. The tool server gets the protocol version,
//! the session it issued to the gateway, `Mcp-Method` and `Mcp-Name`, the
//! `Mcp-Param-*` headers made from the arguments, and no other header of the
//! client's. It never gets `X-Tatarus-Approval-Ticket`, the client's session,
//! or any credential: credentials are attached at the tool boundary, by the
//! broker.

use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue};
use tatarus_canon::{Object, Value, to_canonical_bytes};
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

use crate::error::HeaderFault;
use crate::handshake::HandshakeError;
use crate::header::{METHOD_HEADER, NAME_HEADER, PROTOCOL_VERSION_HEADER, encode_mirrored};
use crate::jsonrpc::RequestId;
use crate::meta::{Implementation, KEY_CLIENT_CAPABILITIES, KEY_CLIENT_INFO, KEY_PROTOCOL_VERSION};
use crate::method::Method;
use crate::request::{
    CancelledNotification, InitializeRequest, ToolsListRequest, VerifiedToolsCall,
};
use crate::revision::{Era, Revision};
use crate::session::{SESSION_HEADER, SessionId};
use crate::wire::{object, put, text};

/// Why a request could not be built for the tool server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ForwardError {
    /// The request is in another revision than the upstream's. The eras are
    /// never translated into each other.
    #[error("the request and the tool server use different revisions")]
    RevisionMismatch,
    /// A legacy request other than `initialize` needs the session that the
    /// tool server issued.
    #[error("the tool server session is missing")]
    SessionRequired,
    /// A modern request has no session.
    #[error("a modern request has no session")]
    SessionNotAllowed,
    /// A header value could not be written.
    #[error("a header could not be written")]
    Header,
    /// The negotiated version is not a legacy revision.
    #[error("the version is not a legacy revision")]
    Version,
}

impl From<HeaderFault> for ForwardError {
    fn from(_: HeaderFault) -> Self {
        Self::Header
    }
}

impl From<HandshakeError> for ForwardError {
    fn from(_: HandshakeError) -> Self {
        Self::Version
    }
}

/// What the gateway knows about the tool server it is talking to.
#[derive(Debug, Clone, Copy)]
pub struct Upstream<'a> {
    revision: Revision,
    session: Option<&'a SessionId>,
    gateway: &'a Implementation,
    external_destination: bool,
}

impl<'a> Upstream<'a> {
    /// The tool server speaks `revision`. A legacy server has issued
    /// `session` to the gateway; a modern one has no sessions. `gateway` is
    /// how the gateway introduces itself.
    #[must_use]
    pub const fn new(
        revision: Revision,
        session: Option<&'a SessionId>,
        gateway: &'a Implementation,
    ) -> Self {
        Self {
            revision,
            session,
            gateway,
            external_destination: false,
        }
    }

    /// Marks the tool server as an external or third-party SaaS MCP server
    /// (`OBS-126`, `remote_saas_mcp`). Outbound requests to external
    /// destinations strip W3C `baggage` from `_meta`.
    #[must_use]
    pub const fn with_external_destination(mut self) -> Self {
        self.external_destination = true;
        self
    }

    /// Whether this upstream crosses the cluster trust boundary (`OBS-126`).
    #[must_use]
    pub const fn is_external_destination(&self) -> bool {
        self.external_destination
    }

    fn check(&self, revision: Revision) -> Result<(), ForwardError> {
        if self.revision != revision {
            return Err(ForwardError::RevisionMismatch);
        }
        match (self.revision.era(), self.session) {
            (Era::Legacy, None) => Err(ForwardError::SessionRequired),
            (Era::Modern, Some(_)) => Err(ForwardError::SessionNotAllowed),
            (Era::Legacy, Some(_)) | (Era::Modern, None) => Ok(()),
        }
    }

    fn base_headers(&self) -> Result<HeaderMap, ForwardError> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        headers.insert(
            ACCEPT,
            HeaderValue::from_static("application/json, text/event-stream"),
        );
        headers.insert(
            PROTOCOL_VERSION_HEADER,
            HeaderValue::from_static(self.revision.as_str()),
        );
        if let Some(session) = self.session {
            headers.insert(
                SESSION_HEADER,
                HeaderValue::from_str(session.expose()).map_err(|_| ForwardError::Header)?,
            );
        }
        Ok(headers)
    }
}

/// A request for the tool server: headers and a canonical JSON body. The
/// caller adds the method (POST), the address and the credentials.
///
/// The body is the payload the enforcement hook decides about and binds
/// (CR-13): the request is `AsRef<[u8]>` over its body, so
/// `tatarus_pep::Forward::<ForwardRequest>::bind` digests exactly these
/// bytes, and [`ForwardRequest::body_digest`] is that same digest, computed
/// once when the body is written. The body is never handed out as an owned
/// value apart from its request: the way to the bytes is a borrow, so the
/// bytes a caller sends are the bytes of the request that was bound.
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardRequest {
    headers: HeaderMap,
    body: Vec<u8>,
    digest: Sha256Digest,
}

impl ForwardRequest {
    /// The headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The body: canonical JSON (RFC 8785).
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The SHA-256 digest of [`ForwardRequest::body`], computed over the
    /// canonical bytes as they were written. It equals the digest a
    /// `tatarus_pep::Binding` of this request carries, and the digest the
    /// egress point checks the sent bytes against.
    #[must_use]
    pub const fn body_digest(&self) -> Sha256Digest {
        self.digest
    }

    fn new(headers: HeaderMap, message: &Object) -> Self {
        let body = to_canonical_bytes(&Value::Object(message.clone()));
        let digest = sha256(&body);
        Self {
            headers,
            body,
            digest,
        }
    }
}

/// The bytes the enforcement hook binds: the canonical body.
impl AsRef<[u8]> for ForwardRequest {
    fn as_ref(&self) -> &[u8] {
        &self.body
    }
}

impl std::fmt::Debug for ForwardRequest {
    // The body holds the call's arguments and the session header is a
    // secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardRequest")
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
            .field("body_digest", &self.digest)
            .finish()
    }
}

fn request_message(id: &RequestId, method: Method, params: Object) -> Object {
    object([
        ("jsonrpc", text("2.0")),
        ("id", id.to_value()),
        ("method", text(method.as_str())),
        ("params", Value::Object(params)),
    ])
}

fn notification_message(method: Method, params: Option<Object>) -> Object {
    let mut message = object([("jsonrpc", text("2.0")), ("method", text(method.as_str()))]);
    if let Some(params) = params {
        put(&mut message, "params", Value::Object(params));
    }
    message
}

/// The `_meta` of a modern request to the tool server.
fn modern_meta(
    revision: Revision,
    gateway: &Implementation,
    trace: Option<&crate::meta::TraceContext>,
    include_baggage: bool,
) -> Object {
    let mut meta = object([
        (KEY_PROTOCOL_VERSION, text(revision.as_str())),
        (KEY_CLIENT_CAPABILITIES, Value::Object(Object::new())),
        (KEY_CLIENT_INFO, gateway.to_value()),
    ]);
    if let Some(trace) = trace {
        trace.write_into(&mut meta, include_baggage);
    }
    meta
}

fn add_modern_headers(
    headers: &mut HeaderMap,
    method: Method,
    name: Option<&str>,
) -> Result<(), ForwardError> {
    headers.insert(METHOD_HEADER, HeaderValue::from_static(method.as_str()));
    if let Some(name) = name {
        headers.insert(NAME_HEADER, encode_mirrored(name)?);
    }
    Ok(())
}

/// The `initialize` request for the tool server, which the client's own
/// `initialize` is reduced to.
///
/// `version` is the legacy revision the gateway offers the tool server. There
/// is no session yet and no `MCP-Protocol-Version` header: the version is
/// negotiated by this request.
///
/// # Errors
/// [`ForwardError::Version`] when `version` is not a legacy revision.
pub fn forward_initialize(
    request: &InitializeRequest,
    version: Revision,
    gateway: &Implementation,
) -> Result<ForwardRequest, ForwardError> {
    let Value::Object(params) = request.client().forward_params(version, gateway)? else {
        return Err(ForwardError::Version);
    };
    let mut headers = HeaderMap::new();
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    headers.insert(
        ACCEPT,
        HeaderValue::from_static("application/json, text/event-stream"),
    );
    Ok(ForwardRequest::new(
        headers,
        &request_message(request.id(), Method::Initialize, params),
    ))
}

/// `notifications/initialized` for the tool server.
///
/// # Errors
/// A [`ForwardError`] when the upstream is not a legacy one with a session.
pub fn forward_initialized(upstream: &Upstream<'_>) -> Result<ForwardRequest, ForwardError> {
    upstream.check(upstream.revision)?;
    Ok(ForwardRequest::new(
        upstream.base_headers()?,
        &notification_message(Method::Initialized, None),
    ))
}

/// `notifications/cancelled` for the tool server. The reason text the client
/// may have sent is not passed on.
///
/// # Errors
/// A [`ForwardError`] when the upstream is not a legacy one with a session.
pub fn forward_cancelled(
    notification: &CancelledNotification,
    upstream: &Upstream<'_>,
) -> Result<ForwardRequest, ForwardError> {
    upstream.check(upstream.revision)?;
    let params = object([("requestId", notification.request_id().to_value())]);
    Ok(ForwardRequest::new(
        upstream.base_headers()?,
        &notification_message(Method::Cancelled, Some(params)),
    ))
}

/// `tools/list` for the tool server.
///
/// # Errors
/// A [`ForwardError`] when the request and the upstream are not in the same
/// revision, or the session does not fit the era.
pub fn forward_tools_list(
    request: &ToolsListRequest,
    upstream: &Upstream<'_>,
) -> Result<ForwardRequest, ForwardError> {
    upstream.check(request.revision())?;
    let mut params = Object::new();
    if let Some(cursor) = request.cursor() {
        put(&mut params, "cursor", text(cursor.as_str()));
    }
    let mut headers = upstream.base_headers()?;
    if request.revision().era() == Era::Modern {
        let trace = request.meta().map(crate::meta::ModernMeta::trace);
        put(
            &mut params,
            "_meta",
            Value::Object(modern_meta(
                request.revision(),
                upstream.gateway,
                trace,
                !upstream.external_destination,
            )),
        );
        add_modern_headers(&mut headers, Method::ToolsList, None)?;
    }
    Ok(ForwardRequest::new(
        headers,
        &request_message(request.id(), Method::ToolsList, params),
    ))
}

/// `tools/call` for the tool server, built from a call whose mirrored headers
/// have been checked.
///
/// # Errors
/// A [`ForwardError`] when the call and the upstream are not in the same
/// revision, or the session does not fit the era.
pub fn forward_tools_call(
    verified: &VerifiedToolsCall,
    upstream: &Upstream<'_>,
) -> Result<ForwardRequest, ForwardError> {
    let call = verified.call();
    upstream.check(call.revision())?;
    let mut params = object([
        ("name", text(call.name().as_str())),
        ("arguments", Value::Object(call.arguments().clone())),
    ]);
    let mut headers = upstream.base_headers()?;
    if call.era() == Era::Modern {
        let trace = call.meta().map(crate::meta::ModernMeta::trace);
        put(
            &mut params,
            "_meta",
            Value::Object(modern_meta(
                call.revision(),
                upstream.gateway,
                trace,
                !upstream.external_destination,
            )),
        );
        add_modern_headers(&mut headers, Method::ToolsCall, Some(call.name().as_str()))?;
        for (name, value) in &verified.mirrored {
            headers.insert(name.clone(), value.clone());
        }
    }
    Ok(ForwardRequest::new(
        headers,
        &request_message(call.id(), Method::ToolsCall, params),
    ))
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue};
    use tatarus_canon::{Limits, parse};

    use super::*;
    use crate::header::HeaderBindings;
    use crate::request::{Request, classify};

    #[test]
    fn external_upstream_strips_w3c_baggage_from_outbound_meta() {
        let mut headers = HeaderMap::new();
        headers.insert(
            PROTOCOL_VERSION_HEADER,
            HeaderValue::from_static("2026-07-28"),
        );
        headers.insert(METHOD_HEADER, HeaderValue::from_static("tools/call"));
        headers.insert(NAME_HEADER, HeaderValue::from_static("lookup"));
        let body = br#"{
            "jsonrpc":"2.0",
            "id":1,
            "method":"tools/call",
            "params":{
                "name":"lookup",
                "arguments":{},
                "_meta":{
                    "io.modelcontextprotocol/protocolVersion":"2026-07-28",
                    "io.modelcontextprotocol/clientCapabilities":{},
                    "traceparent":"00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01",
                    "tracestate":"vendor=ok",
                    "baggage":"tenant=finance,clearance=high"
                }
            }
        }"#;
        let classified = classify(&headers, body).expect("valid modern tools/call");
        let Request::ToolsCall(call) = classified.request() else {
            return;
        };
        let schema = parse(br#"{"type":"object"}"#, &Limits::DEFAULT).expect("schema");
        let bindings = HeaderBindings::from_input_schema(&schema).expect("bindings");
        let verified = call
            .clone()
            .verify_headers(&headers, &bindings)
            .expect("verified");
        let gw = Implementation::new("tatarus-gate", "0.1.0").expect("gw");

        // Internal upstream retains validated baggage and tracestate.
        let internal = Upstream::new(Revision::V2026_07_28, None, &gw);
        assert!(!internal.is_external_destination());
        let fwd_in = forward_tools_call(&verified, &internal).expect("forward internal");
        let parsed_in = parse(fwd_in.body(), &Limits::DEFAULT).expect("json");
        let in_meta = parsed_in
            .get("params")
            .and_then(|p| p.get("_meta"))
            .expect("_meta");
        assert_eq!(
            in_meta.get("baggage").and_then(Value::as_str),
            Some("tenant=finance,clearance=high")
        );
        assert_eq!(
            in_meta.get("tracestate").and_then(Value::as_str),
            Some("vendor=ok")
        );

        // External / third-party SaaS upstream strips both W3C baggage and tracestate while keeping traceparent (`OBS-126`, `NTG-SWARM-030`).
        let external = Upstream::new(Revision::V2026_07_28, None, &gw).with_external_destination();
        assert!(external.is_external_destination());
        let fwd_ext = forward_tools_call(&verified, &external).expect("forward external");
        let parsed_ext = parse(fwd_ext.body(), &Limits::DEFAULT).expect("json");
        let ext_meta = parsed_ext
            .get("params")
            .and_then(|p| p.get("_meta"))
            .expect("_meta");
        assert!(ext_meta.get("baggage").is_none());
        assert!(ext_meta.get("tracestate").is_none());
        assert_eq!(
            ext_meta.get("traceparent").and_then(Value::as_str),
            Some("00-0af7651916cd43dd8448eb211c80319c-00f067aa0ba902b7-01")
        );
    }

    /// The request is bound over its body (CR-13): `AsRef<[u8]>` is the body,
    /// the stored digest is the digest of those bytes, and a request whose
    /// arguments differ in one byte has another digest.
    #[test]
    fn the_request_is_bound_over_its_canonical_body() {
        let mut headers = HeaderMap::new();
        headers.insert(
            PROTOCOL_VERSION_HEADER,
            HeaderValue::from_static("2026-07-28"),
        );
        headers.insert(METHOD_HEADER, HeaderValue::from_static("tools/call"));
        headers.insert(NAME_HEADER, HeaderValue::from_static("lookup"));
        let request = |arg: &str| -> ForwardRequest {
            let body = format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{{"name":"lookup","arguments":{{"q":"{arg}"}},"_meta":{{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{{}}}}}}}}"#
            );
            let classified = classify(&headers, body.as_bytes()).expect("valid modern tools/call");
            let Request::ToolsCall(call) = classified.request() else {
                panic!("not a tools/call");
            };
            let schema = parse(br#"{"type":"object"}"#, &Limits::DEFAULT).expect("schema");
            let bindings = HeaderBindings::from_input_schema(&schema).expect("bindings");
            let verified = call
                .clone()
                .verify_headers(&headers, &bindings)
                .expect("verified");
            let gw = Implementation::new("tatarus-gate", "0.1.0").expect("gw");
            let upstream = Upstream::new(Revision::V2026_07_28, None, &gw);
            forward_tools_call(&verified, &upstream).expect("forward")
        };
        let first = request("a");
        assert_eq!(first.as_ref(), first.body());
        assert_eq!(first.body_digest(), sha256(first.body()));
        let flipped = request("b");
        assert_eq!(first.body().len(), flipped.body().len());
        assert_ne!(first.body_digest(), flipped.body_digest());
        assert_eq!(request("a").body_digest(), first.body_digest());
    }
}
