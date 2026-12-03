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
//! - `tools/call`: the name and the arguments. In the modern era also
//!   `inputResponses` and `requestState` as the client sent them, because a
//!   tool server may protect `requestState` with a MAC and any change breaks
//!   it.
//! - Modern `_meta`: the protocol version, empty client capabilities, the
//!   gateway as client, and the client's validated trace keys. Nothing else
//!   from the client's `_meta` is sent, and `_meta.tatarus` never is: the
//!   approval ticket is for the gateway.
//!
//! The headers are rebuilt too. The tool server gets the protocol version,
//! the session it issued to the gateway, `Mcp-Method` and `Mcp-Name`, the
//! `Mcp-Param-*` headers made from the arguments, and the undeclared
//! `Mcp-Param-*` headers the client sent. It never gets
//! `X-Tatarus-Approval-Ticket`, the client's session, or any credential:
//! credentials are attached at the tool boundary, by the broker.

use http::header::{ACCEPT, CONTENT_TYPE};
use http::{HeaderMap, HeaderValue};
use tatarus_canon::{Object, Value, to_canonical_bytes};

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
        }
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
#[derive(Clone, PartialEq, Eq)]
pub struct ForwardRequest {
    headers: HeaderMap,
    body: Vec<u8>,
}

impl ForwardRequest {
    /// The headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The body.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// The headers and the body.
    #[must_use]
    pub fn into_parts(self) -> (HeaderMap, Vec<u8>) {
        (self.headers, self.body)
    }

    fn new(headers: HeaderMap, message: &Object) -> Self {
        Self {
            headers,
            body: to_canonical_bytes(&Value::Object(message.clone())),
        }
    }
}

impl std::fmt::Debug for ForwardRequest {
    // The body holds the call's arguments and the session header is a
    // secret.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ForwardRequest")
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.len())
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
) -> Object {
    let mut meta = object([
        (KEY_PROTOCOL_VERSION, text(revision.as_str())),
        (KEY_CLIENT_CAPABILITIES, Value::Object(Object::new())),
        (KEY_CLIENT_INFO, gateway.to_value()),
    ]);
    if let Some(trace) = trace {
        trace.write_into(&mut meta);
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
            Value::Object(modern_meta(request.revision(), upstream.gateway, trace)),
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
            Value::Object(modern_meta(call.revision(), upstream.gateway, trace)),
        );
        if let Some(continuation) = call.continuation() {
            if let Some(responses) = continuation.input_responses() {
                put(
                    &mut params,
                    "inputResponses",
                    Value::Object(responses.clone()),
                );
            }
            if let Some(state) = continuation.request_state() {
                put(&mut params, "requestState", text(state));
            }
        }
        add_modern_headers(&mut headers, Method::ToolsCall, Some(call.name().as_str()))?;
        for (name, value) in &verified.mirrored {
            headers.insert(name.clone(), value.clone());
        }
        for (name, value) in &verified.passthrough {
            headers.append(name.clone(), value.clone());
        }
    }
    Ok(ForwardRequest::new(
        headers,
        &request_message(call.id(), Method::ToolsCall, params),
    ))
}
