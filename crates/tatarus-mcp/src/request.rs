//! Reading a client's request: which era it is in, which method it asks for,
//! and whether the headers that mirror the body agree with it.
//!
//! [`classify`] does everything that needs only the request. The one check
//! that needs more, the `Mcp-Param-*` headers of a `tools/call`, needs the
//! tool's pinned schema, which the caller finds from the tool name that
//! [`classify`] has just read. It is done by [`ToolsCall::verify_headers`],
//! and only its result, a [`VerifiedToolsCall`], can be turned into a request
//! for the tool server.
//!
//! # How the era is decided
//!
//! Signs of the modern era are the `io.modelcontextprotocol/protocolVersion`
//! member of `params._meta` and an `Mcp-Method` header. Signs of the legacy
//! era are the `initialize` method and a session header. A request with both
//! kinds is refused, and so is one with neither, unless its
//! `MCP-Protocol-Version` header names the modern revision, in which case it
//! is a modern request that is missing what that revision requires. The
//! `MCP-Protocol-Version` header itself is checked against the era, never
//! used to pick it over what the body says.

use http::{HeaderMap, HeaderName, HeaderValue};
use tatarus_canon::{Object, Value};
use tatarus_core::{TicketId, ToolName};

use crate::error::{HeaderFault, MirroredHeader, Rejected, RequestError};
use crate::handshake::{ClientInitialize, filter_client_initialize};
use crate::header::{
    APPROVAL_TICKET_HEADER, HeaderBindings, METHOD_HEADER, NAME_HEADER, PARAM_PREFIX,
    PROTOCOL_VERSION_HEADER, agrees, decode_mirrored, header_text, mirror, single_header,
};
use crate::jsonrpc::{Envelope, RequestId, parse_envelope};
use crate::meta::{Cursor, ModernMeta, is_progress_token};
use crate::method::Method;
use crate::reply::APPROVAL_INPUT_KEY;
use crate::revision::{Era, Revision};
use crate::session::SessionId;

/// A request that has been read and classified.
#[derive(Debug)]
pub struct Classified {
    revision: Option<Revision>,
    session: Option<SessionId>,
    request: Request,
}

impl Classified {
    /// The era of the request.
    #[must_use]
    pub const fn era(&self) -> Era {
        match self.revision {
            Some(revision) => revision.era(),
            // Only `initialize` has no revision, and it is a legacy method.
            None => Era::Legacy,
        }
    }

    /// The revision the request is in. `None` for `initialize`, which opens
    /// the negotiation of one.
    #[must_use]
    pub const fn revision(&self) -> Option<Revision> {
        self.revision
    }

    /// The session the request names. Present on every legacy request other
    /// than `initialize`, absent on a modern one.
    #[must_use]
    pub const fn session(&self) -> Option<&SessionId> {
        self.session.as_ref()
    }

    /// The request.
    #[must_use]
    pub const fn request(&self) -> &Request {
        &self.request
    }

    /// The request, by value.
    #[must_use]
    pub fn into_request(self) -> Request {
        self.request
    }
}

/// A request or notification that this release mediates.
#[derive(Debug)]
pub enum Request {
    /// Legacy `initialize`.
    Initialize(InitializeRequest),
    /// Legacy `notifications/initialized`.
    Initialized,
    /// Legacy `notifications/cancelled`.
    Cancelled(CancelledNotification),
    /// Legacy `ping`, which the gateway answers itself.
    Ping(RequestId),
    /// Modern `server/discover`, which the gateway answers itself.
    Discover(DiscoverRequest),
    /// `tools/list`.
    ToolsList(ToolsListRequest),
    /// `tools/call`.
    ToolsCall(ToolsCall),
}

impl Request {
    /// The method.
    #[must_use]
    pub const fn method(&self) -> Method {
        match self {
            Self::Initialize(_) => Method::Initialize,
            Self::Initialized => Method::Initialized,
            Self::Cancelled(_) => Method::Cancelled,
            Self::Ping(_) => Method::Ping,
            Self::Discover(_) => Method::ServerDiscover,
            Self::ToolsList(_) => Method::ToolsList,
            Self::ToolsCall(_) => Method::ToolsCall,
        }
    }

    /// The request id. `None` for the two notifications.
    #[must_use]
    pub const fn id(&self) -> Option<&RequestId> {
        match self {
            Self::Initialize(request) => Some(&request.id),
            Self::Ping(id) => Some(id),
            Self::Discover(request) => Some(&request.id),
            Self::ToolsList(request) => Some(&request.id),
            Self::ToolsCall(request) => Some(&request.id),
            Self::Initialized | Self::Cancelled(_) => None,
        }
    }
}

/// A legacy `initialize` request.
#[derive(Debug)]
pub struct InitializeRequest {
    id: RequestId,
    client: ClientInitialize,
}

impl InitializeRequest {
    /// The request id.
    #[must_use]
    pub const fn id(&self) -> &RequestId {
        &self.id
    }

    /// What the gateway keeps of the client's parameters.
    #[must_use]
    pub const fn client(&self) -> &ClientInitialize {
        &self.client
    }
}

/// A legacy `notifications/cancelled`.
#[derive(Debug)]
pub struct CancelledNotification {
    request_id: RequestId,
}

impl CancelledNotification {
    /// The id of the request the client cancels, as the client numbered it.
    /// The reason text the client may have sent is not kept.
    #[must_use]
    pub const fn request_id(&self) -> &RequestId {
        &self.request_id
    }
}

/// A modern `server/discover` request.
#[derive(Debug)]
pub struct DiscoverRequest {
    id: RequestId,
    meta: ModernMeta,
}

impl DiscoverRequest {
    /// The request id.
    #[must_use]
    pub const fn id(&self) -> &RequestId {
        &self.id
    }

    /// The per-request metadata.
    #[must_use]
    pub const fn meta(&self) -> &ModernMeta {
        &self.meta
    }
}

/// A `tools/list` request.
#[derive(Debug)]
pub struct ToolsListRequest {
    id: RequestId,
    revision: Revision,
    cursor: Option<Cursor>,
    meta: Option<ModernMeta>,
}

impl ToolsListRequest {
    /// The request id.
    #[must_use]
    pub const fn id(&self) -> &RequestId {
        &self.id
    }

    /// The revision the request is in.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// The pagination cursor, passed on as the client sent it.
    #[must_use]
    pub const fn cursor(&self) -> Option<&Cursor> {
        self.cursor.as_ref()
    }

    /// The per-request metadata. Present in the modern era only.
    #[must_use]
    pub const fn meta(&self) -> Option<&ModernMeta> {
        self.meta.as_ref()
    }
}

/// What a modern client sends back after the gateway's "input required"
/// result: its answer to the gateway's own approval prompt, and nothing else.
///
/// The gateway never relays a tool server's request for input, so no
/// continuation that a tool server issued can come back through it. A client
/// that sends `requestState`, or an answer to any prompt but the gateway's,
/// is refused. The answer is for the gateway and is never forwarded.
#[derive(Clone, PartialEq, Eq)]
pub struct Continuation {
    approval_response: Object,
}

impl Continuation {
    /// The client's answer to the gateway's approval prompt, as sent. It says
    /// what the client chose; whether the call is approved is decided from the
    /// approval ticket and the call's digest, never from this.
    #[must_use]
    pub const fn approval_response(&self) -> &Object {
        &self.approval_response
    }
}

impl std::fmt::Debug for Continuation {
    // The answer is the client's text, so only its presence is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Continuation").finish_non_exhaustive()
    }
}

/// A `tools/call` request, read but not yet checked against the tool's
/// pinned schema.
///
/// The arguments are the client's and are not trusted; they are validated
/// against the pinned schema by another crate.
#[derive(Clone, PartialEq)]
pub struct ToolsCall {
    id: RequestId,
    revision: Revision,
    name: ToolName,
    arguments: Object,
    meta: Option<ModernMeta>,
    approval_ticket: Option<TicketId>,
    continuation: Option<Continuation>,
}

impl std::fmt::Debug for ToolsCall {
    // The arguments can hold anything the caller was given, so only their
    // count is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ToolsCall")
            .field("id", &self.id)
            .field("revision", &self.revision)
            .field("name", &self.name)
            .field("arguments", &self.arguments.len())
            .finish_non_exhaustive()
    }
}

impl ToolsCall {
    /// The request id.
    #[must_use]
    pub const fn id(&self) -> &RequestId {
        &self.id
    }

    /// The revision the request is in.
    #[must_use]
    pub const fn revision(&self) -> Revision {
        self.revision
    }

    /// The era the request is in.
    #[must_use]
    pub const fn era(&self) -> Era {
        self.revision.era()
    }

    /// The tool name, which is in the alphabet of tool names.
    #[must_use]
    pub const fn name(&self) -> &ToolName {
        &self.name
    }

    /// The arguments. Absent arguments are an empty object.
    #[must_use]
    pub const fn arguments(&self) -> &Object {
        &self.arguments
    }

    /// The per-request metadata. Present in the modern era only.
    #[must_use]
    pub const fn meta(&self) -> Option<&ModernMeta> {
        self.meta.as_ref()
    }

    /// The approval ticket the body names in `_meta.tatarus.approvalTicketId`.
    /// Use [`ToolsCall::approval_ticket`] to agree it with the header.
    #[must_use]
    pub const fn approval_ticket_in_body(&self) -> Option<&TicketId> {
        self.approval_ticket.as_ref()
    }

    /// Whether this request itself declares URL-mode elicitation. `Some` in
    /// the modern era, where every request declares its capabilities. `None`
    /// in the legacy era: the client declared it once, in `initialize`, and
    /// the gateway holds that with the session.
    #[must_use]
    pub fn declares_url_elicitation(&self) -> Option<bool> {
        self.meta.as_ref().map(ModernMeta::declares_url_elicitation)
    }

    /// The continuation a modern client sent back, if any.
    #[must_use]
    pub const fn continuation(&self) -> Option<&Continuation> {
        self.continuation.as_ref()
    }

    /// The approval ticket of a retry: the one in `_meta.tatarus` and the one
    /// in the `X-Tatarus-Approval-Ticket` header, which must agree when both
    /// are present. Either alone is used as it is.
    ///
    /// The header is read here and is never forwarded.
    ///
    /// # Errors
    /// A [`Rejected`] with a header fault when the header occurs more than
    /// once, is not a ticket identifier, or names another ticket than the
    /// body does.
    pub fn approval_ticket(&self, headers: &HeaderMap) -> Result<Option<TicketId>, Rejected> {
        let fail = |fault| {
            Rejected::new(
                RequestError::Header {
                    header: MirroredHeader::ApprovalTicket,
                    fault,
                },
                Some(self.id.clone()),
            )
        };
        let Some(value) = single_header(headers, &APPROVAL_TICKET_HEADER).map_err(fail)? else {
            return Ok(self.approval_ticket.clone());
        };
        let text = header_text(value).map_err(fail)?;
        let from_header = TicketId::parse(text).map_err(|_| fail(HeaderFault::Invalid))?;
        match &self.approval_ticket {
            Some(from_body) if *from_body != from_header => Err(fail(HeaderFault::Differs)),
            Some(_) | None => Ok(Some(from_header)),
        }
    }

    /// Checks the `Mcp-Param-*` headers against the arguments and the tool's
    /// pinned schema.
    ///
    /// In the modern era, for each annotated property of the pinned schema
    /// the header must be present exactly once when the argument is present
    /// and not null, must decode to the argument, and must be absent
    /// otherwise. The headers that go to the tool server are rebuilt from the
    /// arguments, never copied. An `Mcp-Param-*` header that the schema does
    /// not name is kept to be forwarded unchanged, up to a limit, as the
    /// specification asks of intermediaries.
    ///
    /// In the legacy era no header mirrors the body, so none is checked, and
    /// no `Mcp-Param-*` header is forwarded.
    ///
    /// In either era the `X-Tatarus-Approval-Ticket` header is agreed with the
    /// body as [`ToolsCall::approval_ticket`] does, so that a call whose
    /// ticket differs between its header and its body cannot be verified.
    ///
    /// # Errors
    /// A [`Rejected`] with a header fault for the first header that is
    /// missing, repeated, malformed or different from the body.
    pub fn verify_headers(
        self,
        headers: &HeaderMap,
        bindings: &HeaderBindings,
    ) -> Result<VerifiedToolsCall, Rejected> {
        let fail = |fault| {
            Rejected::new(
                RequestError::Header {
                    header: MirroredHeader::Param,
                    fault,
                },
                Some(self.id.clone()),
            )
        };
        self.approval_ticket(headers)?;
        let mut mirrored = Vec::new();
        if self.era() == Era::Modern {
            for binding in bindings.entries() {
                let header = single_header(headers, binding.header()).map_err(fail)?;
                match (binding.value_in(&self.arguments), header) {
                    (None, None) => {}
                    (None, Some(_)) => return Err(fail(HeaderFault::Unexpected)),
                    (Some(_), None) => return Err(fail(HeaderFault::Missing)),
                    (Some(body), Some(header)) => {
                        let decoded = decode_mirrored(header).map_err(fail)?;
                        if !agrees(binding.kind(), &decoded, body) {
                            return Err(fail(HeaderFault::Differs));
                        }
                        let value = mirror(binding.kind(), body).map_err(fail)?;
                        mirrored.push((binding.header().clone(), value));
                    }
                }
            }
            // A parameter header that the pinned schema does not declare
            // mirrors nothing in the body, so nothing can be checked against
            // it, and the tool server must not receive what policy and
            // inspection never saw. It is refused, not dropped: a client that
            // sends one is not following the schema it was shown.
            for name in headers.keys() {
                if name.as_str().starts_with(PARAM_PREFIX) && !bindings.declares(name) {
                    return Err(fail(HeaderFault::Unexpected));
                }
            }
        }
        Ok(VerifiedToolsCall {
            call: self,
            mirrored,
        })
    }
}

/// A `tools/call` whose mirrored headers agree with its body.
///
/// Only this type can be turned into a request for the tool server, so a call
/// whose headers were not checked cannot be forwarded.
#[derive(Clone, PartialEq)]
pub struct VerifiedToolsCall {
    call: ToolsCall,
    pub(crate) mirrored: Vec<(HeaderName, HeaderValue)>,
}

impl std::fmt::Debug for VerifiedToolsCall {
    // The mirrored headers hold argument values, so only their count is shown.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VerifiedToolsCall")
            .field("call", &self.call)
            .field("mirrored", &self.mirrored.len())
            .finish()
    }
}

impl VerifiedToolsCall {
    /// The call.
    #[must_use]
    pub const fn call(&self) -> &ToolsCall {
        &self.call
    }
}

/// Normalizes an HTTP `Origin` value (`http` or `https` scheme + host + optional
/// port, no userinfo/path/query/fragment/control characters) for exact comparison
/// (`MED-057`, `CC-SWARM-044`).
fn canonical_origin(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 512
        || !raw.bytes().all(|b| b.is_ascii_graphic())
        || raw.eq_ignore_ascii_case("null")
    {
        return None;
    }
    let (scheme_raw, rest) = raw.split_once("://")?;
    let scheme = if scheme_raw.eq_ignore_ascii_case("https") {
        "https"
    } else if scheme_raw.eq_ignore_ascii_case("http") {
        "http"
    } else {
        return None;
    };
    if rest.is_empty()
        || rest.contains(['/', '?', '#', '@', '\\'])
        || rest.bytes().any(|b| b <= 0x20 || b >= 0x7F)
    {
        return None;
    }
    let (host, port_opt) = if let Some(after_open) = rest.strip_prefix('[') {
        let (v6, tail) = after_open.split_once(']')?;
        if v6.is_empty()
            || !v6
                .bytes()
                .all(|b| b.is_ascii_hexdigit() || b == b':' || b == b'.')
        {
            return None;
        }
        let port = if tail.is_empty() {
            None
        } else {
            let p_str = tail.strip_prefix(':')?;
            let p: u16 = p_str.parse().ok()?;
            if p == 0 || p_str != p.to_string() {
                return None;
            }
            Some(p)
        };
        (format!("[{}]", v6.to_ascii_lowercase()), port)
    } else {
        match rest.split_once(':') {
            Some((h, p_str)) => {
                if h.is_empty() || h.contains(':') {
                    return None;
                }
                let p: u16 = p_str.parse().ok()?;
                if p == 0 || p_str != p.to_string() {
                    return None;
                }
                (h.to_ascii_lowercase(), Some(p))
            }
            None => (rest.to_ascii_lowercase(), None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let default_port = if scheme == "https" { 443 } else { 80 };
    match port_opt {
        Some(p) if p != default_port => Some(format!("{scheme}://{host}:{p}")),
        _ => Some(format!("{scheme}://{host}")),
    }
}

/// Validates the HTTP `Origin` header against a route's configured allowlist
/// (`MED-057`, `CC-SWARM-044`).
///
/// - Requests without an `Origin` header pass (non-browser clients).
/// - Requests with duplicate, malformed, `"null"`, or unlisted `Origin` headers
///   are refused fail-closed with [`RequestError::DisallowedOrigin`] (`HTTP 403`).
///
/// # Errors
/// Returns [`Rejected`] with [`RequestError::DisallowedOrigin`] when `Origin` is
/// present and not canonically listed in `allowed_origins`.
pub fn check_origin(headers: &HeaderMap, allowed_origins: &[&str]) -> Result<(), Rejected> {
    let mut values = headers.get_all(http::header::ORIGIN).iter();
    let Some(first) = values.next() else {
        return Ok(());
    };
    if values.next().is_some() {
        return Err(Rejected::new(RequestError::DisallowedOrigin, None));
    }
    let Ok(raw) = first.to_str() else {
        return Err(Rejected::new(RequestError::DisallowedOrigin, None));
    };
    let Some(presented) = canonical_origin(raw) else {
        return Err(Rejected::new(RequestError::DisallowedOrigin, None));
    };
    let allowed = allowed_origins
        .iter()
        .filter_map(|candidate| canonical_origin(candidate))
        .any(|canon| canon == presented);
    if !allowed {
        return Err(Rejected::new(RequestError::DisallowedOrigin, None));
    }
    Ok(())
}

/// Reads and classifies a client's POST body together with its headers,
/// validating any inbound `Origin` header against `allowed_origins` (`MED-057`,
/// `CC-SWARM-044`) before parsing the body.
///
/// # Errors
/// A [`Rejected`] carrying the reason, and the request id when it could be
/// read.
pub fn classify_with_allowed_origins(
    headers: &HeaderMap,
    body: &[u8],
    allowed_origins: &[&str],
) -> Result<Classified, Rejected> {
    check_origin(headers, allowed_origins)?;
    let envelope = parse_envelope(body)?;
    let id = envelope.id.clone();
    classify_envelope(headers, envelope).map_err(|error| Rejected::new(error, id))
}

/// Reads and classifies a client's POST body together with its headers.
///
/// This is the whole of gate 4's protocol knowledge for a request: strict
/// JSON-RPC, the era, the method allowlist, per-method parameters, the
/// mirrored `MCP-Protocol-Version`, `Mcp-Method` and `Mcp-Name` headers, and
/// default-deny `Origin` enforcement (`MED-057`: any `Origin` header is refused
/// unless permitted via [`classify_with_allowed_origins`]). Every decision is
/// made from the body; a header is only checked against it.
///
/// What it returns when it cannot decide is a refusal: nothing here is
/// guessed or defaulted.
///
/// # Errors
/// A [`Rejected`] carrying the reason, and the request id when it could be
/// read.
pub fn classify(headers: &HeaderMap, body: &[u8]) -> Result<Classified, Rejected> {
    classify_with_allowed_origins(headers, body, &[])
}

fn read_version_header(headers: &HeaderMap) -> Result<Option<Revision>, RequestError> {
    let header_fault = |fault| RequestError::Header {
        header: MirroredHeader::ProtocolVersion,
        fault,
    };
    let Some(value) = single_header(headers, &PROTOCOL_VERSION_HEADER).map_err(header_fault)?
    else {
        return Ok(None);
    };
    let text = header_text(value).map_err(header_fault)?;
    Revision::parse(text)
        .map(Some)
        .ok_or(RequestError::UnsupportedRevision)
}

fn meta_of(params: Option<&Object>) -> Result<Option<&Object>, RequestError> {
    match params.and_then(|params| params.get("_meta")) {
        None => Ok(None),
        Some(Value::Object(meta)) => Ok(Some(meta)),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => Err(RequestError::BadMeta),
    }
}

fn classify_envelope(headers: &HeaderMap, envelope: Envelope) -> Result<Classified, RequestError> {
    let session = SessionId::from_headers(headers).map_err(|_| RequestError::BadSession)?;
    let version_header = read_version_header(headers)?;
    let method_header =
        single_header(headers, &METHOD_HEADER).map_err(|fault| RequestError::Header {
            header: MirroredHeader::Method,
            fault,
        })?;
    let meta_has_version = meta_of(envelope.params.as_ref())?
        .is_some_and(|meta| meta.contains_key(crate::meta::KEY_PROTOCOL_VERSION));

    let modern_sign = meta_has_version || method_header.is_some();
    let legacy_sign = envelope.method == Method::Initialize.as_str() || session.is_some();
    let era = match (modern_sign, legacy_sign) {
        (true, true) => return Err(RequestError::EraConflict),
        (true, false) => Era::Modern,
        (false, true) => Era::Legacy,
        (false, false) => match version_header {
            Some(revision) if revision.era() == Era::Modern => Era::Modern,
            Some(_) | None => return Err(RequestError::EraUnknown),
        },
    };
    let method = Method::parse(era, &envelope.method).ok_or(RequestError::UnsupportedMethod)?;
    match era {
        Era::Legacy => classify_legacy(method, version_header, session, envelope),
        Era::Modern => classify_modern(method, version_header, method_header, headers, envelope),
    }
}

fn classify_legacy(
    method: Method,
    version_header: Option<Revision>,
    session: Option<SessionId>,
    envelope: Envelope,
) -> Result<Classified, RequestError> {
    let revision = match (method, version_header) {
        (Method::Initialize, None) => None,
        (_, Some(revision)) if revision.era() == Era::Legacy => Some(revision),
        (_, Some(_)) => return Err(RequestError::EraConflict),
        (_, None) => return Err(RequestError::MissingProtocolVersion),
    };
    if method != Method::Initialize && session.is_none() {
        return Err(RequestError::MissingSession);
    }
    let Envelope { id, params, .. } = envelope;
    let id = match (method.is_notification(), id) {
        (true, None) => None,
        (true, Some(_)) => return Err(RequestError::UnexpectedId),
        (false, Some(id)) => Some(id),
        (false, None) => return Err(RequestError::MissingId),
    };
    let request = match (method, id) {
        (Method::Initialize, Some(id)) => {
            let params = params.ok_or(RequestError::BadParams)?;
            let client = filter_client_initialize(&params).map_err(|_| RequestError::BadParams)?;
            Request::Initialize(InitializeRequest { id, client })
        }
        (Method::Initialized, None) => {
            only_meta(params)?;
            Request::Initialized
        }
        (Method::Cancelled, None) => Request::Cancelled(parse_cancelled(params)?),
        (Method::Ping, Some(id)) => {
            only_meta(params)?;
            Request::Ping(id)
        }
        (Method::ToolsList, Some(id)) => {
            let (request, _) = parse_tools_list(id, revision, None, params)?;
            Request::ToolsList(request)
        }
        (Method::ToolsCall, Some(id)) => {
            let params = params.ok_or(RequestError::BadParams)?;
            Request::ToolsCall(parse_tools_call(id, revision, None, params)?)
        }
        // The id was checked against `is_notification` above, and a modern
        // method is not on the legacy list. A pairing that is left over is
        // refused, never guessed.
        (
            Method::Initialize
            | Method::Initialized
            | Method::Cancelled
            | Method::Ping
            | Method::ServerDiscover
            | Method::ToolsList
            | Method::ToolsCall,
            Some(_) | None,
        ) => return Err(RequestError::UnsupportedMethod),
    };
    Ok(Classified {
        revision,
        session,
        request,
    })
}

fn classify_modern(
    method: Method,
    version_header: Option<Revision>,
    method_header: Option<&HeaderValue>,
    headers: &HeaderMap,
    envelope: Envelope,
) -> Result<Classified, RequestError> {
    let Envelope {
        id,
        method: method_text,
        params,
    } = envelope;
    let id = id.ok_or(RequestError::MissingId)?;
    let Some(mut params) = params else {
        return Err(RequestError::MissingMeta);
    };
    let meta_object = match params.remove("_meta") {
        None => return Err(RequestError::MissingMeta),
        Some(Value::Object(meta)) => meta,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(RequestError::BadMeta);
        }
    };
    let meta = ModernMeta::parse(&meta_object)?;

    let header_fault = |header, fault| RequestError::Header { header, fault };
    let Some(version) = version_header else {
        return Err(header_fault(
            MirroredHeader::ProtocolVersion,
            HeaderFault::Missing,
        ));
    };
    if version != meta.revision() {
        return Err(header_fault(
            MirroredHeader::ProtocolVersion,
            HeaderFault::Differs,
        ));
    }
    let Some(method_header) = method_header else {
        return Err(header_fault(MirroredHeader::Method, HeaderFault::Missing));
    };
    let method_text_header =
        header_text(method_header).map_err(|fault| header_fault(MirroredHeader::Method, fault))?;
    if method_text_header != method_text {
        return Err(header_fault(MirroredHeader::Method, HeaderFault::Differs));
    }

    let name_header = single_header(headers, &NAME_HEADER)
        .map_err(|fault| header_fault(MirroredHeader::Name, fault))?;
    let request = match method {
        Method::ToolsCall => {
            // The name is read and its alphabet checked before the header is
            // compared, so a name outside the alphabet is refused as such.
            let call =
                parse_tools_call(id, Some(meta.revision()), Some((meta, meta_object)), params)?;
            let Some(name_header) = name_header else {
                return Err(header_fault(MirroredHeader::Name, HeaderFault::Missing));
            };
            let decoded = decode_mirrored(name_header)
                .map_err(|fault| header_fault(MirroredHeader::Name, fault))?;
            if decoded != call.name.as_str() {
                return Err(header_fault(MirroredHeader::Name, HeaderFault::Differs));
            }
            Request::ToolsCall(call)
        }
        Method::ToolsList => {
            reject_name_header(name_header)?;
            let (request, _) =
                parse_tools_list(id, Some(meta.revision()), Some(meta), Some(params))?;
            Request::ToolsList(request)
        }
        Method::ServerDiscover => {
            reject_name_header(name_header)?;
            only_meta(Some(params))?;
            Request::Discover(DiscoverRequest { id, meta })
        }
        Method::Initialize | Method::Initialized | Method::Cancelled | Method::Ping => {
            return Err(RequestError::UnsupportedMethod);
        }
    };
    Ok(Classified {
        revision: Some(version),
        session: None,
        request,
    })
}

/// `Mcp-Name` mirrors `params.name`, which only `tools/call` has among the
/// methods mediated here. On another method there is nothing for it to
/// mirror.
fn reject_name_header(name_header: Option<&HeaderValue>) -> Result<(), RequestError> {
    match name_header {
        None => Ok(()),
        Some(_) => Err(RequestError::Header {
            header: MirroredHeader::Name,
            fault: HeaderFault::Unexpected,
        }),
    }
}

/// `params` of a method that takes none, apart from an optional `_meta`.
fn only_meta(params: Option<Object>) -> Result<(), RequestError> {
    let Some(mut params) = params else {
        return Ok(());
    };
    match params.remove("_meta") {
        None | Some(Value::Object(_)) => {}
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(RequestError::BadMeta);
        }
    }
    if params.is_empty() {
        Ok(())
    } else {
        Err(RequestError::BadParams)
    }
}

fn parse_cancelled(params: Option<Object>) -> Result<CancelledNotification, RequestError> {
    let mut params = params.ok_or(RequestError::BadParams)?;
    match params.remove("_meta") {
        None | Some(Value::Object(_)) => {}
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(RequestError::BadMeta);
        }
    }
    match params.remove("reason") {
        None | Some(Value::String(_)) => {}
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        ) => {
            return Err(RequestError::BadParams);
        }
    }
    let request_id = match params.remove("requestId") {
        Some(value) => RequestId::from_value(&value).map_err(|_| RequestError::BadParams)?,
        None => return Err(RequestError::BadParams),
    };
    if params.is_empty() {
        Ok(CancelledNotification { request_id })
    } else {
        Err(RequestError::BadParams)
    }
}

fn parse_tools_list(
    id: RequestId,
    revision: Option<Revision>,
    meta: Option<ModernMeta>,
    params: Option<Object>,
) -> Result<(ToolsListRequest, Option<Object>), RequestError> {
    let revision = revision.ok_or(RequestError::EraUnknown)?;
    let mut params = params.unwrap_or_default();
    let meta_object = match params.remove("_meta") {
        None => None,
        Some(Value::Object(meta)) => Some(meta),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(RequestError::BadMeta);
        }
    };
    if let Some(meta_object) = &meta_object {
        check_legacy_meta(revision, meta_object)?;
    }
    let cursor = match params.remove("cursor") {
        None => None,
        Some(Value::String(text)) => Some(Cursor::parse(&text)?),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        ) => {
            return Err(RequestError::BadParams);
        }
    };
    if !params.is_empty() {
        return Err(RequestError::BadParams);
    }
    Ok((
        ToolsListRequest {
            id,
            revision,
            cursor,
            meta,
        },
        meta_object,
    ))
}

/// In the legacy era `_meta` is free-form. Only the progress token has a
/// defined shape, and it is checked; nothing in it is kept.
fn check_legacy_meta(revision: Revision, meta: &Object) -> Result<(), RequestError> {
    if revision.era() == Era::Legacy
        && meta
            .get("progressToken")
            .is_some_and(|token| !is_progress_token(token))
    {
        return Err(RequestError::BadMeta);
    }
    Ok(())
}

/// Reads `_meta.tatarus.approvalTicketId`. The `tatarus` object is this
/// product's own, so any other member of it is refused.
fn parse_approval_ticket(meta: &Object) -> Result<Option<TicketId>, RequestError> {
    let tatarus = match meta.get("tatarus") {
        None => return Ok(None),
        Some(Value::Object(tatarus)) => tatarus,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(RequestError::BadMeta);
        }
    };
    let mut ticket = None;
    for (name, value) in tatarus {
        match (name, value) {
            ("approvalTicketId", Value::String(text)) => {
                ticket = Some(TicketId::parse(text).map_err(|_| RequestError::BadMeta)?);
            }
            _ => return Err(RequestError::BadMeta),
        }
    }
    Ok(ticket)
}

/// The client's answer to the gateway's approval prompt, if it sent one.
///
/// `requestState` is refused: the gateway keeps the state of an approval
/// itself and gives the client none to send back. `inputResponses` may answer
/// the gateway's own prompt and no other, because the gateway refuses every
/// request for input that a tool server makes, so a response to any other key
/// answers a prompt that nobody asked. A tool server that treats such a
/// response as a person's confirmation would act as if one had been given.
fn parse_continuation(params: &mut Object) -> Result<Option<Continuation>, RequestError> {
    if params.remove("requestState").is_some() {
        return Err(RequestError::BadParams);
    }
    let mut responses = match params.remove("inputResponses") {
        None => return Ok(None),
        Some(Value::Object(responses)) => responses,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => return Err(RequestError::BadParams),
    };
    let approval = responses.remove(APPROVAL_INPUT_KEY);
    if !responses.is_empty() {
        return Err(RequestError::BadParams);
    }
    match approval {
        None => Ok(None),
        Some(Value::Object(approval_response)) => Ok(Some(Continuation { approval_response })),
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => Err(RequestError::BadParams),
    }
}

fn parse_tools_call(
    id: RequestId,
    revision: Option<Revision>,
    modern: Option<(ModernMeta, Object)>,
    mut params: Object,
) -> Result<ToolsCall, RequestError> {
    let revision = revision.ok_or(RequestError::EraUnknown)?;
    let name = match params.remove("name") {
        Some(Value::String(name)) => {
            ToolName::parse(&name).map_err(|_| RequestError::BadToolName)?
        }
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::Array(_) | Value::Object(_),
        )
        | None => return Err(RequestError::BadParams),
    };
    let arguments = match params.remove("arguments") {
        None => Object::new(),
        Some(Value::Object(arguments)) => arguments,
        Some(
            Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) | Value::Array(_),
        ) => {
            return Err(RequestError::BadParams);
        }
    };
    let continuation = if revision.era() == Era::Modern {
        parse_continuation(&mut params)?
    } else {
        None
    };
    let (meta, approval_ticket) = match modern {
        Some((meta, meta_object)) => (Some(meta), parse_approval_ticket(&meta_object)?),
        None => match params.remove("_meta") {
            None => (None, None),
            Some(Value::Object(meta_object)) => {
                check_legacy_meta(revision, &meta_object)?;
                (None, parse_approval_ticket(&meta_object)?)
            }
            Some(
                Value::Null
                | Value::Bool(_)
                | Value::Number(_)
                | Value::String(_)
                | Value::Array(_),
            ) => {
                return Err(RequestError::BadMeta);
            }
        },
    };
    // `task` (revision 2025-11-25), `inputResponses` and `requestState` in a
    // legacy request, and anything else that is not named above are refused:
    // a member the gateway did not read is a member it could not vouch for.
    if !params.is_empty() {
        return Err(RequestError::BadParams);
    }
    Ok(ToolsCall {
        id,
        revision,
        name,
        arguments,
        meta,
        approval_ticket,
        continuation,
    })
}

#[cfg(test)]
mod origin_tests {
    use http::{HeaderMap, HeaderValue};
    use tatarus_core::Reason;

    use super::*;

    const MODERN_LIST_BODY: &[u8] = br#"{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}}}"#;

    fn modern_headers() -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert(
            "mcp-protocol-version",
            HeaderValue::from_static("2026-07-28"),
        );
        h.insert("mcp-method", HeaderValue::from_static("tools/list"));
        h
    }

    #[test]
    fn med057_origin_header_enforces_route_allowlist_and_fails_closed_by_default() {
        let allowed = ["https://app.example.com", "http://localhost:3000"];

        // 1. No Origin header is accepted by both default `classify` and allowlisted `classify_with_allowed_origins`.
        let no_origin = modern_headers();
        assert!(classify(&no_origin, MODERN_LIST_BODY).is_ok());
        assert!(classify_with_allowed_origins(&no_origin, MODERN_LIST_BODY, &allowed).is_ok());

        // 2. Allowlisted Origin (including canonical default port / case normalization) passes.
        let mut good_origin = modern_headers();
        good_origin.insert(
            http::header::ORIGIN,
            HeaderValue::from_static("HTTPS://APP.EXAMPLE.COM:443"),
        );
        assert!(classify_with_allowed_origins(&good_origin, MODERN_LIST_BODY, &allowed).is_ok());

        // Default `classify` with no route allowlist MUST refuse ANY Origin header fail-closed.
        let err_default = classify(&good_origin, MODERN_LIST_BODY).unwrap_err();
        assert_eq!(err_default.error(), &RequestError::DisallowedOrigin);
        assert_eq!(err_default.reason(), Reason::PolicyDenied);
        assert_eq!(err_default.reply(None).status(), 403);

        // 3. Disallowed, null, path-smuggled, and duplicated Origin headers MUST be refused.
        for bad in [
            "https://evil.example.com",
            "http://app.example.com",
            "https://app.example.com:8443",
            "https://app.example.com/path",
            "https://user@app.example.com",
            "null",
            "",
        ] {
            let mut h = modern_headers();
            h.insert(http::header::ORIGIN, HeaderValue::from_str(bad).unwrap());
            let err = classify_with_allowed_origins(&h, MODERN_LIST_BODY, &allowed).unwrap_err();
            assert_eq!(err.error(), &RequestError::DisallowedOrigin, "bad={bad:?}");
            assert_eq!(err.reply(None).status(), 403);
        }

        let mut dup = modern_headers();
        dup.append(
            http::header::ORIGIN,
            HeaderValue::from_static("https://app.example.com"),
        );
        dup.append(
            http::header::ORIGIN,
            HeaderValue::from_static("https://app.example.com"),
        );
        let dup_err = classify_with_allowed_origins(&dup, MODERN_LIST_BODY, &allowed).unwrap_err();
        assert_eq!(dup_err.error(), &RequestError::DisallowedOrigin);
    }
}
