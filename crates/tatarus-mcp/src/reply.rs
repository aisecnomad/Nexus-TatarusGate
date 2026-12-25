//! What the gateway sends back to an MCP client when it answers itself:
//! refusals, pause signals, and the few results it produces without asking a
//! tool server.
//!
//! Every builder returns an [`HttpReply`]: a status, headers and an optional
//! body, with no I/O. The caller writes it to the connection.
//!
//! # What a caller is told, and what it never is
//!
//! A refusal body holds a fixed message chosen by [`Reason`], and the data
//! members `reason`, `stage`, `trace_id`, `retry_after_secs` and
//! `operation_id`. Those are the members of [`Refusal`], which has no text
//! field, and nothing else is read by the builders: no function here takes a
//! string that came from policy, a rule, a finding or an error from another
//! component. A rule name cannot reach a caller through this module because
//! there is no parameter it could travel in. The one exception that carries
//! a name is the approver group of [`Pause::ByGroup`], which is typed as a
//! [`GroupName`] that the caller has already checked.
//!
//! # Codes
//!
//! The gateway's refusal code is `-32080`. MCP revision 2026-07-28 reserves
//! `-32020..=-32099` for the specification and says implementations must not
//! use that range for their own errors. `-32080` is inside it. The spec
//! defines only `-32020`, `-32021` and `-32022` so far, so no code collides
//! today, but a later revision may allocate `-32080`. The value comes from
//! `tatarus_core::JSONRPC_REFUSAL` and is chosen there; this crate uses it
//! as it is and does not hide the conflict. A caller must tell a refusal
//! from the specification's errors by the `data.reason` member, which a
//! specification error does not have.

use http::header::{CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, StatusCode};
use tatarus_canon::{Object, Value, to_canonical_bytes};
use tatarus_core::{
    GroupName, JSONRPC_URL_ELICITATION_REQUIRED, OperationId, Reason, ReasonKind, Refusal, Stage,
    TicketId, TraceId,
};

use crate::jsonrpc::RequestId;
use crate::meta::Implementation;
use crate::revision::{Era, Revision};
use crate::session::{SESSION_HEADER, SessionId};
use crate::wire::{int, object, put, text, uint};

/// A complete answer to a client's POST: status, headers and body.
///
/// The body is canonical JSON when there is one. A reply to a notification,
/// and a refusal of a request whose id could not be read, have none.
#[derive(Clone, PartialEq, Eq)]
pub struct HttpReply {
    status: StatusCode,
    headers: HeaderMap,
    body: Option<Vec<u8>>,
}

impl std::fmt::Debug for HttpReply {
    // The body can hold an approval link, which `ApprovalLink` keeps out of
    // its own Debug form because it may carry a one-time code.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpReply")
            .field("status", &self.status.as_u16())
            .field("headers", &self.headers.len())
            .field("body_bytes", &self.body.as_ref().map(Vec::len))
            .finish()
    }
}

impl HttpReply {
    /// The HTTP status.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// The headers: `Content-Type` when there is a body, `Retry-After` for a
    /// refusal that carries one, and `Cache-Control` for a cacheable result.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The body, if there is one.
    #[must_use]
    pub fn body(&self) -> Option<&[u8]> {
        self.body.as_deref()
    }

    /// The reply as its three parts.
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, Option<Vec<u8>>) {
        (self.status, self.headers, self.body)
    }

    fn new(status: u16, body: Option<&Value>) -> Self {
        // Every status passed in this module is a literal or comes from
        // `Reason::http_status`, which is a valid status. If one were not,
        // the reply is a 500, which a client reads as a failure.
        let status = StatusCode::from_u16(status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let mut headers = HeaderMap::new();
        let body = body.map(|value| {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
            to_canonical_bytes(value)
        });
        Self {
            status,
            headers,
            body,
        }
    }

    fn with_header(mut self, name: http::HeaderName, value: HeaderValue) -> Self {
        self.headers.insert(name, value);
        self
    }
}

/// Whether the client said it can show a URL-mode elicitation.
///
/// A pause signal that asks the client to open a URL is sent only to a client
/// that declared this: both revisions that have the feature forbid a server
/// to send a mode the client did not declare.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UrlElicitationSupport {
    /// The client declared `elicitation.url`.
    Declared,
    /// It did not, or the gateway does not know.
    NotDeclared,
}

impl From<bool> for UrlElicitationSupport {
    fn from(declared: bool) -> Self {
        if declared {
            Self::Declared
        } else {
            Self::NotDeclared
        }
    }
}

/// Why an approval link was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ApprovalLinkError {
    /// The link is empty or longer than 2048 bytes.
    #[error("the approval link has an unusable length")]
    Length,
    /// The link has a character outside printable ASCII.
    #[error("the approval link has a character that a link may not carry")]
    Characters,
    /// The link is not an absolute `https` URL with a host.
    #[error("the approval link is not an absolute https URL")]
    NotHttps,
    /// The link carries a user name or password.
    #[error("the approval link carries credentials")]
    Credentials,
}

/// The URL where a person approves a held call.
///
/// It is made by the approval service, never from anything a client or a tool
/// sent. It is checked all the same, because it is put into a message that a
/// client shows to a person and may open.
#[derive(Clone, PartialEq, Eq)]
pub struct ApprovalLink(String);

impl ApprovalLink {
    /// Longest link, in bytes.
    pub const MAX_BYTES: usize = 2048;

    /// Accepts an absolute `https` URL with a host, no credentials and only
    /// printable ASCII.
    ///
    /// # Errors
    /// An [`ApprovalLinkError`] naming the first rule the link breaks.
    pub fn parse(link: &str) -> Result<Self, ApprovalLinkError> {
        if link.is_empty() || link.len() > Self::MAX_BYTES {
            return Err(ApprovalLinkError::Length);
        }
        if !link.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return Err(ApprovalLinkError::Characters);
        }
        let uri: http::Uri = link.parse().map_err(|_| ApprovalLinkError::NotHttps)?;
        if uri.scheme_str() != Some("https") {
            return Err(ApprovalLinkError::NotHttps);
        }
        let Some(authority) = uri.authority() else {
            return Err(ApprovalLinkError::NotHttps);
        };
        if authority.as_str().contains('@') {
            return Err(ApprovalLinkError::Credentials);
        }
        if authority.host().is_empty() {
            return Err(ApprovalLinkError::NotHttps);
        }
        Ok(Self(link.to_owned()))
    }

    /// The link.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Debug for ApprovalLink {
    // The link may carry a one-time code in its path or query.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ApprovalLink(..)")
    }
}

/// A held call, as the caller is told about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pause {
    /// The user the call acts for may approve it, at `link`.
    BySelf {
        /// The approval ticket.
        ticket: TicketId,
        /// Where the user approves.
        link: ApprovalLink,
    },
    /// A member of a named group approves it. The caller is not given a link:
    /// it is not the one who approves, and a link in its hands would only be
    /// something to forward.
    ByGroup {
        /// The approval ticket, to quote when the call is retried.
        ticket: TicketId,
        /// The group that approves.
        group: GroupName,
        /// How long to wait before asking again.
        poll_after_ms: u32,
    },
}

impl Pause {
    const fn reason(&self) -> Reason {
        match self {
            Self::BySelf { .. } => Reason::ApprovalRequired,
            Self::ByGroup { .. } => Reason::ApprovalPendingGroup,
        }
    }
}

/// The message of a URL-mode elicitation that asks a person to approve a
/// held call. It names nothing about the call: the approval page shows that.
const APPROVAL_PROMPT: &str =
    "Approval is needed before this call can run. Open the link to review and decide.";

/// The key of the gateway's own entry in `inputRequests`, and so of the
/// client's answer in `inputResponses`.
pub(crate) const APPROVAL_INPUT_KEY: &str = "tatarus_approval";

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

/// One fixed sentence per reason. None of them names a policy, a rule, a
/// field or a value, and none depends on the request.
const MESSAGES: &[(Reason, &str)] = &[
    (Reason::Unauthenticated, "Authentication is required."),
    (Reason::InvalidToken, "The credentials were not accepted."),
    (Reason::Revoked, "The credentials were revoked."),
    (Reason::ProofRequired, "Proof of possession is required."),
    (Reason::TreeExpired, "The session has ended."),
    (Reason::RateLimited, "Too many requests."),
    (Reason::CallBudgetExhausted, "The call limit was reached."),
    (Reason::BudgetExhausted, "The budget was used up."),
    (Reason::Overloaded, "The service is busy."),
    (
        Reason::RouteForbidden,
        "This route does not admit the caller.",
    ),
    (
        Reason::MalformedRequest,
        "The request is not a valid message.",
    ),
    (
        Reason::HeaderBodyMismatch,
        "A header does not match the request body.",
    ),
    (Reason::TooLarge, "The request is too large."),
    (
        Reason::InvalidArguments,
        "The arguments are not valid for this tool.",
    ),
    (Reason::ToolUnavailable, "The tool is not available."),
    (
        Reason::UnsupportedOperation,
        "This operation is not supported here.",
    ),
    (Reason::PolicyDenied, "The call was not permitted."),
    (Reason::PolicyError, "The call could not be authorized."),
    (
        Reason::InsufficientScope,
        "The credentials lack a needed scope.",
    ),
    (
        Reason::InvalidTarget,
        "The target is not reachable from here.",
    ),
    (Reason::HopBudgetExhausted, "Delegation is not permitted."),
    (Reason::TreeSuspended, "The session is suspended."),
    (
        Reason::EvaluationKeyCustody,
        "This call is not permitted in this deployment.",
    ),
    (Reason::InspectionBlocked, "The request was blocked."),
    (Reason::ApprovalRequired, "Approval is required."),
    (Reason::ApprovalPendingGroup, "Approval is pending."),
    (Reason::ApprovalDenied, "The approval was denied."),
    (Reason::ApprovalExpired, "The approval expired."),
    (Reason::ApprovalVoid, "The approval no longer applies."),
    (Reason::ApproverUnavailable, "No approver is available."),
    (Reason::ApprovalLimit, "Too many approval requests."),
    (Reason::ApprovalCapacity, "The approval queue is full."),
    (
        Reason::DependencyUnavailable,
        "A required service is unavailable.",
    ),
    (
        Reason::RecordUnavailable,
        "A required service is unavailable.",
    ),
    (Reason::StaleFreshness, "A required service is unavailable."),
    (Reason::StaleBundle, "A required service is unavailable."),
    (
        Reason::BackendUnavailable,
        "The tool server could not be reached.",
    ),
    (
        Reason::OutcomeUnknown,
        "The outcome of the call is not known.",
    ),
    (Reason::ResponseWithheld, "The response was withheld."),
];

/// The sentence for a reason. `Reason` is `#[non_exhaustive]`, so a reason
/// added to `tatarus-core` after this table was written gets the sentence of
/// its kind until the table is extended; a test over `Reason::ALL` fails the
/// build of this crate when that happens.
fn message(reason: Reason) -> &'static str {
    MESSAGES
        .iter()
        .find(|(listed, _)| *listed == reason)
        .map_or_else(|| kind_message(reason.kind()), |(_, message)| *message)
}

const fn kind_message(kind: ReasonKind) -> &'static str {
    match kind {
        ReasonKind::Refusal => "The request was refused.",
        ReasonKind::Throttled => "Too many requests.",
        ReasonKind::Outage => "A required service is unavailable.",
        ReasonKind::Pending => "Approval is pending.",
        ReasonKind::OutcomeUnknown => "The outcome of the call is not known.",
    }
}

fn error_body(id: &RequestId, code: i32, message: &str, data: Option<Object>) -> Value {
    let mut error = object([("code", int(i64::from(code))), ("message", text(message))]);
    if let Some(data) = data {
        put(&mut error, "data", Value::Object(data));
    }
    Value::Object(object([
        ("jsonrpc", text("2.0")),
        ("id", id.to_value()),
        ("error", Value::Object(error)),
    ]))
}

/// The delay to tell the caller about, if its reason allows one.
///
/// The fields of a `Refusal` are public and it can be deserialized, so one can
/// say "retry in 30 seconds" for a reason that is final, and a reply that
/// repeated it would invite a retry of a denial. `Refusal::new` already keeps
/// to this rule; this keeps to it for a refusal that was not made by `new`.
fn retry_after(refusal: &Refusal) -> Option<u32> {
    refusal
        .retry_after_secs
        .filter(|_| refusal.reason.carries_retry_after())
}

fn refusal_data(refusal: &Refusal) -> Object {
    let mut data = object([
        ("reason", text(refusal.reason.as_str())),
        ("stage", text(refusal.stage.as_str())),
    ]);
    if let Some(trace_id) = &refusal.trace_id {
        put(&mut data, "trace_id", text(trace_id.as_str()));
    }
    if let Some(secs) = retry_after(refusal) {
        put(&mut data, "retry_after_secs", uint(secs));
    }
    if let Some(operation_id) = &refusal.operation_id {
        put(&mut data, "operation_id", text(operation_id.as_str()));
    }
    data
}

/// The reply for a [`Refusal`].
///
/// The JSON-RPC code is [`Reason::jsonrpc_code`], the HTTP status is
/// [`Refusal::http_status`], and `Retry-After` is set when the refusal
/// carries a delay and its reason is one that may be retried
/// ([`Reason::carries_retry_after`]). The error `data` has the members
/// `reason`, `stage` and,
/// when the refusal has them, `trace_id`, `retry_after_secs` and
/// `operation_id`. Nothing else.
///
/// Without a request id there is no JSON-RPC response to write, so the reply
/// is the status and headers alone.
#[must_use]
pub fn refusal_reply(id: Option<&RequestId>, refusal: &Refusal) -> HttpReply {
    let body = id.map(|id| {
        error_body(
            id,
            refusal.reason.jsonrpc_code(),
            message(refusal.reason),
            Some(refusal_data(refusal)),
        )
    });
    let reply = HttpReply::new(refusal.http_status(), body.as_ref());
    match retry_after(refusal) {
        Some(secs) => reply.with_header(RETRY_AFTER, HeaderValue::from(secs)),
        None => reply,
    }
}

/// The reply when a call was sent and its outcome is not known: 504, code
/// `-32080`, the operation to resolve, and no `Retry-After`, because a retry
/// could do the thing twice.
#[must_use]
pub fn outcome_unknown_reply(
    id: Option<&RequestId>,
    operation: OperationId,
    trace_id: Option<TraceId>,
) -> HttpReply {
    let refusal =
        Refusal::new(Reason::OutcomeUnknown, Stage::InspectAndRecord).with_operation(operation);
    let refusal = match trace_id {
        Some(trace_id) => refusal.with_trace(trace_id),
        None => refusal,
    };
    refusal_reply(id, &refusal)
}

// ---------------------------------------------------------------------------
// Pause signals
// ---------------------------------------------------------------------------

/// The reply that tells a client a call is held for approval.
///
/// What it sends depends on what the client can do with it:
///
/// - Revision 2026-07-28, client declared URL elicitation, approval by the
///   user: HTTP 200 with an `input_required` result that asks the client to
///   open the link. The ticket is in the result's `_meta`.
/// - Revision 2025-11-25, same: HTTP 200 with a `-32042` error that lists the
///   URL elicitation.
/// - Anything else, including every revision-2025-06-18 client, a client that
///   did not declare URL elicitation, and every approval by a group: a
///   refusal with reason `approval_required` or `approval_pending_group`
///   (HTTP 403, `-32080`) that carries the ticket and, for the user's own
///   approval, the link.
///
/// The stage is always gate 7.
#[must_use]
pub fn pause_reply(
    id: &RequestId,
    revision: Revision,
    support: UrlElicitationSupport,
    pause: &Pause,
    trace_id: Option<&TraceId>,
) -> HttpReply {
    if let (Pause::BySelf { ticket, link }, UrlElicitationSupport::Declared) = (pause, support) {
        match revision {
            Revision::V2026_07_28 => return input_required_reply(id, ticket, link),
            Revision::V2025_11_25 => return url_elicitation_error_reply(id, ticket, link),
            Revision::V2025_06_18 => {}
        }
    }
    let mut data = object([
        ("reason", text(pause.reason().as_str())),
        ("stage", text(Stage::Dispatch.as_str())),
    ]);
    if let Some(trace_id) = trace_id {
        put(&mut data, "trace_id", text(trace_id.as_str()));
    }
    match pause {
        Pause::BySelf { ticket, link } => {
            put(&mut data, "approval_ticket_id", text(ticket.as_str()));
            put(&mut data, "approval_link", text(link.as_str()));
        }
        Pause::ByGroup {
            ticket,
            group,
            poll_after_ms,
        } => {
            put(&mut data, "approval_ticket_id", text(ticket.as_str()));
            put(&mut data, "approver_group", text(group.as_str()));
            put(&mut data, "poll_after_ms", uint(*poll_after_ms));
        }
    }
    let reason = pause.reason();
    let body = error_body(id, reason.jsonrpc_code(), message(reason), Some(data));
    HttpReply::new(reason.http_status(), Some(&body))
}

fn url_elicitation(ticket: &TicketId, link: &ApprovalLink) -> Value {
    Value::Object(object([
        ("mode", text("url")),
        ("elicitationId", text(ticket.as_str())),
        ("url", text(link.as_str())),
        ("message", text(APPROVAL_PROMPT)),
    ]))
}

fn url_elicitation_error_reply(
    id: &RequestId,
    ticket: &TicketId,
    link: &ApprovalLink,
) -> HttpReply {
    let data = object([(
        "elicitations",
        Value::Array(vec![url_elicitation(ticket, link)]),
    )]);
    let body = error_body(
        id,
        JSONRPC_URL_ELICITATION_REQUIRED,
        "Approval is required.",
        Some(data),
    );
    HttpReply::new(200, Some(&body))
}

fn input_required_reply(id: &RequestId, ticket: &TicketId, link: &ApprovalLink) -> HttpReply {
    // Revision 2026-07-28 drops `elicitationId`: the request is the bare
    // `{method, params}` with no id and no JSON-RPC envelope.
    let request = object([
        ("method", text("elicitation/create")),
        (
            "params",
            Value::Object(object([
                ("mode", text("url")),
                ("message", text(APPROVAL_PROMPT)),
                ("url", text(link.as_str())),
            ])),
        ),
    ]);
    let result = object([
        ("resultType", text("input_required")),
        (
            "inputRequests",
            Value::Object(object([(APPROVAL_INPUT_KEY, Value::Object(request))])),
        ),
        (
            "_meta",
            Value::Object(object([(
                "tatarus",
                Value::Object(object([("approvalTicketId", text(ticket.as_str()))])),
            )])),
        ),
    ]);
    result_reply(id, Value::Object(result))
}

// ---------------------------------------------------------------------------
// Results the gateway produces itself
// ---------------------------------------------------------------------------

/// A successful JSON-RPC response with the given result, as HTTP 200.
#[must_use]
pub fn result_reply(id: &RequestId, result: Value) -> HttpReply {
    let body = Value::Object(object([
        ("jsonrpc", text("2.0")),
        ("id", id.to_value()),
        ("result", result),
    ]));
    HttpReply::new(200, Some(&body))
}

/// The reply to a `tools/call` that the tool server answered with `result`,
/// an object that [`classify_tool_call_result`] accepted.
///
/// Revision 2026-07-28 requires `resultType` on every result, and a client may
/// reject a result without it. A tool server that leaves it out means an
/// ordinary result, so the gateway, which is the server its client sees,
/// writes `complete`. The legacy era has no such member, and there the result
/// is passed as it is.
///
/// [`classify_tool_call_result`]: crate::classify_tool_call_result
#[must_use]
pub fn tool_result_reply(id: &RequestId, era: Era, mut result: Value) -> HttpReply {
    if era == Era::Modern
        && let Value::Object(members) = &mut result
        && members.get("resultType").is_none()
    {
        put(members, "resultType", text("complete"));
    }
    result_reply(id, result)
}

/// The reply to a notification: HTTP 202 with no body, as the transport asks.
#[must_use]
pub fn accepted_reply() -> HttpReply {
    HttpReply::new(202, None)
}

/// The reply to a legacy `ping`, which the gateway answers itself: an empty
/// result.
#[must_use]
pub fn ping_reply(id: &RequestId) -> HttpReply {
    result_reply(id, Value::Object(Object::new()))
}

/// The reply to a modern `server/discover`, which the gateway answers itself.
///
/// It lists the modern revisions only: a client that calls `server/discover`
/// is already a modern client, and the legacy revisions are not negotiated
/// this way. The capabilities are `tools` alone. The result is `private` and
/// stale at once: the gateway promises nothing about how long it stays true,
/// and a list that depends on the caller must not be shared.
#[must_use]
pub fn discover_reply(id: &RequestId, gateway: &Implementation) -> HttpReply {
    let versions = Revision::SUPPORTED
        .iter()
        .filter(|revision| revision.era() == Era::Modern)
        .map(|revision| text(revision.as_str()))
        .collect();
    let result = object([
        ("resultType", text("complete")),
        ("supportedVersions", Value::Array(versions)),
        (
            "capabilities",
            Value::Object(object([("tools", Value::Object(Object::new()))])),
        ),
        (
            "_meta",
            Value::Object(object([(crate::meta::KEY_SERVER_INFO, gateway.to_value())])),
        ),
        ("ttlMs", uint(0)),
        ("cacheScope", text("private")),
    ]);
    result_reply(id, Value::Object(result))
        .with_header(CACHE_CONTROL, HeaderValue::from_static("private"))
}

/// The reply to a legacy `initialize`, which the gateway answers itself
/// without a handshake with any tool server.
///
/// A requested revision that is a legacy revision this release speaks is
/// echoed; any other request is answered with the newest legacy revision, as
/// the lifecycle asks. The capabilities are `tools` alone, there are no
/// `instructions`, and the server named is the gateway. `session` goes in the
/// `Mcp-Session-Id` header, which every later request of the session carries.
#[must_use]
pub fn initialize_reply(
    id: &RequestId,
    requested: &str,
    gateway: &Implementation,
    session: &SessionId,
) -> HttpReply {
    let negotiated = match Revision::parse(requested) {
        Some(revision) if revision.era() == Era::Legacy => revision,
        Some(_) | None => Revision::V2025_11_25,
    };
    let result = object([
        ("protocolVersion", text(negotiated.as_str())),
        (
            "capabilities",
            Value::Object(object([("tools", Value::Object(Object::new()))])),
        ),
        ("serverInfo", gateway.to_value()),
    ]);
    let reply = result_reply(id, Value::Object(result));
    match HeaderValue::from_str(session.expose()) {
        Ok(mut value) => {
            value.set_sensitive(true);
            reply.with_header(SESSION_HEADER, value)
        }
        // A validated identifier is visible ASCII, which a header carries.
        Err(_) => HttpReply::new(500, None),
    }
}

/// The reply to a legacy request whose session identifier the gateway does not
/// hold: HTTP 404, which tells the client to initialize again. The JSON-RPC
/// code is `-32001`, which legacy MCP servers use for an expired session
/// (architecture specification, error codes). A notification gets the status
/// alone.
#[must_use]
pub fn session_not_found_reply(id: Option<&RequestId>) -> HttpReply {
    let body = id.map(|id| error_body(id, SESSION_NOT_FOUND, "Session not found.", None));
    HttpReply::new(404, body.as_ref())
}

/// The JSON-RPC code legacy MCP servers give an expired session.
const SESSION_NOT_FOUND: i32 = -32001;

/// A reply that carries `Cache-Control: private`.
pub(crate) fn private(reply: HttpReply) -> HttpReply {
    reply.with_header(CACHE_CONTROL, HeaderValue::from_static("private"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> RequestId {
        RequestId::number(7).unwrap()
    }

    fn ticket() -> TicketId {
        TicketId::parse("apr-123e4567-e89b-42d3-a456-426614174000").unwrap()
    }

    fn trace() -> TraceId {
        TraceId::parse("4bf92f3577b34da6a3ce929d0e0e4736").unwrap()
    }

    fn link() -> ApprovalLink {
        ApprovalLink::parse("https://approve.example.com/a/xyz").unwrap()
    }

    fn json(reply: &HttpReply) -> tatarus_canon::Value {
        let body = reply.body().unwrap();
        tatarus_canon::parse(body, &tatarus_canon::Limits::DEFAULT).unwrap()
    }

    fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
        let Value::Object(object) = value else {
            panic!("not an object: {value:?}");
        };
        object
            .get(name)
            .unwrap_or_else(|| panic!("no member {name}"))
    }

    fn names(value: &Value) -> Vec<&str> {
        let Value::Object(object) = value else {
            panic!("not an object");
        };
        object.iter().map(|(name, _)| name).collect()
    }

    #[test]
    fn every_reason_has_its_own_message() {
        for reason in Reason::ALL {
            assert!(
                MESSAGES.iter().any(|(listed, _)| listed == reason),
                "no message for {reason}"
            );
        }
        assert_eq!(MESSAGES.len(), Reason::ALL.len());
    }

    #[test]
    fn messages_carry_no_request_text_and_stay_short() {
        for (reason, text) in MESSAGES {
            assert!(text.len() < 64, "{reason}");
            assert!(text.is_ascii(), "{reason}");
            assert!(text.ends_with('.'), "{reason}");
        }
    }

    #[test]
    fn a_refusal_has_exactly_the_documented_members() {
        let refusal = Refusal::new(Reason::RateLimited, Stage::Admit).with_trace(trace());
        let reply = refusal_reply(Some(&id()), &refusal);
        assert_eq!(reply.status(), StatusCode::TOO_MANY_REQUESTS);
        assert_eq!(reply.headers().get(RETRY_AFTER).unwrap(), "1");
        assert_eq!(
            reply.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let body = json(&reply);
        assert_eq!(names(&body), ["error", "id", "jsonrpc"]);
        let error = member(&body, "error");
        assert_eq!(names(error), ["code", "data", "message"]);
        assert_eq!(member(error, "code"), &int(-32080));
        let data = member(error, "data");
        assert_eq!(
            names(data),
            ["reason", "retry_after_secs", "stage", "trace_id"]
        );
        assert_eq!(member(data, "reason"), &text("rate_limited"));
        assert_eq!(member(data, "stage"), &text("gate3"));
        assert_eq!(member(data, "retry_after_secs"), &uint(1));
        assert_eq!(member(data, "trace_id"), &text(trace().as_str()));
    }

    #[test]
    fn status_and_code_follow_the_reason_for_every_reason() {
        for reason in Reason::ALL {
            let refusal = Refusal::new(*reason, Stage::Authorize);
            let reply = refusal_reply(Some(&id()), &refusal);
            assert_eq!(reply.status().as_u16(), reason.http_status(), "{reason}");
            let body = json(&reply);
            assert_eq!(
                member(member(&body, "error"), "code"),
                &int(i64::from(reason.jsonrpc_code())),
                "{reason}"
            );
            assert_eq!(
                reply.headers().contains_key(RETRY_AFTER),
                reason.carries_retry_after(),
                "{reason}"
            );
            assert_eq!(member(&body, "id"), &int(7));
        }
    }

    #[test]
    fn a_header_mismatch_is_a_400_with_the_specification_code() {
        let refusal = Refusal::new(Reason::HeaderBodyMismatch, Stage::Validate);
        let reply = refusal_reply(Some(&id()), &refusal);
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
        let body = json(&reply);
        assert_eq!(member(member(&body, "error"), "code"), &int(-32020));
    }

    #[test]
    fn a_refusal_without_an_id_has_no_body() {
        let refusal = Refusal::new(Reason::MalformedRequest, Stage::Validate);
        let reply = refusal_reply(None, &refusal);
        assert_eq!(reply.status(), StatusCode::BAD_REQUEST);
        assert_eq!(reply.body(), None);
        assert!(!reply.headers().contains_key(CONTENT_TYPE));
    }

    #[test]
    fn a_text_id_is_echoed_as_text() {
        let id = RequestId::text("abc").unwrap();
        let reply = refusal_reply(
            Some(&id),
            &Refusal::new(Reason::PolicyDenied, Stage::Authorize),
        );
        assert_eq!(member(&json(&reply), "id"), &text("abc"));
    }

    #[test]
    fn an_unknown_outcome_is_a_504_with_the_operation_and_no_retry_after() {
        let operation = OperationId::parse("op-123e4567-e89b-42d3-a456-426614174000").unwrap();
        let reply = outcome_unknown_reply(Some(&id()), operation.clone(), Some(trace()));
        assert_eq!(reply.status(), StatusCode::GATEWAY_TIMEOUT);
        assert!(!reply.headers().contains_key(RETRY_AFTER));
        let body = json(&reply);
        let error = member(&body, "error");
        assert_eq!(member(error, "code"), &int(-32080));
        let data = member(error, "data");
        assert_eq!(names(data), ["operation_id", "reason", "stage", "trace_id"]);
        assert_eq!(member(data, "operation_id"), &text(operation.as_str()));
        assert_eq!(member(data, "reason"), &text("outcome_unknown"));
        assert_eq!(member(data, "stage"), &text("gate8"));
    }

    #[test]
    fn modern_pause_is_an_input_required_result_with_a_url_elicitation() {
        let pause = Pause::BySelf {
            ticket: ticket(),
            link: link(),
        };
        let reply = pause_reply(
            &id(),
            Revision::V2026_07_28,
            UrlElicitationSupport::Declared,
            &pause,
            Some(&trace()),
        );
        assert_eq!(reply.status(), StatusCode::OK);
        let body = json(&reply);
        assert_eq!(names(&body), ["id", "jsonrpc", "result"]);
        let result = member(&body, "result");
        assert_eq!(names(result), ["_meta", "inputRequests", "resultType"]);
        assert_eq!(member(result, "resultType"), &text("input_required"));
        let request = member(member(result, "inputRequests"), APPROVAL_INPUT_KEY);
        assert_eq!(names(request), ["method", "params"]);
        assert_eq!(member(request, "method"), &text("elicitation/create"));
        let params = member(request, "params");
        assert_eq!(names(params), ["message", "mode", "url"]);
        assert_eq!(member(params, "mode"), &text("url"));
        assert_eq!(
            member(params, "url"),
            &text("https://approve.example.com/a/xyz")
        );
        let meta = member(member(result, "_meta"), "tatarus");
        assert_eq!(member(meta, "approvalTicketId"), &text(ticket().as_str()));
        // No `requestState`: the gateway keeps the state, not the client.
        let Value::Object(result) = result else {
            panic!()
        };
        assert!(!result.contains_key("requestState"));
    }

    #[test]
    fn revision_2025_11_25_pause_is_the_url_elicitation_error() {
        let pause = Pause::BySelf {
            ticket: ticket(),
            link: link(),
        };
        let reply = pause_reply(
            &id(),
            Revision::V2025_11_25,
            UrlElicitationSupport::Declared,
            &pause,
            None,
        );
        assert_eq!(reply.status(), StatusCode::OK);
        let body = json(&reply);
        let error = member(&body, "error");
        assert_eq!(member(error, "code"), &int(-32042));
        let Value::Array(items) = member(member(error, "data"), "elicitations") else {
            panic!("no list");
        };
        assert_eq!(items.len(), 1);
        let item = items.first().unwrap();
        assert_eq!(names(item), ["elicitationId", "message", "mode", "url"]);
        assert_eq!(member(item, "elicitationId"), &text(ticket().as_str()));
    }

    #[test]
    fn a_client_that_cannot_show_a_url_gets_a_refusal_with_ticket_and_link() {
        let pause = Pause::BySelf {
            ticket: ticket(),
            link: link(),
        };
        for (revision, support) in [
            (Revision::V2026_07_28, UrlElicitationSupport::NotDeclared),
            (Revision::V2025_11_25, UrlElicitationSupport::NotDeclared),
            (Revision::V2025_06_18, UrlElicitationSupport::Declared),
            (Revision::V2025_06_18, UrlElicitationSupport::NotDeclared),
        ] {
            let reply = pause_reply(&id(), revision, support, &pause, Some(&trace()));
            assert_eq!(reply.status(), StatusCode::FORBIDDEN, "{revision:?}");
            let body = json(&reply);
            let error = member(&body, "error");
            assert_eq!(member(error, "code"), &int(-32080));
            let data = member(error, "data");
            assert_eq!(
                names(data),
                [
                    "approval_link",
                    "approval_ticket_id",
                    "reason",
                    "stage",
                    "trace_id"
                ]
            );
            assert_eq!(member(data, "reason"), &text("approval_required"));
            assert_eq!(member(data, "stage"), &text("gate7"));
        }
    }

    #[test]
    fn a_group_approval_never_carries_a_link_whatever_the_client_can_do() {
        let pause = Pause::ByGroup {
            ticket: ticket(),
            group: GroupName::parse("finance-approvers").unwrap(),
            poll_after_ms: 5_000,
        };
        for revision in Revision::SUPPORTED {
            for support in [
                UrlElicitationSupport::Declared,
                UrlElicitationSupport::NotDeclared,
            ] {
                let reply = pause_reply(&id(), revision, support, &pause, None);
                assert_eq!(reply.status(), StatusCode::FORBIDDEN);
                let body = json(&reply);
                let error = member(&body, "error");
                assert_eq!(member(error, "code"), &int(-32080));
                let data = member(error, "data");
                assert_eq!(
                    names(data),
                    [
                        "approval_ticket_id",
                        "approver_group",
                        "poll_after_ms",
                        "reason",
                        "stage"
                    ]
                );
                assert_eq!(member(data, "reason"), &text("approval_pending_group"));
                assert_eq!(member(data, "poll_after_ms"), &uint(5_000));
            }
        }
    }

    #[test]
    fn an_approval_link_must_be_a_plain_https_url() {
        assert!(ApprovalLink::parse("https://a.example/x?c=1").is_ok());
        for bad in [
            "",
            "http://a.example/x",
            "https://user:pw@a.example/x",
            "https://a.example/x y",
            "https://a.example/\u{e9}",
            "javascript:alert(1)",
            "/relative",
            "https:///nohost",
        ] {
            assert!(ApprovalLink::parse(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            ApprovalLink::parse(&format!("https://a.example/{}", "x".repeat(2048))),
            Err(ApprovalLinkError::Length)
        );
        assert_eq!(format!("{:?}", link()), "ApprovalLink(..)");
    }

    #[test]
    fn a_notification_gets_202_and_nothing_else() {
        let reply = accepted_reply();
        assert_eq!(reply.status(), StatusCode::ACCEPTED);
        assert_eq!(reply.body(), None);
        assert!(reply.headers().is_empty());
    }

    #[test]
    fn initialize_echoes_a_legacy_revision_and_offers_the_newest_otherwise() {
        let gateway = Implementation::new("tatarusgate", "1.0").unwrap();
        let session = SessionId::parse("tgs1.session").unwrap();
        for (requested, negotiated) in [
            ("2025-06-18", "2025-06-18"),
            ("2025-11-25", "2025-11-25"),
            ("2024-11-05", "2025-11-25"),
            ("2026-07-28", "2025-11-25"),
            ("", "2025-11-25"),
        ] {
            let reply = initialize_reply(&id(), requested, &gateway, &session);
            assert_eq!(reply.status(), 200, "{requested:?}");
            let header = &reply.headers()[&SESSION_HEADER];
            assert_eq!(header, "tgs1.session");
            assert!(header.is_sensitive());
            let value = json(&reply);
            let result = member(&value, "result");
            assert_eq!(
                member(result, "protocolVersion"),
                &text(negotiated),
                "{requested:?}"
            );
            assert_eq!(
                to_canonical_bytes(member(result, "capabilities")),
                br#"{"tools":{}}"#
            );
            assert_eq!(
                to_canonical_bytes(member(result, "serverInfo")),
                br#"{"name":"tatarusgate","version":"1.0"}"#
            );
            assert!(result.get("instructions").is_none());
        }
    }

    #[test]
    fn an_unknown_session_is_a_404_the_client_answers_by_initializing_again() {
        let reply = session_not_found_reply(Some(&id()));
        assert_eq!(reply.status(), 404);
        let value = json(&reply);
        assert_eq!(member(member(&value, "error"), "code"), &int(-32001));
        let notification = session_not_found_reply(None);
        assert_eq!(notification.status(), 404);
        assert!(notification.body().is_none());
    }

    #[test]
    fn ping_is_answered_with_an_empty_result() {
        let reply = ping_reply(&id());
        assert_eq!(
            reply.body().unwrap(),
            br#"{"id":7,"jsonrpc":"2.0","result":{}}"#
        );
    }

    #[test]
    fn discover_lists_modern_revisions_only_and_is_private() {
        let gateway = Implementation::new("tatarus-gateway", "1.0.0").unwrap();
        let reply = discover_reply(&id(), &gateway);
        assert_eq!(reply.headers().get(CACHE_CONTROL).unwrap(), "private");
        let body = json(&reply);
        let result = member(&body, "result");
        assert_eq!(member(result, "cacheScope"), &text("private"));
        assert_eq!(member(result, "ttlMs"), &uint(0));
        assert_eq!(
            member(result, "supportedVersions"),
            &Value::Array(vec![text("2026-07-28")])
        );
        assert_eq!(
            member(result, "capabilities"),
            &Value::Object(object([("tools", Value::Object(Object::new()))]))
        );
    }

    #[test]
    fn a_modern_tool_result_always_says_what_type_it_is() {
        let plain = || Value::Object(object([("content", Value::Array(Vec::new()))]));
        let typed = json(&tool_result_reply(&id(), Era::Modern, plain()));
        assert_eq!(
            member(member(&typed, "result"), "resultType"),
            &text("complete")
        );
        // A server that says it keeps its own word.
        let said = Value::Object(object([("resultType", text("complete"))]));
        let kept = json(&tool_result_reply(&id(), Era::Modern, said));
        assert_eq!(names(member(&kept, "result")), ["resultType"]);
        // The legacy era has no such member.
        let legacy = json(&tool_result_reply(&id(), Era::Legacy, plain()));
        assert_eq!(names(member(&legacy, "result")), ["content"]);
    }
}
