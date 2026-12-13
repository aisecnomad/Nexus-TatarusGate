//! The connector's request handler: MCP over HTTP on a mutual-TLS listener.
//!
//! The handler is one function from a request and the peer the listener
//! authenticated to a response. It never fails: every fault is a fixed
//! refusal from `tatarus-mcp`, so a caller learns a reason code and nothing
//! about the connector's state.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Body;
use tatarus_canon::{Object, Value};
use tatarus_core::{Clock, Reason, Refusal, Sha256Digest, Stage};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{PublicKey, b64url_decode_strict, sha256};
use tatarus_engine::{OperationEnvelopeReplayCache, VerifiedOperationEnvelope};
use tatarus_mcp::{
    HeaderBindings, HttpReply, Implementation, ImplementationError, Request as McpRequest,
    RequestId, Revision, SESSION_HEADER, ToolsCall, accepted_reply, classify, discover_reply,
    ping_reply, refusal_reply, result_reply,
};
use tatarus_net::{PeerIdentity, read_limited_within, strip_untrusted_headers};

use crate::auth::Authorizer;
use crate::backend::{BackendError, BackendPort};
use crate::record::{IdempotencyKey, NoteText, Record, RecordId};
use crate::tools::{Tool, tools_list_result};

/// The one path the connector serves MCP on.
pub const MCP_PATH: &str = "/mcp";

/// HTTP header carrying a base64url-encoded DSSE-signed [`tatarus_engine::OperationEnvelope`]
/// verified cryptographically by [`CommitGuard`] (`#244`, `#245`).
pub const OPERATION_ENVELOPE_HEADER: &str = "x-tatarus-operation-envelope";

/// Maximum encoded byte length accepted for [`OPERATION_ENVELOPE_HEADER`].
const MAX_ENVELOPE_HEADER_BYTES: usize = 16 * 1024;

/// Computes the canonical preview digest of a [`Record`] for commit-time
/// optimistic-concurrency verification (`#245`).
///
/// # Errors
/// Returns `None` if canonical JSON encoding fails.
#[must_use]
pub fn record_preview_digest(record: &Record) -> Option<Sha256Digest> {
    let json = serde_json::to_value(record).ok()?;
    let canon = tatarus_canon::from_serde_json(&json).ok()?;
    Some(sha256(&tatarus_canon::to_canonical_bytes(&canon)))
}

/// Commit-time verification guard enforcing cryptographically signed
/// [`tatarus_engine::OperationEnvelope`]s, single-use replay protection,
/// commit-time approval evidence binding, and optimistic-concurrency preview
/// preconditions on writes (`#244`, `#245`).
pub struct CommitGuard {
    signers: Vec<PublicKey>,
    require_approval_evidence: bool,
    replay: Mutex<OperationEnvelopeReplayCache>,
}

impl std::fmt::Debug for CommitGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitGuard")
            .field("signers", &self.signers.len())
            .field("require_approval_evidence", &self.require_approval_evidence)
            .finish_non_exhaustive()
    }
}

impl CommitGuard {
    /// Builds a commit guard verifying DSSE-signed operation envelopes signed
    /// by any key in `signers`.
    ///
    /// When `require_approval_evidence` is `true`, every write MUST carry a
    /// verified `approval` digest in both the Token Service delegation token
    /// and the signed operation envelope, and they must match (`#245`).
    #[must_use]
    pub fn new(signers: Vec<PublicKey>, require_approval_evidence: bool) -> Self {
        Self {
            signers,
            require_approval_evidence,
            replay: Mutex::new(OperationEnvelopeReplayCache::new()),
        }
    }
}

/// The bounds the connector places on a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnectorLimits {
    /// The largest request body. A `tools/call` for these two tools is a few
    /// kilobytes; the default leaves room and no more.
    pub max_body_bytes: usize,
    /// How long reading the body may take.
    pub body_timeout: Duration,
}

impl Default for ConnectorLimits {
    fn default() -> Self {
        Self {
            max_body_bytes: 64 * 1024,
            body_timeout: Duration::from_secs(10),
        }
    }
}

/// The connector: the handler the listener calls for each request.
pub struct Connector {
    writes: WritePolicy,
    commit_guard: Option<Arc<CommitGuard>>,
    authorizer: Authorizer,
    backend: Arc<dyn BackendPort>,
    implementation: Implementation,
    limits: ConnectorLimits,
    clock: Arc<dyn Clock>,
}

impl std::fmt::Debug for Connector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Connector")
            .field("resource", self.authorizer.resource().resource_uri())
            .field("limits", &self.limits)
            .field("commit_guard", &self.commit_guard.is_some())
            .finish_non_exhaustive()
    }
}

enum WritePolicy {
    // The original embedding API delegates record authorization to the backend.
    Backend,
    ReadOnly,
    Exact(Arc<tatarus_token_service::annotation::AnnotationGrant>),
}

impl Connector {
    /// Restrict this connector to the first-party pilot. No task means no writes.
    #[must_use]
    pub fn with_annotation_task(
        mut self,
        grant: Option<Arc<tatarus_token_service::annotation::AnnotationGrant>>,
    ) -> Self {
        self.writes = grant.map_or(WritePolicy::ReadOnly, WritePolicy::Exact);
        self
    }

    /// Requires every write to carry a valid, single-use DSSE-signed
    /// [`tatarus_engine::OperationEnvelope`] matching the exact request body
    /// digest and audience, and enforces commit-time approval evidence and
    /// optimistic-concurrency preview preconditions (`#244`, `#245`).
    #[must_use]
    pub fn with_commit_guard(mut self, guard: Arc<CommitGuard>) -> Self {
        self.commit_guard = Some(guard);
        self
    }

    /// A connector that authorises with `authorizer`, acts through `backend`
    /// and reads time from `clock`.
    ///
    /// # Errors
    /// [`ImplementationError`] if this crate's own name and version do not
    /// make an MCP implementation, which a build would have to break.
    pub fn new(
        authorizer: Authorizer,
        backend: Arc<dyn BackendPort>,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, ImplementationError> {
        Ok(Self {
            writes: WritePolicy::Backend,
            commit_guard: None,
            authorizer,
            backend,
            implementation: Implementation::new("tatarus-connector", env!("CARGO_PKG_VERSION"))?,
            limits: ConnectorLimits::default(),
            clock,
        })
    }

    /// The same connector with other limits.
    #[must_use]
    pub fn with_limits(mut self, limits: ConnectorLimits) -> Self {
        self.limits = limits;
        self
    }

    /// The authorizer, for a trust rotation.
    #[must_use]
    pub const fn authorizer(&self) -> &Authorizer {
        &self.authorizer
    }

    /// Handles one request from `peer`, the identity the listener verified
    /// on the connection.
    pub async fn handle<B>(&self, request: Request<B>, peer: &PeerIdentity) -> Response<Full<Bytes>>
    where
        B: Body<Data = Bytes>,
    {
        let (parts, body) = request.into_parts();
        let mut headers = parts.headers;
        // Strip all untrusted product headers; keep the cryptographically
        // signed operation-envelope header ONLY when CommitGuard verifies it.
        if self.commit_guard.is_some() {
            let keep = [HeaderName::from_static(OPERATION_ENVELOPE_HEADER)];
            strip_untrusted_headers(&mut headers, &keep);
        } else {
            strip_untrusted_headers(&mut headers, &[]);
        }
        if parts.uri.path() != MCP_PATH {
            return plain(StatusCode::NOT_FOUND);
        }
        if parts.method != Method::POST {
            return plain(StatusCode::METHOD_NOT_ALLOWED);
        }
        let now = tokio::time::Instant::now();
        let deadline = now.checked_add(self.limits.body_timeout).unwrap_or(now);
        let body = match read_limited_within(body, self.limits.max_body_bytes, deadline).await {
            Ok(body) => body,
            Err(tatarus_net::BodyError::TooLarge { .. }) => {
                return reply(refusal_reply(
                    None,
                    &Refusal::new(Reason::TooLarge, Stage::Validate),
                ));
            }
            Err(_) => {
                return reply(refusal_reply(
                    None,
                    &Refusal::new(Reason::MalformedRequest, Stage::Validate),
                ));
            }
        };
        self.dispatch(&headers, &body, peer).await
    }

    async fn dispatch(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        peer: &PeerIdentity,
    ) -> Response<Full<Bytes>> {
        let classified = match classify(headers, body) {
            Ok(classified) => classified,
            Err(rejected) => return reply(rejected.reply(None)),
        };
        let revision = classified.revision();
        match classified.into_request() {
            McpRequest::Initialize(request) => {
                match self.initialize_result(request.client().requested_version()) {
                    Ok(result) => with_session(reply(result_reply(request.id(), result))),
                    Err(_) => reply(internal_fault(Some(request.id()))),
                }
            }
            McpRequest::Initialized | McpRequest::Cancelled(_) => reply(accepted_reply()),
            McpRequest::Ping(id) => reply(ping_reply(&id)),
            McpRequest::Discover(request) => {
                reply(discover_reply(request.id(), &self.implementation))
            }
            McpRequest::ToolsList(request) => match tools_list_result() {
                Ok(result) => reply(result_reply(request.id(), result)),
                Err(_) => reply(internal_fault(Some(request.id()))),
            },
            McpRequest::ToolsCall(call) => {
                reply(self.tools_call(headers, body, peer, call, revision).await)
            }
        }
    }

    /// The `initialize` result: the requested revision when it is one this
    /// connector serves, else the newest legacy revision, which is what the
    /// protocol asks a server to answer when it cannot match.
    fn initialize_result(&self, requested: &str) -> Result<Value, tatarus_canon::EncodeError> {
        let negotiated = Revision::parse(requested)
            .filter(|r| r.era() == tatarus_mcp::Era::Legacy)
            .unwrap_or(Revision::V2025_11_25);
        let result = serde_json::json!({
            "protocolVersion": negotiated.as_str(),
            "capabilities": { "tools": {} },
            "serverInfo": {
                "name": self.implementation.name(),
                "version": self.implementation.version(),
            },
        });
        tatarus_canon::from_serde_json(&result)
    }

    async fn tools_call(
        &self,
        headers: &HeaderMap,
        body: &[u8],
        peer: &PeerIdentity,
        call: ToolsCall,
        _revision: Option<Revision>,
    ) -> HttpReply {
        let id = call.id().clone();
        let Some(tool) = Tool::by_name(call.name()) else {
            return refusal_reply(
                Some(&id),
                &Refusal::new(Reason::ToolUnavailable, Stage::Validate),
            );
        };
        // The credential is checked before the arguments are read: an
        // unauthenticated caller learns nothing about what the tool accepts.
        let Ok(scope) = tool.scope() else {
            return refusal_reply(
                Some(&id),
                &Refusal::new(Reason::ToolUnavailable, Stage::Validate),
            );
        };
        let authorized =
            match self
                .authorizer
                .authorize(headers, peer, &scope, sha256(body), self.clock.now())
            {
                Ok(authorized) => authorized,
                Err(failure) => return refusal_reply(Some(&id), &failure.refusal()),
            };
        let bindings = match HeaderBindings::from_input_schema(
            &tatarus_canon::from_serde_json(&tool.definition())
                .ok()
                .and_then(|v| v.get("inputSchema").cloned())
                .unwrap_or(Value::Null),
        ) {
            Ok(bindings) => bindings,
            Err(_) => {
                return refusal_reply(
                    Some(&id),
                    &Refusal::new(Reason::ToolUnavailable, Stage::Validate),
                );
            }
        };
        let verified = match call.verify_headers(headers, &bindings) {
            Ok(verified) => verified,
            Err(rejected) => return rejected.reply(None),
        };
        let arguments = verified.call().arguments();
        tracing::debug!(
            tool = tool.name(),
            txn = %authorized.txn,
            peer = %peer.spiffe_id(),
            "tool call authorised"
        );
        match tool {
            Tool::GetRecord => {
                let Some(record_id) = argument(arguments, "record_id", RecordId::parse) else {
                    return invalid_arguments(&id);
                };
                if arguments.len() != 1 {
                    return invalid_arguments(&id);
                }
                match self.backend.read(&record_id).await {
                    Ok(record) => tool_result(&id, &record, false),
                    Err(error) => backend_failure(&id, error),
                }
            }
            Tool::AnnotateRecord => {
                let record_id = argument(arguments, "record_id", RecordId::parse);
                let note = argument(arguments, "note", NoteText::parse);
                let key = argument(arguments, "idempotency_key", IdempotencyKey::parse);
                let (Some(record_id), Some(note), Some(key)) = (record_id, note, key) else {
                    return invalid_arguments(&id);
                };
                if arguments.len() != 3 {
                    return invalid_arguments(&id);
                }
                let permitted = match &self.writes {
                    WritePolicy::Backend => true,
                    WritePolicy::ReadOnly => false,
                    WritePolicy::Exact(grant) => authorized.actor.as_ref().is_some_and(|actor| {
                        grant.covers(
                            &tatarus_token_service::annotation::AnnotationUse {
                                subject: &authorized.sub,
                                txn: &authorized.txn,
                                actor,
                                audience: self.authorizer.resource().resource_uri(),
                                gateway: peer.certificate_thumbprint(),
                                request: &sha256(body),
                            },
                            self.clock.now(),
                        )
                    }),
                };
                if !permitted {
                    return refusal_reply(
                        Some(&id),
                        &Refusal::new(Reason::PolicyDenied, Stage::Authorize),
                    );
                }
                if let Some(guard) = &self.commit_guard
                    && let Err(refusal) = self
                        .verify_commit_guard(guard, headers, body, &authorized, &record_id)
                        .await
                {
                    return refusal_reply(Some(&id), &refusal);
                }
                match self.backend.annotate(&record_id, note, key).await {
                    Ok(annotation) => tool_result(&id, &annotation, false),
                    Err(error) => backend_failure(&id, error),
                }
            }
        }
    }

    async fn verify_commit_guard(
        &self,
        guard: &CommitGuard,
        headers: &HeaderMap,
        body: &[u8],
        authorized: &crate::auth::Authorized,
        record_id: &RecordId,
    ) -> Result<(), Refusal> {
        let mut values = headers.get_all(OPERATION_ENVELOPE_HEADER).iter();
        let raw_header = values
            .next()
            .filter(|_| values.next().is_none())
            .ok_or_else(|| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
        let encoded = raw_header
            .to_str()
            .map_err(|_| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
        if encoded.is_empty() || encoded.len() > MAX_ENVELOPE_HEADER_BYTES {
            return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
        }
        let decoded = b64url_decode_strict(encoded)
            .map_err(|_| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
        let dsse_env: Envelope = serde_json::from_slice(&decoded)
            .map_err(|_| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
        let now = self.clock.now();
        let verified = VerifiedOperationEnvelope::verify(
            &dsse_env,
            &guard.signers,
            self.authorizer.resource().resource_uri(),
            body,
            now,
        )
        .map_err(|_| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
        // Check commit-time approval evidence BEFORE consuming the replay slot
        // and refuse (never warn) if missing when required or mismatched (#245).
        match (
            guard.require_approval_evidence,
            verified.envelope().approval_digest(),
        ) {
            (true, None) => {
                return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
            }
            (_, Some(env_approval)) => {
                let token_approval = authorized
                    .approval
                    .ok_or_else(|| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
                if token_approval != env_approval {
                    return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
                }
            }
            (false, None) => {}
        }
        // Check optimistic-concurrency preview precondition BEFORE committing (#245).
        if let Some(expected_preview) = verified.envelope().expected_preview_digest() {
            let current = self
                .backend
                .read(record_id)
                .await
                .map_err(|_| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
            let actual_preview = record_preview_digest(&current)
                .ok_or_else(|| Refusal::new(Reason::PolicyError, Stage::Authorize))?;
            if actual_preview != expected_preview {
                return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
            }
        }
        // Single-use consumption: fail closed on poisoned mutex or replay (#244).
        let mut cache = guard.replay.lock().map_err(|_| {
            Refusal::new(Reason::DependencyUnavailable, Stage::Authorize).with_retry_after_secs(1)
        })?;
        // The preview read may have reached the signed deadline.
        cache
            .consume(&verified, self.clock.now())
            .map_err(|_| Refusal::new(Reason::PolicyDenied, Stage::Authorize))?;
        Ok(())
    }
}

/// One string argument, parsed; `None` when absent, not a string, or
/// refused by `parse`.
fn argument<T, E>(arguments: &Object, name: &str, parse: fn(&str) -> Result<T, E>) -> Option<T> {
    arguments
        .get(name)
        .and_then(Value::as_str)
        .and_then(|text| parse(text).ok())
}

fn invalid_arguments(id: &RequestId) -> HttpReply {
    refusal_reply(
        Some(id),
        &Refusal::new(Reason::InvalidArguments, Stage::Validate),
    )
}

/// A `tools/call` result: the value as structured content and as text.
fn tool_result<T: serde::Serialize>(id: &RequestId, value: &T, is_error: bool) -> HttpReply {
    let structured = serde_json::to_value(value).unwrap_or(serde_json::Value::Null);
    let text = serde_json::to_string(&structured).unwrap_or_default();
    let result = serde_json::json!({
        "content": [{ "type": "text", "text": text }],
        "structuredContent": structured,
        "isError": is_error,
    });
    match tatarus_canon::from_serde_json(&result) {
        Ok(result) => result_reply(id, result),
        // A record the backend returned that does not fit the canonical
        // limits is the backend's fault, and it is reported as such.
        Err(_) => refusal_reply(
            Some(id),
            &Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch).with_retry_after_secs(1),
        ),
    }
}

/// A tool-level error, which the protocol carries as a result with
/// `isError`, as against a protocol refusal.
fn tool_error(id: &RequestId, code: &str) -> HttpReply {
    let result = serde_json::json!({
        "content": [{ "type": "text", "text": code }],
        "structuredContent": { "error": code },
        "isError": true,
    });
    match tatarus_canon::from_serde_json(&result) {
        Ok(result) => result_reply(id, result),
        Err(_) => internal_fault(Some(id)),
    }
}

/// A fault in this process's own fixed data: reported as an outage, never
/// as the caller's error, and logged for the operator.
fn internal_fault(id: Option<&RequestId>) -> HttpReply {
    tracing::error!("a fixed reply of the connector could not be encoded");
    refusal_reply(
        id,
        &Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch).with_retry_after_secs(1),
    )
}

fn backend_failure(id: &RequestId, error: BackendError) -> HttpReply {
    match error {
        // The caller's own mistakes are tool errors: it can act on them.
        BackendError::NotFound => tool_error(id, "record_not_found"),
        BackendError::Conflict => tool_error(id, "idempotency_key_conflict"),
        BackendError::Full => tool_error(id, "record_full"),
        // Everything else is the deployment's. The caller is told to retry,
        // or that the fate of its write is unknown; nothing more.
        BackendError::Refused | BackendError::Malformed | BackendError::Unavailable => {
            tracing::error!(%error, "backend call failed");
            refusal_reply(
                Some(id),
                &Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch)
                    .with_retry_after_secs(1),
            )
        }
        BackendError::OutcomeUnknown => {
            tracing::error!(%error, "backend write outcome unknown");
            refusal_reply(
                Some(id),
                &Refusal::new(Reason::OutcomeUnknown, Stage::Dispatch),
            )
        }
    }
}

fn plain(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::new(Bytes::new()));
    *response.status_mut() = status;
    response
        .headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Adds a fresh session identifier to an `initialize` response.
///
/// The legacy transport requires a session header on every request after
/// `initialize`, and the identifier a client sends is the one the server
/// returned. This connector keeps no session state: every request is
/// authorised on its own credential, so the identifier is a handle the
/// client echoes and nothing the connector relies on. It is random so that
/// no two clients share one and none can be guessed from another; it is not
/// a secret, and it is not logged.
///
/// When the random source fails the response is an outage, not an
/// `initialize` result without the header: a client that followed that
/// handshake could never make a second request.
fn with_session(mut response: Response<Full<Bytes>>) -> Response<Full<Bytes>> {
    let Ok(bytes) = tatarus_crypto::random::random_array::<16>() else {
        tracing::error!("the random source failed; no session could be issued");
        return reply(refusal_reply(
            None,
            &Refusal::new(Reason::DependencyUnavailable, Stage::Dispatch).with_retry_after_secs(1),
        ));
    };
    let text: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    match HeaderValue::from_str(&text) {
        Ok(value) => {
            response.headers_mut().insert(SESSION_HEADER, value);
            response
        }
        // Thirty-two hex digits are always a header value.
        Err(_) => reply(internal_fault(None)),
    }
}

/// An MCP reply as the HTTP response, marked uncacheable.
fn reply(reply: HttpReply) -> Response<Full<Bytes>> {
    let (status, headers, body) = reply.into_parts();
    let mut response = Response::new(Full::new(Bytes::from(body.unwrap_or_default())));
    *response.status_mut() = status;
    let out = response.headers_mut();
    for (name, value) in &headers {
        out.append(name.clone(), value.clone());
    }
    if !out.contains_key(CACHE_CONTROL) {
        out.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    }
    if out.contains_key(CONTENT_TYPE) {
        out.insert(
            "x-content-type-options",
            HeaderValue::from_static("nosniff"),
        );
    }
    response
}
