//! The connector's request handler: MCP over HTTP on a mutual-TLS listener.
//!
//! The handler is one function from a request and the peer the listener
//! authenticated to a response. It never fails: every fault is a fixed
//! refusal from `tatarus-mcp`, so a caller learns a reason code and nothing
//! about the connector's state.

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderName};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Body;
use tatarus_canon::{Object, Value};
use tatarus_core::{
    Clock, Namespace, OperationId, Reason, Refusal, Sha256Digest, Stage, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{PublicKey, b64url_decode_strict};
use tatarus_engine::VerifiedOperationEnvelope;
use tatarus_mcp::{
    HeaderBindings, HttpReply, Implementation, ImplementationError, Request as McpRequest,
    RequestId, Revision, SESSION_HEADER, ToolsCall, accepted_reply, classify, discover_reply,
    ping_reply, refusal_reply, result_reply,
};
use tatarus_net::{PeerIdentity, read_limited_within, strip_untrusted_headers};

use crate::auth::{AuthFailure, Authorized, Authorizer};
use crate::backend::{BackendError, BackendPort, WriteContext};
use crate::record::{IdempotencyKey, NoteText, Record, RecordId};
use crate::tools::{Tool, tools_list_result};

/// The one path the connector serves MCP on.
pub const MCP_PATH: &str = "/mcp";

/// HTTP header carrying a base64url-encoded DSSE-signed [`tatarus_engine::OperationEnvelope`]
/// verified cryptographically by [`CommitGuard`] (`#244`, `#245`).
pub const OPERATION_ENVELOPE_HEADER: &str = "x-tatarus-operation-envelope";

/// Maximum encoded byte length accepted for [`OPERATION_ENVELOPE_HEADER`].
const MAX_ENVELOPE_HEADER_BYTES: usize = 16 * 1024;
/// Maximum live operation envelopes retained by [`CommitGuard`].
const MAX_ENVELOPE_REPLAY_ENTRIES: usize = 100_000;

/// Computes the canonical preview digest of a [`Record`] for commit-time
/// optimistic-concurrency verification (`#245`).
///
/// # Errors
/// Returns `None` if canonical JSON encoding fails.
#[must_use]
pub fn record_preview_digest(record: &Record) -> Option<Sha256Digest> {
    record.preview_digest().ok()
}

#[derive(Debug, Default)]
struct EnvelopeReplayCache {
    seen: BTreeMap<(OperationId, Sha256Digest), UnixMillis>,
}

impl EnvelopeReplayCache {
    fn consume(
        &mut self,
        verified: &VerifiedOperationEnvelope,
        now: UnixMillis,
    ) -> Result<(), Refusal> {
        let env = verified.envelope();
        if now >= env.expires_at() {
            return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
        }
        let key = (env.operation_id().clone(), env.envelope_digest());
        if self.seen.contains_key(&key) {
            return Err(Refusal::new(Reason::PolicyDenied, Stage::Authorize));
        }
        if self.seen.len() >= MAX_ENVELOPE_REPLAY_ENTRIES {
            self.seen.retain(|_, exp| now < *exp);
            if self.seen.len() >= MAX_ENVELOPE_REPLAY_ENTRIES {
                return Err(AuthFailure::Overloaded.refusal());
            }
        }
        self.seen.insert(key, env.expires_at());
        Ok(())
    }

    fn release(&mut self, verified: &VerifiedOperationEnvelope) {
        let env = verified.envelope();
        let key = (env.operation_id().clone(), env.envelope_digest());
        if self.seen.get(&key) == Some(&env.expires_at()) {
            self.seen.remove(&key);
        }
    }
}

/// Commit-time verification guard enforcing cryptographically signed
/// [`tatarus_engine::OperationEnvelope`]s, single-use replay protection,
/// commit-time approval evidence binding, and optimistic-concurrency preview
/// preconditions on writes (`#244`, `#245`).
pub struct CommitGuard {
    signers: Vec<PublicKey>,
    replay: Mutex<EnvelopeReplayCache>,
}

impl std::fmt::Debug for CommitGuard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CommitGuard")
            .field("signers", &self.signers.len())
            .finish_non_exhaustive()
    }
}

impl CommitGuard {
    /// Builds a commit guard verifying DSSE-signed operation envelopes signed
    /// by any key in `signers`.
    ///
    /// The second argument remains for compatibility. Every annotation now
    /// requires matching approval and preview digests in both signatures,
    /// even if a legacy caller passes `false`.
    #[must_use]
    pub fn new(signers: Vec<PublicKey>, _require_approval_evidence: bool) -> Self {
        Self {
            signers,
            replay: Mutex::new(EnvelopeReplayCache::default()),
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
    // Embedded use still requires a signed operation, approval and preview.
    Backend,
    ReadOnly,
    Exact(Arc<tatarus_token_service::annotation::AnnotationGrant>),
}

impl Connector {
    /// In the deployed pilot, require a current task in addition to the signed
    /// operation and approval. Supplying no task disables writes entirely.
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
    /// and reads time from `clock`. Embedded writes require a verified operation,
    /// approval and preview. The binary also calls [`Self::with_annotation_task`].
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
        if parts.uri.path() != MCP_PATH || parts.uri.query().is_some() {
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
        self.dispatch(&parts.uri, &headers, &body, peer).await
    }

    async fn dispatch(
        &self,
        uri: &http::Uri,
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
                // Discovery can use the listener's network address. An absolute
                // tool target must be this resource. Origin-form requests reach
                // only the fixed resource on this listener.
                if uri.authority().is_some()
                    && uri != self.authorizer.resource().resource_uri().as_str()
                {
                    return plain(StatusCode::NOT_FOUND);
                }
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

    // Both first use and journal lookup require the same exact task. The
    // resource enforces the earliest signed deadline at commit.
    fn write_context(
        &self,
        authorized: &mut Authorized,
        peer: &PeerIdentity,
        headers: &HeaderMap,
        body: &[u8],
    ) -> Result<(WriteContext, Option<VerifiedOperationEnvelope>), Refusal> {
        let mut context = authorized
            .write
            .take()
            .ok_or_else(|| AuthFailure::InvalidToken.refusal())?;
        let denied = || Refusal::new(Reason::PolicyDenied, Stage::Authorize);
        match &self.writes {
            WritePolicy::Backend => {}
            WritePolicy::ReadOnly => return Err(denied()),
            WritePolicy::Exact(grant) => {
                let task = grant.task();
                let usage = tatarus_token_service::annotation::AnnotationUse {
                    subject: &authorized.sub,
                    txn: &authorized.txn,
                    actor: authorized.actor.as_ref().ok_or_else(denied)?,
                    audience: self.authorizer.resource().resource_uri(),
                    gateway: peer.certificate_thumbprint(),
                    request: &context.evidence().request_digest,
                };
                if task.tenant != authorized.tenant
                    || task.pin != authorized.binding.tool_pin
                    || task.pod != authorized.pod
                    || !grant.covers(&usage, self.clock.now())
                {
                    return Err(denied());
                }
                context.0.expires_at = context.0.expires_at.min(task.expires);
            }
        }
        let verified_envelope = if let Some(guard) = &self.commit_guard {
            Some(self.verify_commit_guard(guard, headers, body, authorized, &mut context)?)
        } else {
            None
        };
        Ok((context, verified_envelope))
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
        // Single-use jti replay spend happens only after pre-commit checks pass
        // so a pre-commit refusal cannot poison jti into resolve-only mode.
        let mut pending = match self
            .authorizer
            .verify(headers, peer, tool, body, self.clock.now())
        {
            Ok(pending) => pending,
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
        let attribution = crate::backend::ArrivalAttribution {
            operation: pending.authorized.operation.clone(),
            txn: pending.authorized.txn.clone(),
            request_digest: pending.authorized.request_digest,
            audience: self.authorizer.resource().resource_uri().clone(),
            gateway: peer.spiffe_id().clone(),
            gateway_pod: peer.pod_uid().cloned(),
            gateway_thumbprint: *peer.certificate_thumbprint(),
        };
        tracing::info!(
            tool = tool.name(),
            operation = %attribution.operation,
            txn = %attribution.txn,
            audience = %attribution.audience,
            gateway = %attribution.gateway,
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
                let authorized = match self.authorizer.spend(pending, self.clock.now()) {
                    Ok(authorized) => authorized,
                    Err(failure) => return refusal_reply(Some(&id), &failure.refusal()),
                };
                match self.backend.read_attributed(&record_id, &attribution).await {
                    Ok(record) => tool_result(&id, &record, false),
                    Err(error) => {
                        // Nothing was read, so the credential may be used
                        // again. After any other failure the call had been
                        // sent, and a second one could be a second read.
                        if matches!(error, BackendError::Unavailable | BackendError::Refused) {
                            self.authorizer.unspend_if(&authorized, || {});
                        }
                        backend_failure(&id, error, authorized.operation)
                    }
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
                let (context, verified_envelope) =
                    match self.write_context(&mut pending.authorized, peer, headers, body) {
                        Ok(parts) => parts,
                        Err(refusal) => return refusal_reply(Some(&id), &refusal),
                    };
                // Always lock the credential cache before the envelope cache.
                // No lock is held while contacting the backend.
                let consume = || -> Result<(), Refusal> {
                    if let (Some(guard), Some(envelope)) = (&self.commit_guard, &verified_envelope)
                    {
                        let mut cache = guard.replay.lock().map_err(|_| {
                            Refusal::new(Reason::DependencyUnavailable, Stage::Authorize)
                                .with_retry_after_secs(1)
                        })?;
                        cache.consume(envelope, self.clock.now())?;
                    }
                    Ok(())
                };
                let authorized = match self.authorizer.spend_if(pending, self.clock.now(), consume)
                {
                    Ok(authorized) => authorized,
                    Err(refusal) => return refusal_reply(Some(&id), &refusal),
                };
                // A retry cannot dispatch again, including after a lost reply.
                // No matching commit may still mean that the first call is in flight.
                let result = if authorized.resolve_only {
                    self.backend
                        .resolve(&authorized.operation)
                        .await
                        .and_then(|entry| entry.replay(&record_id, &note, &key, context.evidence()))
                        .map_err(|_| BackendError::OutcomeUnknown)
                } else {
                    self.backend
                        .annotate_attributed(&record_id, note, key, &context, &attribution)
                        .await
                };
                match result {
                    Ok(annotation) => tool_result(&id, &annotation, false),
                    Err(error) => {
                        // Only pre-send / pre-handler transport refusals
                        // (`Unavailable`, `Refused`) guarantee zero backend
                        // mutation occurred and return `503 Retry-After: 1`;
                        // release the single-use `jti` and operation envelope
                        // so the caller's retry succeeds.
                        if !authorized.resolve_only
                            && matches!(error, BackendError::Unavailable | BackendError::Refused)
                        {
                            self.authorizer.unspend_if(&authorized, || {
                                if let (Some(guard), Some(envelope)) =
                                    (&self.commit_guard, &verified_envelope)
                                    && let Ok(mut cache) = guard.replay.lock()
                                {
                                    cache.release(envelope);
                                }
                            });
                        }
                        backend_failure(&id, error, authorized.operation)
                    }
                }
            }
        }
    }

    fn verify_commit_guard(
        &self,
        guard: &CommitGuard,
        headers: &HeaderMap,
        body: &[u8],
        authorized: &Authorized,
        context: &mut WriteContext,
    ) -> Result<VerifiedOperationEnvelope, Refusal> {
        let denied = || Refusal::new(Reason::PolicyDenied, Stage::Authorize);
        let mut values = headers.get_all(OPERATION_ENVELOPE_HEADER).iter();
        let encoded = values
            .next()
            .filter(|_| values.next().is_none())
            .and_then(|value| value.to_str().ok())
            .filter(|text| !text.is_empty() && text.len() <= MAX_ENVELOPE_HEADER_BYTES)
            .ok_or_else(denied)?;
        let decoded = b64url_decode_strict(encoded).map_err(|_| denied())?;
        let dsse_env: Envelope = serde_json::from_slice(&decoded).map_err(|_| denied())?;
        let verified = VerifiedOperationEnvelope::verify(
            &dsse_env,
            &guard.signers,
            self.authorizer.resource().resource_uri(),
            body,
            self.clock.now(),
        )
        .map_err(|_| denied())?;
        // The second signature can only narrow the signed delegation. Check
        // the complete policy set against the same generation used for OAuth.
        let envelope = verified.envelope();
        let platform = Namespace::parse("platform").map_err(|_| denied())?;
        let mut versions = BTreeMap::from([(platform, envelope.floor_version().0)]);
        for (team, version) in envelope.team_versions() {
            if versions.insert(team.clone(), version.0).is_some() {
                return Err(denied());
            }
        }
        let op = &authorized.binding;
        if envelope.operation_id() != &op.operation_id
            || Some(envelope.principal()) != authorized.actor.as_ref()
            || envelope.backend() != &op.backend
            || envelope.tool() != &op.tool
            || envelope.registry_version() != op.registry_version
            || versions != op.policy_bundle_versions
            || envelope.approval_digest() != Some(context.evidence().approval_h)
            || envelope.expected_preview_digest() != Some(context.evidence().expected_preview)
        {
            return Err(denied());
        }
        // A committed note already changed the preview. Only the resource
        // can compare it atomically with a write or resolve a journal entry.
        context.0.expires_at = context.0.expires_at.min(envelope.expires_at());
        Ok(verified)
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

fn backend_failure(id: &RequestId, error: BackendError, operation: OperationId) -> HttpReply {
    match error {
        // The caller's own mistakes are tool errors: it can act on them.
        BackendError::NotFound => tool_error(id, "record_not_found"),
        BackendError::Conflict => tool_error(id, "idempotency_key_conflict"),
        BackendError::Full => tool_error(id, "record_full"),
        BackendError::StalePreview => tool_error(id, "stale_preview"),
        BackendError::Expired => refusal_reply(Some(id), &AuthFailure::InvalidToken.refusal()),
        // The store remembers what this process does not: an earlier or a
        // second connector used the credential.
        BackendError::Spent => {
            tracing::warn!(%operation, "the record store has already taken this operation");
            refusal_reply(Some(id), &AuthFailure::InvalidToken.refusal())
        }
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
                &Refusal::new(Reason::OutcomeUnknown, Stage::Dispatch).with_operation(operation),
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
