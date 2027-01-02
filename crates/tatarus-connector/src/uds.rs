//! The backend behind a Unix socket.
//!
//! The backend process listens on a socket only the connector's user may
//! open, and accepts a connection only from a process the kernel reports as
//! that user ([`tatarus_net::PeerCredPolicy`]). On top of that it requires
//! the backend credential on every request. The credential is loaded by the
//! connector from a file only it can read, is held in wiping memory, and
//! goes nowhere but this socket: not into a token, a tool result or a log.
//!
//! The agent and the proxy run as other users, in other pods or on other
//! hosts, and have no path to the socket. That is RC-1's "backend not
//! reachable from the agent or from the proxy" on one machine.
//!
//! The wire protocol is JSON over HTTP/1.1 and has four operations:
//!
//! | Request | Meaning |
//! |---|---|
//! | `GET /records/{id}` | the internal read |
//! | `POST /records/{id}/notes` with `{"text", "key", "evidence"}` | the reversible write |
//! | `GET /commits/{operation}` | the resource's own commit, including retractions |
//! | `DELETE /records/{id}/notes/{note}` | the operator's retraction |
//!
//! The store uses an operation up when it reads a record or commits a write
//! for it, or refuses its write as full, stale or expired. A later call for
//! it never reads or commits anew: 410 answers a repeated read, and a
//! repeated write that would otherwise pass. The exact replay of a committed
//! write returns its commit.

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::OperationId;
use tatarus_crypto::{b64url_decode_strict, b64url_encode, constant_time_eq};
use tatarus_net::{
    ClientError, PeerCredPolicy, ServerLimits, ShutdownReport, UdsClient, UdsError, UdsListener,
    UdsPeer, empty_response, json_response, read_limited_within, serve_uds,
};
use zeroize::Zeroizing;

use crate::backend::{
    ArrivalAttribution, BackendError, BackendFuture, BackendPort, CommitEvidence, JournalEntry,
    MemoryBackend, WriteContext,
};
use crate::record::{Annotation, IdempotencyKey, NoteId, NoteText, Record, RecordId};

/// The largest body either side reads. A record at every bound
/// ([`crate::record::MAX_RECORD_BODY_BYTES`], [`crate::record::MAX_NOTES_PER_RECORD`])
/// serialises inside it.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

/// Authenticated connector-to-backend UDS header carrying verified call
/// attribution (canonical RFC 8785 JSON, strict unpadded base64url).
pub const ARRIVAL_ATTRIBUTION_HEADER: &str = "x-tatarus-arrival-attribution";

const MAX_ATTRIBUTION_HEADER_BYTES: usize = 2048;
const ATTRIBUTION_JSON_LIMITS: Limits = Limits::new(1536, 4, 16);

/// Options controlling the backend Unix socket server.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BackendServerOptions {
    /// When true, refuse any `GET /records/{id}` or `POST /records/{id}/notes`
    /// request that does not carry a valid `x-tatarus-arrival-attribution`
    /// header.
    pub require_attribution: bool,
}

/// Why a credential is not acceptable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CredentialError {
    /// Shorter than 32 bytes.
    #[error("the backend credential is shorter than 32 bytes")]
    TooShort,
    /// Longer than 512 bytes.
    #[error("the backend credential is longer than 512 bytes")]
    TooLong,
    /// A byte that is not printable ASCII, or a space.
    #[error("the backend credential has a character outside printable ASCII")]
    Character,
}

/// The credential the backend requires and only the connector holds.
///
/// Its bytes are wiped when it is dropped, and its `Debug` form shows nothing.
#[derive(Clone)]
pub struct BackendCredential(Zeroizing<String>);

impl std::fmt::Debug for BackendCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("BackendCredential(redacted)")
    }
}

impl BackendCredential {
    /// Parses a credential: 32 to 512 bytes of printable ASCII without
    /// spaces. Trailing newlines, as a file holds, are removed first.
    ///
    /// # Errors
    /// [`CredentialError`] when the text is outside those bounds.
    pub fn parse(text: &str) -> Result<Self, CredentialError> {
        let text = text.trim_end_matches(['\n', '\r']);
        if text.len() < 32 {
            return Err(CredentialError::TooShort);
        }
        if text.len() > 512 {
            return Err(CredentialError::TooLong);
        }
        if !text.bytes().all(|b| b.is_ascii_graphic()) {
            return Err(CredentialError::Character);
        }
        Ok(Self(Zeroizing::new(text.to_owned())))
    }

    fn header_value(&self) -> Result<HeaderValue, http::header::InvalidHeaderValue> {
        let mut text = Zeroizing::new(String::with_capacity(self.0.len().saturating_add(7)));
        text.push_str("Bearer ");
        text.push_str(&self.0);
        HeaderValue::from_str(&text)
    }

    /// Whether `presented` is this credential, compared in constant time.
    fn matches(&self, presented: &str) -> bool {
        constant_time_eq(self.0.as_bytes(), presented.as_bytes())
    }
}

/// `now + after`, or now itself if the addition overflows, which only makes
/// the deadline earlier.
fn deadline_after(after: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(after).unwrap_or(now)
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriteBody {
    evidence: CommitEvidence,
    text: NoteText,
    key: IdempotencyKey,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    error: String,
}

fn encode_attribution_header(
    attribution: &ArrivalAttribution,
) -> Result<HeaderValue, BackendError> {
    let canonical = canonical_bytes_of(attribution).map_err(|_| BackendError::Unavailable)?;
    if canonical.len() > ATTRIBUTION_JSON_LIMITS.max_bytes {
        return Err(BackendError::Unavailable);
    }
    let encoded = b64url_encode(&canonical);
    if encoded.len() > MAX_ATTRIBUTION_HEADER_BYTES {
        return Err(BackendError::Unavailable);
    }
    HeaderValue::from_str(&encoded).map_err(|_| BackendError::Unavailable)
}

fn decode_attribution_header(headers: &HeaderMap) -> Result<Option<ArrivalAttribution>, ()> {
    let header_name = HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER);
    let mut values = headers.get_all(&header_name).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    // Refuse duplicate attribution headers to prevent smuggling or parser drift.
    if values.next().is_some() {
        return Err(());
    }
    let raw_str = first.to_str().map_err(|_| ())?;
    if raw_str.is_empty() || raw_str.len() > MAX_ATTRIBUTION_HEADER_BYTES {
        return Err(());
    }
    let decoded = b64url_decode_strict(raw_str).map_err(|_| ())?;
    if decoded.len() > ATTRIBUTION_JSON_LIMITS.max_bytes {
        return Err(());
    }
    let attribution: ArrivalAttribution =
        parse_as(&decoded, &ATTRIBUTION_JSON_LIMITS).map_err(|_| ())?;
    let canonical = canonical_bytes_of(&attribution).map_err(|_| ())?;
    if canonical.as_slice() != decoded.as_slice() {
        return Err(());
    }
    Ok(Some(attribution))
}

// ---------------------------------------------------------------------------
// The backend process
// ---------------------------------------------------------------------------

/// Serves `store` on `listener` until `shutdown` resolves.
///
/// A connection from a peer process `policy` does not permit is closed
/// before a byte is read. A request without the credential is refused with
/// 401 and nothing else is read from it.
///
/// # Errors
/// As [`serve_uds`].
pub async fn serve_backend<S>(
    listener: UdsListener,
    policy: PeerCredPolicy,
    limits: ServerLimits,
    store: Arc<MemoryBackend>,
    credential: Arc<BackendCredential>,
    shutdown: S,
) -> Result<ShutdownReport, UdsError>
where
    S: Future<Output = ()>,
{
    serve_backend_with_options(
        listener,
        policy,
        limits,
        store,
        credential,
        BackendServerOptions::default(),
        shutdown,
    )
    .await
}

/// Serves `store` on `listener` with explicit [`BackendServerOptions`].
///
/// # Errors
/// As [`serve_uds`].
pub async fn serve_backend_with_options<S>(
    listener: UdsListener,
    policy: PeerCredPolicy,
    limits: ServerLimits,
    store: Arc<MemoryBackend>,
    credential: Arc<BackendCredential>,
    options: BackendServerOptions,
    shutdown: S,
) -> Result<ShutdownReport, UdsError>
where
    S: Future<Output = ()>,
{
    let handler = move |request: Request<Incoming>, _peer: UdsPeer| {
        let store = store.clone();
        let credential = credential.clone();
        async move { handle_backend(request, &store, &credential, options).await }
    };
    serve_uds(listener, policy, limits, handler, shutdown).await
}

async fn handle_backend(
    request: Request<Incoming>,
    store: &Arc<MemoryBackend>,
    credential: &BackendCredential,
    options: BackendServerOptions,
) -> Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    let presented = parts
        .headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "));
    if !presented.is_some_and(|p| credential.matches(p)) {
        return empty_response(StatusCode::UNAUTHORIZED);
    }
    let segments: Vec<&str> = parts
        .uri
        .path()
        .trim_start_matches('/')
        .split('/')
        .collect();
    match (&parts.method, segments.as_slice()) {
        (&Method::GET, ["records", id]) => {
            let Ok(id) = RecordId::parse(id) else {
                return error(StatusCode::BAD_REQUEST, "bad_record_id");
            };
            let Ok(attribution) = decode_attribution_header(&parts.headers) else {
                return error(StatusCode::BAD_REQUEST, "bad_attribution");
            };
            if options.require_attribution && attribution.is_none() {
                return error(StatusCode::BAD_REQUEST, "missing_attribution");
            }
            at_store(store, move |store| {
                store.read_attributed_now(&id, attribution.as_ref())
            })
            .await
        }
        (&Method::GET, ["commits", operation]) => {
            let Ok(operation) = OperationId::parse(operation) else {
                return error(StatusCode::BAD_REQUEST, "bad_operation");
            };
            at_store(store, move |store| {
                store.commit(&operation).ok_or(BackendError::NotFound)
            })
            .await
        }
        (&Method::POST, ["records", id, "notes"]) => {
            let Ok(id) = RecordId::parse(id) else {
                return error(StatusCode::BAD_REQUEST, "bad_record_id");
            };
            let Ok(attribution) = decode_attribution_header(&parts.headers) else {
                return error(StatusCode::BAD_REQUEST, "bad_attribution");
            };
            if options.require_attribution && attribution.is_none() {
                return error(StatusCode::BAD_REQUEST, "missing_attribution");
            }
            let deadline = deadline_after(Duration::from_secs(10));
            let Ok(bytes) = read_limited_within(body, MAX_BODY_BYTES, deadline).await else {
                return error(StatusCode::PAYLOAD_TOO_LARGE, "body");
            };
            let Ok(write) = serde_json::from_slice::<WriteBody>(&bytes) else {
                return error(StatusCode::BAD_REQUEST, "bad_body");
            };
            if let Some(attr) = &attribution
                && (attr.operation != write.evidence.operation
                    || attr.request_digest != write.evidence.request_digest)
            {
                return error(StatusCode::BAD_REQUEST, "attribution_mismatch");
            }
            let context = WriteContext(write.evidence);
            at_store(store, move |store| {
                store.annotate_attributed_now(
                    &id,
                    write.text,
                    write.key,
                    &context,
                    attribution.as_ref(),
                )
            })
            .await
        }
        (&Method::DELETE, ["records", id, "notes", note]) => {
            let (Ok(id), Ok(note)) = (RecordId::parse(id), note.parse::<u64>()) else {
                return error(StatusCode::BAD_REQUEST, "bad_path");
            };
            at_store(store, move |store| store.retract(&id, NoteId(note))).await
        }
        _ => empty_response(StatusCode::NOT_FOUND),
    }
}

// A durable commit waits for the filesystem. Do not block the async
// listener or cancel a transaction when the connector drops the response.
async fn at_store<T: Serialize>(
    store: &Arc<MemoryBackend>,
    call: impl FnOnce(&MemoryBackend) -> Result<T, BackendError> + Send + 'static,
) -> Response<Full<Bytes>> {
    let store = store.clone();
    tokio::task::spawn_blocking(move || match call(&store) {
        Ok(value) => json(StatusCode::OK, &value),
        Err(error) => backend_error(error),
    })
    .await
    .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

fn json<T: Serialize>(status: StatusCode, value: &T) -> Response<Full<Bytes>> {
    match serde_json::to_vec(value) {
        Ok(bytes) => json_response(status, bytes),
        Err(_) => empty_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

fn error(status: StatusCode, code: &str) -> Response<Full<Bytes>> {
    json(
        status,
        &ErrorBody {
            error: code.to_owned(),
        },
    )
}

fn backend_error(e: BackendError) -> Response<Full<Bytes>> {
    match e {
        BackendError::NotFound => error(StatusCode::NOT_FOUND, "not_found"),
        BackendError::Conflict => error(StatusCode::CONFLICT, "conflict"),
        BackendError::StalePreview => error(StatusCode::PRECONDITION_FAILED, "stale_preview"),
        BackendError::Expired => error(StatusCode::FORBIDDEN, "expired"),
        BackendError::Full => error(StatusCode::UNPROCESSABLE_ENTITY, "record_full"),
        BackendError::Spent => error(StatusCode::GONE, "spent"),
        BackendError::Refused
        | BackendError::Malformed
        | BackendError::Unavailable
        | BackendError::OutcomeUnknown => empty_response(StatusCode::INTERNAL_SERVER_ERROR),
    }
}

// ---------------------------------------------------------------------------
// The connector's side
// ---------------------------------------------------------------------------

/// The backend as the connector reaches it: over the socket, as the expected
/// user, with the credential.
#[derive(Debug, Clone)]
pub struct UdsBackend {
    client: UdsClient,
    credential: Arc<BackendCredential>,
    timeout: Duration,
}

impl UdsBackend {
    /// A backend at `socket`, served by a process `server` permits.
    #[must_use]
    pub fn new(
        socket: impl Into<std::path::PathBuf>,
        server: PeerCredPolicy,
        credential: BackendCredential,
    ) -> Self {
        Self {
            client: UdsClient::new(socket, server),
            credential: Arc::new(credential),
            timeout: Duration::from_secs(5),
        }
    }

    /// The same, with another per-call timeout.
    #[must_use]
    pub const fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Read the resource's own commit, even when the note was later
    /// retracted. A missing row might still be an in-flight write.
    ///
    /// # Errors
    /// [`BackendError::NotFound`] when there is no such commit yet, or a
    /// transport or protocol error when the lookup could not be verified.
    pub async fn commit(&self, operation: &OperationId) -> Result<JournalEntry, BackendError> {
        let entry: JournalEntry = self
            .call(
                Method::GET,
                format!("/commits/{operation}"),
                None,
                None,
                false,
            )
            .await?;
        if entry.evidence.operation != *operation {
            return Err(BackendError::Malformed);
        }
        Ok(entry)
    }

    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: String,
        body: Option<Vec<u8>>,
        attribution: Option<&ArrivalAttribution>,
        write: bool,
    ) -> Result<T, BackendError> {
        let credential = self
            .credential
            .header_value()
            .map_err(|_| BackendError::Unavailable)?;
        let mut request = Request::builder()
            .method(method)
            .uri(path)
            .header(AUTHORIZATION, credential);
        if let Some(attr) = attribution {
            request = request.header(
                HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
                encode_attribution_header(attr)?,
            );
        }
        if body.is_some() {
            request = request.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        let request = request
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|_| BackendError::Unavailable)?;
        // The store may have acted on a call whose answer is lost.
        let lost = || {
            if write {
                BackendError::OutcomeUnknown
            } else {
                BackendError::Malformed
            }
        };
        let response =
            self.client
                .send(request, self.timeout)
                .await
                .map_err(|error| match error {
                    ClientError::AfterSend(_) => lost(),
                    ClientError::InvalidRequest(_)
                    | ClientError::AddressDenied { .. }
                    | ClientError::Connect(_)
                    | ClientError::Handshake(_)
                    | ClientError::IdentityMismatch(_)
                    | ClientError::PeerCredentials
                    | ClientError::DeadlineBeforeSend
                    | ClientError::ClosedBeforeSend(_) => BackendError::Unavailable,
                })?;
        let status = response.status();
        let deadline = deadline_after(self.timeout);
        let bytes = read_limited_within(response.into_body(), MAX_BODY_BYTES, deadline)
            .await
            .map_err(|_| lost())?;
        match status {
            StatusCode::OK => serde_json::from_slice(&bytes).map_err(|_| BackendError::Malformed),
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            StatusCode::CONFLICT => Err(BackendError::Conflict),
            StatusCode::PRECONDITION_FAILED => Err(BackendError::StalePreview),
            StatusCode::FORBIDDEN => Err(BackendError::Expired),
            StatusCode::UNPROCESSABLE_ENTITY => Err(BackendError::Full),
            StatusCode::GONE => Err(BackendError::Spent),
            StatusCode::UNAUTHORIZED => Err(BackendError::Refused),
            _ => Err(BackendError::Malformed),
        }
    }

    fn send_annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
        attribution: Option<ArrivalAttribution>,
    ) -> BackendFuture<'_, Annotation> {
        let id = id.clone();
        let write = WriteBody {
            text,
            key,
            evidence: context.evidence().clone(),
        };
        Box::pin(async move {
            let path = format!("/records/{id}/notes");
            let body = serde_json::to_vec(&write).map_err(|_| BackendError::Unavailable)?;
            match self
                .call::<Annotation>(Method::POST, path, Some(body), attribution.as_ref(), true)
                .await
            {
                Ok(result) if result.record == id => Ok(result),
                // After a lost or unreadable reply, never reissue the write.
                // Only the exact commit can turn an unknown into a success.
                Ok(_) | Err(BackendError::OutcomeUnknown | BackendError::Malformed) => {
                    let entry = self
                        .commit(&write.evidence.operation)
                        .await
                        .map_err(|_| BackendError::OutcomeUnknown)?;
                    entry
                        .replay(&id, &write.text, &write.key, &write.evidence)
                        .map_err(|_| BackendError::OutcomeUnknown)
                }
                Err(error) => Err(error),
            }
        })
    }
}

impl BackendPort for UdsBackend {
    fn resolve(&self, operation: &OperationId) -> BackendFuture<'_, JournalEntry> {
        let operation = operation.clone();
        Box::pin(async move {
            self.commit(&operation)
                .await
                .map_err(|_| BackendError::OutcomeUnknown)
        })
    }

    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        let path = format!("/records/{id}");
        Box::pin(async move { self.call(Method::GET, path, None, None, false).await })
    }

    fn read_attributed(
        &self,
        id: &RecordId,
        attribution: &ArrivalAttribution,
    ) -> BackendFuture<'_, Record> {
        let path = format!("/records/{id}");
        let attribution = attribution.clone();
        Box::pin(async move {
            self.call(Method::GET, path, None, Some(&attribution), false)
                .await
        })
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
    ) -> BackendFuture<'_, Annotation> {
        self.send_annotate(id, text, key, context, None)
    }

    fn annotate_attributed(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
        attribution: &ArrivalAttribution,
    ) -> BackendFuture<'_, Annotation> {
        self.send_annotate(id, text, key, context, Some(attribution.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::Either;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tatarus_core::{Sha256Digest, UnixMillis};
    use tatarus_net::SocketMode;

    // Fail the HTTP body after the resource handled the write. This loses
    // the actual response without sleeping or relying on a short timeout.
    struct LostReply;

    impl hyper::body::Body for LostReply {
        type Data = Bytes;
        type Error = std::io::Error;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Ready(Some(Err(std::io::Error::other("reply lost"))))
        }
    }

    #[tokio::test]
    async fn a_lost_reply_is_resolved_only_from_the_matching_commit_without_a_second_write() {
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("backend.sock");
        let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
        let policy = PeerCredPolicy::current_process().unwrap();
        let credential = BackendCredential::parse(&"c".repeat(48)).unwrap();
        let client = UdsBackend::new(&socket, policy, credential.clone());
        let store = Arc::new(MemoryBackend::new());
        let id = RecordId::parse("example").unwrap();
        let record = Record {
            id: id.clone(),
            body: "invoice".into(),
            notes: Vec::new(),
        };
        let context = WriteContext::new(
            OperationId::from_random([1; 16]),
            Sha256Digest::from_bytes([2; 32]),
            record.preview_digest().unwrap(),
            Sha256Digest::from_bytes([3; 32]),
            UnixMillis(i64::MAX),
        );
        store.seed(record).unwrap();
        let writes = Arc::new(AtomicUsize::new(0));
        let lookups = Arc::new(AtomicUsize::new(0));
        let handler = {
            let store = store.clone();
            let writes = writes.clone();
            let lookups = lookups.clone();
            move |request: Request<Incoming>, _: UdsPeer| {
                let store = store.clone();
                let credential = credential.clone();
                let writes = writes.clone();
                let lookups = lookups.clone();
                async move {
                    if request.method() == Method::POST {
                        writes.fetch_add(1, Ordering::SeqCst);
                        let result = handle_backend(
                            request,
                            &store,
                            &credential,
                            BackendServerOptions::default(),
                        )
                        .await;
                        result.map(|_| Either::Left(LostReply))
                    } else {
                        lookups.fetch_add(1, Ordering::SeqCst);
                        handle_backend(
                            request,
                            &store,
                            &credential,
                            BackendServerOptions::default(),
                        )
                        .await
                        .map(Either::Right)
                    }
                }
            }
        };
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_uds(
            listener,
            policy,
            ServerLimits::default(),
            handler,
            async {
                stopped.await.ok();
            },
        ));
        let write = |note: &str, evidence: &WriteContext| {
            client.annotate(
                &id,
                NoteText::parse(note).unwrap(),
                IdempotencyKey::parse("key").unwrap(),
                evidence,
            )
        };
        let result = write("paid", &context).await.unwrap();
        assert!(result.replayed);
        assert_eq!(store.journal()[0].note.id, result.note);
        // A conflicting operation or an absent commit is not positive proof.
        assert_eq!(
            write("changed", &context).await,
            Err(BackendError::OutcomeUnknown)
        );
        let mut other = context;
        other.0.operation = OperationId::from_random([4; 16]);
        assert_eq!(
            write("paid", &other).await,
            Err(BackendError::OutcomeUnknown)
        );
        assert_eq!(store.journal().len(), 1);
        assert_eq!(writes.load(Ordering::SeqCst), 3);
        assert_eq!(lookups.load(Ordering::SeqCst), 3);
        stop.send(()).unwrap();
        server.await.unwrap().unwrap();
    }

    #[test]
    fn the_credential_is_bounded_and_never_shown() {
        let good = "a".repeat(40);
        let credential =
            BackendCredential::parse(&format!("{good}\n")).unwrap_or_else(|e| panic!("{e}"));
        assert!(credential.matches(&good));
        assert!(!credential.matches(&good[..39]));
        assert_eq!(format!("{credential:?}"), "BackendCredential(redacted)");
        assert!(matches!(
            BackendCredential::parse("short"),
            Err(CredentialError::TooShort)
        ));
        assert!(matches!(
            BackendCredential::parse(&"a".repeat(513)),
            Err(CredentialError::TooLong)
        ));
        assert!(matches!(
            BackendCredential::parse(&format!("{good} ")),
            Err(CredentialError::Character)
        ));
    }
}
