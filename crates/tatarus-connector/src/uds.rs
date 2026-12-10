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
//! The wire protocol is JSON over HTTP/1.1 and has three operations:
//!
//! | Request | Meaning |
//! |---|---|
//! | `GET /records/{id}` | the internal read |
//! | `POST /records/{id}/notes` with `{"text", "key"}` | the reversible write |
//! | `DELETE /records/{id}/notes/{note}` | the operator's retraction |

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE};
use http::{HeaderValue, Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use tatarus_crypto::constant_time_eq;
use tatarus_net::{
    ClientError, PeerCredPolicy, ServerLimits, ShutdownReport, UdsClient, UdsError, UdsListener,
    UdsPeer, empty_response, json_response, read_limited_within, serve_uds,
};
use zeroize::Zeroizing;

use crate::backend::{BackendError, BackendFuture, BackendPort, MemoryBackend};
use crate::record::{Annotation, IdempotencyKey, NoteId, NoteText, Record, RecordId};

/// The largest body either side reads. A record at every bound
/// ([`crate::record::MAX_RECORD_BODY_BYTES`], [`crate::record::MAX_NOTES_PER_RECORD`])
/// serialises inside it.
pub const MAX_BODY_BYTES: usize = 64 * 1024;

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
    text: NoteText,
    key: IdempotencyKey,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ErrorBody {
    error: String,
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
    let handler = move |request: Request<Incoming>, _peer: UdsPeer| {
        let store = store.clone();
        let credential = credential.clone();
        async move { handle_backend(request, &store, &credential).await }
    };
    serve_uds(listener, policy, limits, handler, shutdown).await
}

async fn handle_backend(
    request: Request<Incoming>,
    store: &MemoryBackend,
    credential: &BackendCredential,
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
            match store.read(&id).await {
                Ok(record) => json(StatusCode::OK, &record),
                Err(e) => backend_error(e),
            }
        }
        (&Method::POST, ["records", id, "notes"]) => {
            let Ok(id) = RecordId::parse(id) else {
                return error(StatusCode::BAD_REQUEST, "bad_record_id");
            };
            let deadline = deadline_after(Duration::from_secs(10));
            let Ok(bytes) = read_limited_within(body, MAX_BODY_BYTES, deadline).await else {
                return error(StatusCode::PAYLOAD_TOO_LARGE, "body");
            };
            let Ok(write) = serde_json::from_slice::<WriteBody>(&bytes) else {
                return error(StatusCode::BAD_REQUEST, "bad_body");
            };
            match store.annotate(&id, write.text, write.key).await {
                Ok(annotation) => json(StatusCode::OK, &annotation),
                Err(e) => backend_error(e),
            }
        }
        (&Method::DELETE, ["records", id, "notes", note]) => {
            let (Ok(id), Ok(note)) = (RecordId::parse(id), note.parse::<u64>()) else {
                return error(StatusCode::BAD_REQUEST, "bad_path");
            };
            match store.retract(&id, NoteId(note)) {
                Ok(note) => json(StatusCode::OK, &note),
                Err(e) => backend_error(e),
            }
        }
        _ => empty_response(StatusCode::NOT_FOUND),
    }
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
        BackendError::Full => error(StatusCode::UNPROCESSABLE_ENTITY, "record_full"),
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

    async fn call<T: for<'de> Deserialize<'de>>(
        &self,
        method: Method,
        path: String,
        body: Option<Vec<u8>>,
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
        if body.is_some() {
            request = request.header(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        }
        let request = request
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|_| BackendError::Unavailable)?;
        let response =
            self.client
                .send(request, self.timeout)
                .await
                .map_err(|error| match error {
                    ClientError::AfterSend(_) if write => BackendError::OutcomeUnknown,
                    ClientError::AfterSend(_)
                    | ClientError::InvalidRequest(_)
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
            .map_err(|_| {
                if write {
                    BackendError::OutcomeUnknown
                } else {
                    BackendError::Unavailable
                }
            })?;
        match status {
            StatusCode::OK => serde_json::from_slice(&bytes).map_err(|_| BackendError::Malformed),
            StatusCode::NOT_FOUND => Err(BackendError::NotFound),
            StatusCode::CONFLICT => Err(BackendError::Conflict),
            StatusCode::UNPROCESSABLE_ENTITY => Err(BackendError::Full),
            StatusCode::UNAUTHORIZED => Err(BackendError::Refused),
            _ => Err(BackendError::Malformed),
        }
    }
}

impl BackendPort for UdsBackend {
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        let path = format!("/records/{id}");
        Box::pin(async move { self.call(Method::GET, path, None, false).await })
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
    ) -> BackendFuture<'_, Annotation> {
        let path = format!("/records/{id}/notes");
        let body = serde_json::to_vec(&WriteBody { text, key }).ok();
        Box::pin(async move {
            let body = body.ok_or(BackendError::Unavailable)?;
            self.call(Method::POST, path, Some(body), true).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
