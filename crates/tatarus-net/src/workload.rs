//! The SPIFFE Workload API's X.509 credential stream over a local Unix socket.

use std::path::{Path, PathBuf};
use std::sync::Weak;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Request, StatusCode, header};
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use prost::Message;
use tatarus_core::SpiffeId;
use tokio::net::UnixStream;
use tokio::task::AbortHandle;
use zeroize::{Zeroize, Zeroizing};

use crate::{IdentityError, IdentitySource, PeerCredPolicy, UdsPeer, WorkloadIdentity};

const ENDPOINT: &str = "http://localhost/SpiffeWorkloadAPI/FetchX509SVID";
const MAX_RESPONSE_BYTES: usize = 1 << 20;
const GRPC_HEADER_BYTES: usize = 5;
const RECONNECT_DELAY: Duration = Duration::from_secs(1);
const RECONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Why the Workload API could not deliver the requested X.509-SVID.
#[derive(Debug, thiserror::Error)]
pub enum WorkloadApiError {
    /// The socket path must be absolute.
    #[error("the Workload API socket path must be absolute")]
    SocketPath,
    /// The local agent could not be reached or its stream stopped.
    #[error("the Workload API connection is unavailable")]
    Unavailable,
    /// The agent could not supply credentials within the deadline.
    #[error("the Workload API credential deadline elapsed")]
    Deadline,
    /// The agent refused the request or omitted the named identity.
    #[error("the expected SPIFFE identity is unavailable from the Workload API")]
    NotAuthorized,
    /// The agent returned an unexpected or incomplete gRPC message.
    #[error("the Workload API returned a malformed response")]
    Protocol,
    /// The agent delivered an X.509 certificate revocation list.
    #[error("the Workload API requires X.509 CRL enforcement")]
    RevocationList,
    /// The peer process on the Unix socket did not satisfy the configured
    /// `SO_PEERCRED` policy.
    #[error("the Workload API peer credentials did not satisfy the configured policy")]
    PeerCredentials,
    /// The selected credential failed local key or certificate validation.
    #[error("the Workload API returned invalid identity material")]
    Identity(#[from] IdentityError),
}

/// The peer-credential policy to apply when a caller names none: the current
/// process's UID, as [`WorkloadApi::connect`] applies it. There is no policy
/// that skips the check.
///
/// # Errors
/// [`WorkloadApiError::PeerCredentials`] when the kernel will not say which
/// user this process runs as, in which case no agent can be trusted either.
pub(crate) fn peer_policy_or_default(
    policy: Option<PeerCredPolicy>,
) -> Result<PeerCredPolicy, WorkloadApiError> {
    match policy {
        Some(policy) => Ok(policy),
        None => PeerCredPolicy::current_process().map_err(|_| WorkloadApiError::PeerCredentials),
    }
}

pub(crate) async fn connect_and_read(
    socket: &Path,
    expected: &SpiffeId,
    timeout: Duration,
    peer_policy: PeerCredPolicy,
) -> Result<(WorkloadApi, WorkloadIdentity), WorkloadApiError> {
    tokio::time::timeout(timeout, async {
        WorkloadApi::connect_with_peer_policy(socket, peer_policy)
            .await?
            .next_identity(expected)
            .await
    })
    .await
    .map_err(|_| WorkloadApiError::Deadline)?
}

pub(crate) async fn follow(
    source: Weak<IdentitySource>,
    socket: PathBuf,
    expected: SpiffeId,
    stream: WorkloadApi,
    peer_policy: PeerCredPolicy,
) {
    let mut stream = Some(stream);
    loop {
        let update = if let Some(open) = stream.take() {
            let Some(identity) = source.upgrade() else {
                return;
            };
            let remaining = identity.current().not_after().since(identity.clock().now());
            drop(identity);
            tokio::time::timeout(
                remaining.max(RECONNECT_DELAY),
                open.next_identity(&expected),
            )
            .await
            .unwrap_or(Err(WorkloadApiError::Deadline))
        } else {
            tokio::time::sleep(RECONNECT_DELAY).await;
            connect_and_read(&socket, &expected, RECONNECT_TIMEOUT, peer_policy).await
        };
        let Some(identity) = source.upgrade() else {
            return;
        };
        match update {
            Ok((next, credentials)) => {
                stream = Some(next);
                if let Err(error) = identity.replace_workload(credentials) {
                    if matches!(error, IdentityError::NotYetValid)
                        && identity.presentable().is_some()
                    {
                        tracing::warn!(
                            %error,
                            "Workload API credential not yet valid; retaining active identity"
                        );
                    } else {
                        identity.withdraw_workload();
                        tracing::warn!(%error, "Workload API credential refused");
                    }
                }
            }
            Err(WorkloadApiError::Unavailable | WorkloadApiError::Deadline) => {}
            Err(ref error)
                if matches!(
                    error,
                    WorkloadApiError::Identity(IdentityError::NotYetValid)
                ) && identity.presentable().is_some() =>
            {
                tracing::warn!(
                    %error,
                    "Workload API credential not yet valid; retaining active identity"
                );
            }
            Err(error) => {
                identity.withdraw_workload();
                tracing::warn!(%error, "Workload API credential withdrawn");
            }
        }
    }
}

/// A live X.509-SVID stream. Dropping it closes the Unix connection.
pub struct WorkloadApi {
    body: Incoming,
    pending: Bytes,
    _connection: Connection,
}

impl WorkloadApi {
    /// Opens the local agent's X.509-SVID stream, checking that the process
    /// on the socket runs as the current process's user (`AG-AUD-052`).
    /// Where `spire-agent` runs under a dedicated UID, call
    /// [`Self::connect_with_peer_policy`] with that UID and GID.
    ///
    /// # Errors
    /// Fails on an unusable local socket, an `SO_PEERCRED` mismatch, or an
    /// invalid gRPC response.
    pub async fn connect(socket: &Path) -> Result<Self, WorkloadApiError> {
        Self::connect_with_peer_policy(socket, peer_policy_or_default(None)?).await
    }

    /// Opens the local agent's X.509-SVID stream, after checking the kernel's
    /// `SO_PEERCRED` credentials of the process on the socket against
    /// `peer_policy`. The check comes before the HTTP/2 preface, so a process
    /// that is not the agent is sent nothing.
    ///
    /// There is no way to open the stream without a policy. A test that runs
    /// a fake agent in its own process uses [`Self::connect`], which the
    /// process's own user satisfies.
    ///
    /// # Errors
    /// Fails on an unusable local socket, an `SO_PEERCRED` mismatch, or an
    /// invalid gRPC response.
    pub async fn connect_with_peer_policy(
        socket: &Path,
        peer_policy: PeerCredPolicy,
    ) -> Result<Self, WorkloadApiError> {
        if !socket.is_absolute() {
            return Err(WorkloadApiError::SocketPath);
        }
        let socket = UnixStream::connect(socket)
            .await
            .map_err(|_| WorkloadApiError::Unavailable)?;
        let peer = UdsPeer::of(&socket).map_err(|_| WorkloadApiError::PeerCredentials)?;
        if !peer_policy.permits(&peer) {
            return Err(WorkloadApiError::PeerCredentials);
        }
        let (mut sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(socket))
            .await
            .map_err(|_| WorkloadApiError::Unavailable)?;
        let connection = Connection(tokio::spawn(connection).abort_handle());
        let request = Request::post(ENDPOINT)
            .header(header::CONTENT_TYPE, "application/grpc")
            .header(header::TE, "trailers")
            .header("workload.spiffe.io", "true")
            .body(Full::new(Bytes::from_static(&[0; GRPC_HEADER_BYTES])))
            .map_err(|_| WorkloadApiError::Protocol)?;
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| WorkloadApiError::Unavailable)?;
        let (parts, body) = response.into_parts();
        let stream = Self {
            body,
            pending: Bytes::new(),
            _connection: connection,
        };
        if parts.status != StatusCode::OK || !grpc_content_type(&parts.headers) {
            return Err(WorkloadApiError::Protocol);
        }
        if parts.headers.contains_key("grpc-status") {
            return Err(grpc_end(&parts.headers));
        }
        Ok(stream)
    }

    /// Reads the exact identity from a complete Workload API snapshot.
    /// The snapshot's local trust-domain bundle and matching private key are
    /// imported in memory. Cancellation drops the stream, so a partial
    /// message can never be mistaken for a new snapshot.
    /// # Errors
    /// Fails if the expected identity is absent or ambiguous, the message is
    /// too large or malformed, or the key and certificate do not match.
    pub async fn next_identity(
        mut self,
        expected: &SpiffeId,
    ) -> Result<(Self, WorkloadIdentity), WorkloadApiError> {
        let mut header = Vec::with_capacity(GRPC_HEADER_BYTES);
        self.read_exactly(&mut header, GRPC_HEADER_BYTES).await?;
        let [0, a, b, c, d] = header.as_slice() else {
            return Err(WorkloadApiError::Protocol);
        };
        let length = usize::try_from(u32::from_be_bytes([*a, *b, *c, *d]))
            .map_err(|_| WorkloadApiError::Protocol)?;
        if length == 0 || length > MAX_RESPONSE_BYTES {
            return Err(WorkloadApiError::Protocol);
        }
        let mut document = Zeroizing::new(Vec::with_capacity(length));
        self.read_exactly(&mut document, length).await?;
        let update =
            Snapshot::decode(document.as_slice()).map_err(|_| WorkloadApiError::Protocol)?;
        let identity = update.identity(expected)?;
        Ok((self, identity))
    }

    async fn read_exactly(
        &mut self,
        output: &mut Vec<u8>,
        length: usize,
    ) -> Result<(), WorkloadApiError> {
        while output.len() < length {
            if self.pending.is_empty() {
                let frame = self
                    .body
                    .frame()
                    .await
                    .ok_or(WorkloadApiError::Unavailable)?
                    .map_err(|_| WorkloadApiError::Unavailable)?;
                self.pending = match frame.into_data() {
                    Ok(data) => data,
                    Err(frame) => {
                        let trailers = frame
                            .into_trailers()
                            .map_err(|_| WorkloadApiError::Protocol)?;
                        return Err(grpc_end(&trailers));
                    }
                };
            }
            let count = length.saturating_sub(output.len()).min(self.pending.len());
            output.extend_from_slice(&self.pending.split_to(count));
        }
        Ok(())
    }
}

struct Connection(AbortHandle);

impl Drop for Connection {
    fn drop(&mut self) {
        self.0.abort();
    }
}

fn grpc_content_type(headers: &HeaderMap) -> bool {
    let value = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok());
    matches!(value, Some("application/grpc" | "application/grpc+proto"))
}

fn grpc_end(headers: &HeaderMap) -> WorkloadApiError {
    match headers.get("grpc-status").map(http::HeaderValue::as_bytes) {
        Some(b"7" | b"16") => WorkloadApiError::NotAuthorized,
        Some(b"0" | b"14") => WorkloadApiError::Unavailable,
        _ => WorkloadApiError::Protocol,
    }
}

// Fields and tags are from the SPIFFE Workload API X.509 profile. The local
// identity uses its own entry's bundle. Federation requires a domain-scoped
// trust policy, so these fields cannot introduce more trust anchors.
#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
struct Snapshot {
    #[prost(message, repeated, tag = "1")]
    svids: Vec<Svid>,
    #[prost(bytes = "vec", repeated, tag = "2")]
    crls: Vec<Vec<u8>>,
}

impl Snapshot {
    fn identity(&self, expected: &SpiffeId) -> Result<WorkloadIdentity, WorkloadApiError> {
        if !self.crls.is_empty() {
            return Err(WorkloadApiError::RevocationList);
        }
        let mut matches = self
            .svids
            .iter()
            .filter(|svid| svid.id == expected.as_str());
        let svid = matches.next().ok_or(WorkloadApiError::NotAuthorized)?;
        if matches.next().is_some() {
            return Err(WorkloadApiError::Protocol);
        }
        let identity = WorkloadIdentity::from_spiffe_der(&svid.chain, &svid.key, &svid.bundle)?;
        if identity.spiffe_id() != expected {
            return Err(WorkloadApiError::NotAuthorized);
        }
        Ok(identity)
    }
}

#[derive(Clone, PartialEq, Message)]
#[prost(skip_debug)]
struct Svid {
    #[prost(string, tag = "1")]
    id: String,
    #[prost(bytes = "vec", tag = "2")]
    chain: Vec<u8>,
    #[prost(bytes = "vec", tag = "3")]
    key: Vec<u8>,
    #[prost(bytes = "vec", tag = "4")]
    bundle: Vec<u8>,
}

impl Drop for Svid {
    fn drop(&mut self) {
        self.key.zeroize();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_named_policy_means_the_current_process_and_never_no_check() {
        let own = PeerCredPolicy::current_process().unwrap();
        assert_eq!(peer_policy_or_default(None).unwrap(), own);
        assert_eq!(own.gid, None);
        let explicit = PeerCredPolicy {
            uid: own.uid.wrapping_add(1),
            gid: Some(7),
        };
        assert_eq!(peer_policy_or_default(Some(explicit)).unwrap(), explicit);
    }
}
