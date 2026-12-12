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

pub(crate) async fn connect_and_read(
    socket: &Path,
    expected: &SpiffeId,
    timeout: Duration,
    peer_policy: Option<PeerCredPolicy>,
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
    peer_policy: Option<PeerCredPolicy>,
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
    /// Opens the local agent's X.509-SVID stream, enforcing a default
    /// `SO_PEERCRED` check matching the current process's UID (`AG-AUD-052`).
    /// Deployments where `spire-agent` runs under a dedicated UID should call
    /// [`Self::connect_with_peer_policy`] with that explicit UID/GID policy.
    ///
    /// # Errors
    /// Fails on an unusable local socket, `SO_PEERCRED` mismatch, or an invalid gRPC response.
    pub async fn connect(socket: &Path) -> Result<Self, WorkloadApiError> {
        let policy =
            PeerCredPolicy::current_process().map_err(|_| WorkloadApiError::PeerCredentials)?;
        Self::connect_with_peer_policy(socket, Some(policy)).await
    }

    /// Opens the local agent's X.509-SVID stream, enforcing an optional Unix
    /// `SO_PEERCRED` peer-credential policy before negotiating HTTP/2.
    ///
    /// # Errors
    /// Fails on an unusable local socket, `SO_PEERCRED` peer policy rejection,
    /// or an invalid gRPC response.
    pub async fn connect_with_peer_policy(
        socket: &Path,
        peer_policy: Option<PeerCredPolicy>,
    ) -> Result<Self, WorkloadApiError> {
        if !socket.is_absolute() {
            return Err(WorkloadApiError::SocketPath);
        }
        let socket = UnixStream::connect(socket)
            .await
            .map_err(|_| WorkloadApiError::Unavailable)?;
        if let Some(policy) = peer_policy {
            let peer = UdsPeer::of(&socket).map_err(|_| WorkloadApiError::PeerCredentials)?;
            if !policy.permits(&peer) {
                return Err(WorkloadApiError::PeerCredentials);
            }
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
            let _wiped = copy_and_wipe(self.pending.split_to(count), output);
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

/// Copies `chunk` into `output` and, when this task uniquely owns the frame,
/// wipes the source buffer. Returns the wiped bytes so a test can see them.
/// A shared `Bytes` cannot be wiped and returns `None`; the key then lives in
/// `output` until that buffer is dropped (`TG-AUD-099`).
fn copy_and_wipe(chunk: Bytes, output: &mut Vec<u8>) -> Option<Vec<u8>> {
    output.extend_from_slice(&chunk);
    chunk.try_into_mut().ok().map(|mut unique| {
        unique.as_mut().zeroize();
        unique.to_vec()
    })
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
#[derive(PartialEq, Message)]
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

#[derive(PartialEq, Message)]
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

    #[test]
    fn a_unique_workload_frame_is_zeroised_after_the_copy() {
        let mut output = Vec::new();
        let wiped = copy_and_wipe(Bytes::from(vec![0x11, 0x22, 0x33]), &mut output)
            .expect("a frame this task owns can be wiped");
        assert_eq!(output, vec![0x11, 0x22, 0x33]);
        assert_eq!(wiped, vec![0, 0, 0]);
    }

    #[test]
    fn a_shared_workload_frame_cannot_be_wiped() {
        let chunk = Bytes::from(vec![0x11, 0x22]);
        let retained = chunk.clone();
        let mut output = Vec::new();
        assert!(copy_and_wipe(chunk, &mut output).is_none());
        assert_eq!(output, vec![0x11, 0x22]);
        assert_eq!(&retained[..], &[0x11, 0x22]);
    }
}
