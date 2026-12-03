//! HTTP over a Unix domain socket, for a peer on the same host that is
//! identified by the user it runs as.
//!
//! A sidecar and the workload beside it share a host and nothing else worth
//! trusting: no network policy separates them, and a TLS certificate would
//! have to live where both can read it. The kernel knows which user opened a
//! socket, and that is the identity used here. Two things make it hold: the
//! socket file is never accessible to users outside the intended ones, not
//! even for an instant, and every accepted connection is checked against the
//! kernel's record of its peer before a byte is read from it.

use std::fs;
use std::future::Future;
use std::io;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
use std::path::{Path, PathBuf};
use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use http::header::HOST;
use http::uri::PathAndQuery;
use http::{HeaderValue, Request, Response, Uri, Version};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::Instant;

use crate::client::{ClientError, RequestBody, SendFailure, deadline_after, drive, settle};
use crate::server::{
    ACCEPT_BACKOFF, Admission, BoxError, Connections, ServerLimits, ShutdownReport, http1_builder,
    respond_within,
};

/// How many names are tried for the private directory a socket is created in.
const STAGING_ATTEMPTS: u32 = 16;
/// The name of the socket inside its staging directory. Short, because a
/// socket path is limited to about a hundred bytes.
const STAGED_NAME: &str = "s";

/// Why a socket could not be set up.
#[derive(Debug, thiserror::Error)]
pub enum UdsError {
    /// The path has no file name.
    #[error("the socket path {path:?} does not name a file")]
    BadPath {
        /// The path from configuration.
        path: PathBuf,
    },
    /// Something that is not a socket is at the path. It is left alone.
    #[error("{path:?} exists and is not a socket")]
    NotASocket {
        /// The path from configuration.
        path: PathBuf,
    },
    /// A socket is at the path and it is not known to be abandoned: a process
    /// answers on it, or it could not be probed.
    #[error("the socket {path:?} is in use")]
    InUse {
        /// The path from configuration.
        path: PathBuf,
    },
    /// The operating system refused a step.
    #[error("could not set up the socket {path:?}")]
    Io {
        /// The path from configuration.
        path: PathBuf,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
}

/// Who may connect to a socket, as file permissions. There is no setting
/// that lets every user on the host connect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketMode {
    /// Only the user that owns the socket: mode `0600`.
    OwnerOnly,
    /// The owner and the members of the socket's group: mode `0660`.
    OwnerAndGroup,
}

impl SocketMode {
    fn bits(self) -> u32 {
        match self {
            Self::OwnerOnly => 0o600,
            Self::OwnerAndGroup => 0o660,
        }
    }
}

/// Which peer of a Unix socket is accepted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCredPolicy {
    /// The user the peer process must run as.
    pub uid: u32,
    /// The group the peer process must run as, when it matters.
    pub gid: Option<u32>,
}

impl PeerCredPolicy {
    /// Whether a peer with these credentials is accepted.
    #[must_use]
    pub fn permits(&self, peer: &UdsPeer) -> bool {
        peer.uid == self.uid && self.gid.is_none_or(|gid| gid == peer.gid)
    }
}

/// The credentials of the process on the other end of a Unix socket, as the
/// kernel recorded them when the connection was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdsPeer {
    /// The effective user of the peer process.
    pub uid: u32,
    /// The effective group of the peer process.
    pub gid: u32,
    /// The process ID of the peer, when the platform reports one. A process
    /// ID can be reused, so it is for logs and not for decisions.
    pub pid: Option<i32>,
}

impl UdsPeer {
    fn of(stream: &UnixStream) -> io::Result<Self> {
        let credentials = stream.peer_cred()?;
        Ok(Self {
            uid: credentials.uid(),
            gid: credentials.gid(),
            pid: credentials.pid(),
        })
    }
}

/// A bound Unix socket that is not yet serving.
///
/// Binding and serving are separate so that a service knows its socket exists
/// with the right permissions before it reports itself ready. The socket file
/// is removed when the listener is dropped.
#[derive(Debug)]
pub struct UdsListener {
    listener: StdUnixListener,
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl UdsListener {
    /// Creates a listening socket at `path` with the permissions of `mode`.
    ///
    /// The socket is created inside a new directory that only this user can
    /// enter, given its permissions there, and only then moved to `path`. No
    /// other user can connect to it between creation and the permission
    /// change, whatever the process umask is.
    ///
    /// A socket already at `path` is replaced when nothing answers on it. A
    /// socket something answers on is an error, and so is anything at `path`
    /// that is not a socket: it is never removed.
    ///
    /// The directory that holds `path` must be writable only by users who
    /// are trusted to replace the socket.
    ///
    /// # Errors
    /// Returns [`UdsError`] as described above, or when the operating system
    /// refuses a step.
    pub fn bind(path: &Path, mode: SocketMode) -> Result<Self, UdsError> {
        let io_error = |source| UdsError::Io {
            path: path.to_owned(),
            source,
        };
        if path.file_name().is_none() {
            return Err(UdsError::BadPath {
                path: path.to_owned(),
            });
        }
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent,
            Some(_) | None => Path::new("."),
        };

        match fs::symlink_metadata(path) {
            Ok(existing) => {
                if !existing.file_type().is_socket() {
                    return Err(UdsError::NotASocket {
                        path: path.to_owned(),
                    });
                }
                // Only "connection refused" proves that nobody listens. Any
                // other answer, success included, leaves the socket alone.
                let abandoned = matches!(
                    StdUnixStream::connect(path),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionRefused
                );
                if !abandoned {
                    return Err(UdsError::InUse {
                        path: path.to_owned(),
                    });
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error(error)),
        }

        let staging = create_staging(parent).map_err(io_error)?;
        let staged = staging.join(STAGED_NAME);
        let bound = bind_and_move(&staged, path, mode);
        // The staging directory goes whether or not the socket was moved out
        // of it. A leftover is harmless and is reported, not fatal.
        if bound.is_err()
            && let Err(error) = fs::remove_file(&staged)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(%error, "could not remove a staged socket");
        }
        if let Err(error) = fs::remove_dir(&staging) {
            tracing::warn!(%error, directory = ?staging, "could not remove a staging directory");
        }
        let listener = bound.map_err(io_error)?;
        let metadata = fs::symlink_metadata(path).map_err(io_error)?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            device: metadata.dev(),
            inode: metadata.ino(),
        })
    }

    /// The path of the socket.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for UdsListener {
    fn drop(&mut self) {
        // Remove the file only if it is still the socket created here. A
        // successor that replaced it keeps its own.
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
            && let Err(error) = fs::remove_file(&self.path)
        {
            tracing::debug!(%error, "could not remove the socket file");
        }
    }
}

/// Creates a directory under `parent` that only this user can enter.
fn create_staging(parent: &Path) -> io::Result<PathBuf> {
    let process = std::process::id();
    for attempt in 0..STAGING_ATTEMPTS {
        let directory = parent.join(format!(".tatarus-{process}-{attempt}"));
        // Creation fails if the name exists, so a directory someone else
        // prepared is never used.
        match fs::DirBuilder::new().mode(0o700).create(&directory) {
            Ok(()) => return Ok(directory),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::from(io::ErrorKind::AlreadyExists))
}

/// Binds a socket at `staged`, restricts it and moves it to `path`.
fn bind_and_move(staged: &Path, path: &Path, mode: SocketMode) -> io::Result<StdUnixListener> {
    let listener = StdUnixListener::bind(staged)?;
    fs::set_permissions(staged, fs::Permissions::from_mode(mode.bits()))?;
    // A rename is atomic and replaces an abandoned socket in one step, so
    // there is no moment at which `path` names nothing.
    fs::rename(staged, path)?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}

/// Serves HTTP/1.1 on a Unix socket until `shutdown` resolves, then drains.
///
/// Each accepted connection is checked against `policy` using the kernel's
/// record of the peer process. A peer that does not match, or whose
/// credentials cannot be read, is closed before anything is read from it and
/// before the handler can run. The handler receives the peer's credentials
/// with every request.
///
/// The limits apply as in [`serve`](crate::server::serve), without the TLS
/// handshake.
///
/// # Errors
/// Returns [`UdsError::Io`] when the socket cannot be registered with the
/// runtime. Nothing has been served in that case.
pub async fn serve_uds<H, Fut, B, S>(
    listener: UdsListener,
    policy: PeerCredPolicy,
    limits: ServerLimits,
    handler: H,
    shutdown: S,
) -> Result<ShutdownReport, UdsError>
where
    H: Fn(Request<Incoming>, UdsPeer) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
    S: Future<Output = ()>,
{
    let accepting = listener
        .listener
        .try_clone()
        .and_then(UnixListener::from_std)
        .map_err(|source| UdsError::Io {
            path: listener.path.clone(),
            source,
        })?;
    let mut connections = Connections::new(limits.max_connections);
    let mut shutdown = pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.reap() => {}
            accepted = accepting.accept() => match accepted {
                Ok((stream, _address)) => {
                    let peer = match UdsPeer::of(&stream) {
                        Ok(peer) => peer,
                        Err(error) => {
                            tracing::warn!(%error, "peer credentials unavailable; connection refused");
                            continue;
                        }
                    };
                    if !policy.permits(&peer) {
                        tracing::warn!(
                            uid = peer.uid,
                            gid = peer.gid,
                            pid = ?peer.pid,
                            "peer is not the expected user; connection refused"
                        );
                        continue;
                    }
                    let Some(admission) = connections.admit() else {
                        tracing::warn!("connection limit reached; connection refused");
                        continue;
                    };
                    connections.spawn(connection(stream, peer, limits, handler.clone(), admission));
                }
                Err(error) => {
                    tracing::warn!(%error, "accepting a connection failed");
                    tokio::time::sleep(ACCEPT_BACKOFF).await;
                }
            },
        }
    }
    drop(accepting);
    // Dropping the listener removes the socket file, so no new peer finds it
    // while the remaining requests finish.
    drop(listener);
    Ok(connections.drain(limits.shutdown_grace).await)
}

/// Serves one accepted and checked connection.
async fn connection<H, Fut, B>(
    stream: UnixStream,
    peer: UdsPeer,
    limits: ServerLimits,
    handler: H,
    admission: Admission,
) where
    H: Fn(Request<Incoming>, UdsPeer) -> Fut + Clone + Send + Sync + 'static,
    Fut: Future<Output = Response<B>> + Send + 'static,
    B: Body<Data = Bytes> + Send + 'static,
    B::Error: Into<BoxError>,
{
    let Admission {
        permit: _permit,
        watcher,
    } = admission;
    let service =
        service_fn(move |request| respond_within(limits.request_timeout, handler(request, peer)));
    let serving = http1_builder(&limits).serve_connection(TokioIo::new(stream), service);
    if let Err(error) = watcher.watch(serving).await {
        tracing::debug!(uid = peer.uid, %error, "connection ended with an error");
    }
}

/// An HTTP/1.1 client for a Unix socket.
///
/// Each request uses a connection of its own: the peer is local, so there is
/// no handshake worth saving, and a connection per request leaves no state
/// to go stale.
#[derive(Debug, Clone)]
pub struct UdsClient {
    path: PathBuf,
    server: PeerCredPolicy,
}

impl UdsClient {
    /// A client for the socket at `path` that talks only to a server process
    /// matching `server`.
    ///
    /// The check matters because a path is only a name: whoever can write to
    /// its directory can put a different socket there.
    #[must_use]
    pub fn new(path: impl Into<PathBuf>, server: PeerCredPolicy) -> Self {
        Self {
            path: path.into(),
            server,
        }
    }

    /// Sends `request` and returns the response head with the body still to
    /// be read. `timeout` covers connecting, writing the request and waiting
    /// for the response head.
    ///
    /// # Errors
    /// As [`UdsClient::send_until`].
    pub async fn send(
        &self,
        request: Request<RequestBody>,
        timeout: Duration,
    ) -> Result<Response<Incoming>, ClientError> {
        self.send_until(request, deadline_after(timeout)).await
    }

    /// As [`UdsClient::send`], with the deadline given as a point in time.
    ///
    /// # Errors
    /// Returns [`ClientError`], with the same meaning as for
    /// [`Client::send`](crate::client::Client::send): every variant except
    /// `AfterSend` guarantees that nothing was sent.
    pub async fn send_until(
        &self,
        request: Request<RequestBody>,
        deadline: Instant,
    ) -> Result<Response<Incoming>, ClientError> {
        let request = origin_form(request);
        let setup = async {
            let stream = UnixStream::connect(&self.path)
                .await
                .map_err(ClientError::Connect)?;
            // An unreadable credential is treated like a wrong one.
            let peer = UdsPeer::of(&stream).map_err(|_| ClientError::PeerCredentials)?;
            if !self.server.permits(&peer) {
                return Err(ClientError::PeerCredentials);
            }
            let (sender, connection) = client_http1::Builder::new()
                .handshake::<_, RequestBody>(TokioIo::new(stream))
                .await
                .map_err(ClientError::ClosedBeforeSend)?;
            tokio::spawn(drive(connection));
            Ok(sender)
        };
        let mut sender = match tokio::time::timeout_at(deadline, setup).await {
            Ok(sender) => sender?,
            Err(_elapsed) => return Err(ClientError::DeadlineBeforeSend),
        };
        let sent = tokio::time::timeout_at(deadline, sender.try_send_request(request)).await;
        match settle(sent) {
            Ok(response) => Ok(response),
            Err(SendFailure::Unsent { request: _, error }) => {
                Err(ClientError::ClosedBeforeSend(error))
            }
            Err(SendFailure::Sent(error)) => Err(ClientError::AfterSend(error)),
        }
    }
}

/// Puts a request in the form HTTP/1.1 sends to an origin server: a path as
/// the target and a Host header.
fn origin_form(mut request: Request<RequestBody>) -> Request<RequestBody> {
    let uri = request.uri();
    let host = uri
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.host()).ok())
        .unwrap_or_else(|| HeaderValue::from_static("localhost"));
    let path = uri
        .path_and_query()
        .cloned()
        .unwrap_or_else(|| PathAndQuery::from_static("/"));
    *request.uri_mut() = Uri::from(path);
    *request.version_mut() = Version::HTTP_11;
    request.headers_mut().entry(HOST).or_insert(host);
    request
}

#[cfg(test)]
mod tests {
    use http_body_util::Full;

    use super::*;

    #[test]
    fn the_policy_matches_on_user_and_optionally_on_group() {
        let peer = UdsPeer {
            uid: 1000,
            gid: 2000,
            pid: Some(1),
        };
        assert!(
            PeerCredPolicy {
                uid: 1000,
                gid: None
            }
            .permits(&peer)
        );
        assert!(
            PeerCredPolicy {
                uid: 1000,
                gid: Some(2000)
            }
            .permits(&peer)
        );
        assert!(
            !PeerCredPolicy {
                uid: 1000,
                gid: Some(2001)
            }
            .permits(&peer)
        );
        assert!(
            !PeerCredPolicy {
                uid: 1001,
                gid: None
            }
            .permits(&peer)
        );
        assert!(
            !PeerCredPolicy {
                uid: 0,
                gid: Some(2000)
            }
            .permits(&peer)
        );
    }

    #[test]
    fn no_socket_mode_grants_access_to_other_users() {
        for mode in [SocketMode::OwnerOnly, SocketMode::OwnerAndGroup] {
            assert_eq!(mode.bits() & 0o007, 0, "{mode:?}");
            assert_eq!(mode.bits() & 0o111, 0, "{mode:?}");
        }
    }

    #[test]
    fn a_request_is_put_in_origin_form_with_a_host_header() {
        let absolute = Request::builder()
            .uri("http://agent.local/v1/check?x=1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        let shaped = origin_form(absolute);
        assert_eq!(shaped.uri(), "/v1/check?x=1");
        assert_eq!(shaped.headers().get(HOST).unwrap(), "agent.local");

        let bare = Request::builder()
            .uri("/v1")
            .body(Full::new(Bytes::new()))
            .unwrap();
        assert_eq!(origin_form(bare).headers().get(HOST).unwrap(), "localhost");
    }
}
