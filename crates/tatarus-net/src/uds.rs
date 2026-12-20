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
use http::{HeaderValue, Request, Response, StatusCode, Uri, Version};
use hyper::body::{Body, Incoming};
use hyper::client::conn::http1 as client_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::Instant;

use crate::client::{ClientError, RequestBody, SendFailure, deadline_after, drive, settle};
use crate::server::{
    ACCEPT_BACKOFF, Admission, BoxError, ConnState, Connections, Lifetime, Refusal, ServerLimits,
    ShutdownReport, http1_builder, respond, supervise,
};

/// How many names are tried for the private directory a socket is created in.
const STAGING_ATTEMPTS: u32 = 16;
/// Six random bytes encode as eight base64url characters. With the prefix,
/// the name fits the twelve bytes of the shortest former `.tatarus-1-0`
/// directory, preserving the path budget for both the bind and stale probe.
const STAGING_PREFIX: &str = ".tg-";
const STAGING_RANDOM_BYTES: usize = 6;
/// The name of the socket inside its staging directory. Short, because a
/// socket path is limited to about a hundred bytes.
const STAGED_NAME: &str = "s";
/// The name an abandoned socket is moved to, inside the staging directory,
/// to be examined and removed.
const STALE_NAME: &str = "old";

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
    /// Policy matching the current process's effective UID (without restricting
    /// GID), derived via kernel `SO_PEERCRED` on an anonymous socketpair with
    /// zero `unsafe` code (`AG-AUD-052`).
    ///
    /// # Errors
    /// Returns an I/O error if the kernel refuses socketpair creation or `SO_PEERCRED`.
    pub fn current_process() -> io::Result<Self> {
        let (a, _b) = UnixStream::pair()?;
        let peer = UdsPeer::of(&a)?;
        Ok(Self {
            uid: peer.uid,
            gid: None,
        })
    }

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
    pub(crate) fn of(stream: &UnixStream) -> io::Result<Self> {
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
/// is removed when the listener is dropped, and only if it is still the file
/// this listener created.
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
    /// enter, given its permissions there, and only then linked into `path`.
    /// No other user can connect to it between creation and the permission
    /// change, whatever the process umask is. The device and inode of the
    /// socket are recorded before it is linked, so that [`Drop`] removes
    /// exactly the file created here.
    ///
    /// A socket already at `path` is replaced when nothing answers on it. A
    /// socket something answers on is an error, and so is anything at `path`
    /// that is not a socket: it is never removed.
    ///
    /// # How the path is taken, and what is left to the directory's owner
    ///
    /// Without `unsafe` code the one atomic "create unless it exists"
    /// operation the standard library offers for an existing file is
    /// `hard_link`, which fails if the destination exists. (`renameat2` with
    /// `RENAME_NOREPLACE` is the usual tool and needs `libc`.) So the socket
    /// is linked into `path` and the staged name removed, and a plain
    /// `rename` over `path`, which replaces whatever is there, is never used.
    ///
    /// An abandoned socket is replaced in four steps. It is probed, and
    /// only "connection refused" counts as abandoned. It is then renamed into
    /// the private staging directory, where nobody else can touch it, and
    /// examined there again: it must be a socket with the device and inode
    /// that were probed, and it must still refuse connections. Only then is
    /// it removed. Anything else that turns out to have been moved (a file or
    /// a live socket put at `path` after the probe) is linked back and left
    /// alone, and the bind fails. If it cannot be linked back, because
    /// something else took the path in the meantime, it stays in the staging
    /// directory, which is then not removed, and is logged at `error`.
    ///
    /// Binders in one directory take turns: this function holds an `flock` on
    /// the directory from its first look at `path` to its last step. Without
    /// that, two binders that found the same abandoned socket could each
    /// move the other's new socket aside and both return a listener for the
    /// path, one of them unreachable. The lock orders callers of this
    /// function and nothing else, and it is waited for at most ten seconds.
    ///
    /// The residual race needs write access to the directory that holds
    /// `path`, which is the access it takes to replace the socket anyway: a
    /// process that changes the directory without this function can, between
    /// the probe and the rename into staging, and again between `Drop`
    /// reading the file's inode and removing it, swap the path. The effect is
    /// bounded to that directory: a live socket moved aside is back within
    /// microseconds, or kept in the staging directory if the path was taken
    /// meanwhile, and `Drop` can remove a file that was swapped in during the
    /// same few microseconds. The directory that holds `path` must be
    /// writable only by users who are trusted to replace the socket.
    ///
    /// The file system of the directory must support hard links and `flock`
    /// on a directory, and the user must be able to open the directory for
    /// reading, to lock it. If any is missing (some network and FUSE file
    /// systems lack the first two), the bind fails with [`UdsError::Io`] and
    /// nothing is created at `path`: falling back to a replacing rename, or
    /// to binding without the lock, would quietly bring the race back.
    ///
    /// # Errors
    /// Returns [`UdsError`] as described above, or when the operating system
    /// refuses a step.
    pub fn bind(path: &Path, mode: SocketMode) -> Result<Self, UdsError> {
        Self::bind_with(path, mode, &mut Quiet)
    }

    /// [`UdsListener::bind`], with `race` given the chance to act at each of
    /// the moments at which another user of the directory could.
    fn bind_with<R: Interleave>(
        path: &Path,
        mode: SocketMode,
        race: &mut R,
    ) -> Result<Self, UdsError> {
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

        // Everything from here to the end is done by one binder at a time in
        // this directory. Without that, two binders that both found the same
        // abandoned socket could each move the other's new socket aside, and
        // both be told that the path was theirs.
        let _binding = lock_directory(parent).map_err(io_error)?;

        // Looking first is not what makes this safe, but it means the common
        // mistake, a second instance started on a live socket, is refused
        // without anything being created or moved.
        refuse_unless_replaceable(path)?;

        let staging = create_staging(parent).map_err(io_error)?;
        let staged = staging.join(STAGED_NAME);
        let installed = install(&staged, &staging.join(STALE_NAME), path, mode, race);
        // The staging directory goes whether or not the socket was installed.
        // Only the socket created here is removed from it. What is under
        // `STALE_NAME` was moved out of `path` and is either gone already,
        // because it was the abandoned socket, or something that could not be
        // put back and is kept for its owner: then the directory stays and
        // says so.
        if let Err(error) = fs::remove_file(&staged)
            && error.kind() != io::ErrorKind::NotFound
        {
            tracing::debug!(%error, "could not remove the staged socket");
        }
        if let Err(error) = fs::remove_dir(&staging) {
            tracing::warn!(%error, directory = ?staging, "could not remove a staging directory");
        }
        let (listener, device, inode) = installed?;
        Ok(Self {
            listener,
            path: path.to_owned(),
            device,
            inode,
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
        // successor that replaced it keeps its own. The check and the removal
        // are two steps; see the residual race at [`UdsListener::bind`].
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
            && let Err(error) = fs::remove_file(&self.path)
        {
            tracing::debug!(%error, "could not remove the socket file");
        }
    }
}

/// The moments at which a user who can write to the socket's directory could
/// change what is at the path. Production code does nothing at them; a test
/// acts at them, so that the outcome of each race is checked and not argued.
trait Interleave {
    /// After an abandoned socket was probed, before it is moved aside.
    fn after_probe(&mut self, _path: &Path) {}
    /// After what was at the path has been moved aside, before it is
    /// examined and, if it is not the abandoned socket, put back.
    fn after_move(&mut self, _path: &Path) {}
    /// After the new socket was linked into the path, before the listener is
    /// returned.
    fn after_link(&mut self, _path: &Path) {}
}

/// No interference.
struct Quiet;

impl Interleave for Quiet {}

/// Refuses unless the path holds nothing or a socket that nobody answers on.
fn refuse_unless_replaceable(path: &Path) -> Result<(), UdsError> {
    match fs::symlink_metadata(path) {
        Ok(existing) => {
            if !existing.file_type().is_socket() {
                return Err(UdsError::NotASocket {
                    path: path.to_owned(),
                });
            }
            if refuses_connections(path) {
                Ok(())
            } else {
                Err(UdsError::InUse {
                    path: path.to_owned(),
                })
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(UdsError::Io {
            path: path.to_owned(),
            source: error,
        }),
    }
}

/// Whether nobody listens at `path`. Only "connection refused" proves that:
/// any other answer, success included, leaves the socket alone.
fn refuses_connections(path: &Path) -> bool {
    matches!(
        StdUnixStream::connect(path),
        Err(error) if error.kind() == io::ErrorKind::ConnectionRefused
    )
}

/// How long a bind waits for another bind in the same directory to finish.
const DIRECTORY_LOCK_WAIT: Duration = Duration::from_secs(10);

/// Takes the lock that makes one bind at a time of everything that binds in
/// `parent`, held until the returned handle is dropped.
///
/// The lock is an `flock` on the directory itself, so it creates nothing in
/// it and the kernel releases it if the holder dies. It orders the binders
/// that use this function; it does nothing against a process that changes the
/// directory without it, which is what the directory's permissions are for.
/// The wait is bounded: a binder that is stuck, as one probing a server that
/// no longer accepts can be, is reported and not waited for for ever.
fn lock_directory(parent: &Path) -> io::Result<fs::File> {
    let directory = fs::File::open(parent)?;
    let started = std::time::Instant::now();
    loop {
        match directory.try_lock() {
            Ok(()) => return Ok(directory),
            Err(fs::TryLockError::Error(error)) => return Err(error),
            Err(fs::TryLockError::WouldBlock) => {
                if started.elapsed() >= DIRECTORY_LOCK_WAIT {
                    return Err(io::Error::new(
                        io::ErrorKind::WouldBlock,
                        "another bind in this directory did not finish",
                    ));
                }
                std::thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Creates a directory under `parent` that only this user can enter.
///
/// The name carries random bytes, so that another user of the directory
/// cannot know it ahead of time and take every name a binder would try;
/// creating a name that exists fails, so a directory someone else prepared
/// is never used either way.
fn create_staging(parent: &Path) -> io::Result<PathBuf> {
    for _ in 0..STAGING_ATTEMPTS {
        let nonce: [u8; STAGING_RANDOM_BYTES] =
            tatarus_crypto::random::random_array().map_err(io::Error::other)?;
        let directory = parent.join(format!(
            "{STAGING_PREFIX}{}",
            tatarus_crypto::b64url_encode(&nonce)
        ));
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

/// Binds a socket at `staged`, restricts it, and links it to `path` without
/// replacing anything. Returns the listener with the device and inode of the
/// socket that was created, read before it was visible at `path`.
fn install<R: Interleave>(
    staged: &Path,
    stale: &Path,
    path: &Path,
    mode: SocketMode,
    race: &mut R,
) -> Result<(StdUnixListener, u64, u64), UdsError> {
    let io_error = |source| UdsError::Io {
        path: path.to_owned(),
        source,
    };
    let listener = StdUnixListener::bind(staged).map_err(io_error)?;
    fs::set_permissions(staged, fs::Permissions::from_mode(mode.bits())).map_err(io_error)?;
    let created = fs::symlink_metadata(staged).map_err(io_error)?;
    if !created.file_type().is_socket() {
        // The private directory held something else under our own name.
        return Err(io_error(io::Error::from(io::ErrorKind::InvalidData)));
    }

    if let Err(error) = fs::hard_link(staged, path) {
        if error.kind() != io::ErrorKind::AlreadyExists {
            return Err(io_error(error));
        }
        // Something is there. It is replaced only if it is an abandoned
        // socket, and then the path is taken again, once: a second collision
        // means somebody else is binding the same path at this moment.
        retire_abandoned(path, stale, race)?;
        fs::hard_link(staged, path).map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                UdsError::InUse {
                    path: path.to_owned(),
                }
            } else {
                io_error(error)
            }
        })?;
    }
    race.after_link(path);
    listener.set_nonblocking(true).map_err(io_error)?;
    Ok((listener, created.dev(), created.ino()))
}

/// Removes the abandoned socket at `path`, and nothing else.
///
/// The object is first moved into the private directory at `stale`, so that
/// what is examined is what is removed. If it is not the socket that was
/// probed, or it answers now, it is linked back.
fn retire_abandoned<R: Interleave>(
    path: &Path,
    stale: &Path,
    race: &mut R,
) -> Result<(), UdsError> {
    let io_error = |source| UdsError::Io {
        path: path.to_owned(),
        source,
    };
    let probed = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        // Gone since the link attempt: the next attempt takes the path.
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_error(error)),
    };
    if !probed.file_type().is_socket() {
        return Err(UdsError::NotASocket {
            path: path.to_owned(),
        });
    }
    if !refuses_connections(path) {
        return Err(UdsError::InUse {
            path: path.to_owned(),
        });
    }

    race.after_probe(path);
    match fs::rename(path, stale) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(io_error(error)),
    }
    race.after_move(path);
    let moved = fs::symlink_metadata(stale).map_err(io_error)?;
    let same_socket = moved.file_type().is_socket()
        && moved.dev() == probed.dev()
        && moved.ino() == probed.ino()
        && refuses_connections(stale);
    if same_socket {
        return fs::remove_file(stale).map_err(io_error);
    }

    // Not what was probed: put it back and leave it alone.
    let restored = if moved.file_type().is_dir() {
        fs::rename(stale, path)
    } else {
        fs::hard_link(stale, path).and_then(|()| fs::remove_file(stale))
    };
    if let Err(error) = restored {
        tracing::error!(
            %error,
            moved_to = ?stale,
            "a file that replaced a socket could not be put back; it was not removed"
        );
    }
    Err(if moved.file_type().is_socket() {
        UdsError::InUse {
            path: path.to_owned(),
        }
    } else {
        UdsError::NotASocket {
            path: path.to_owned(),
        }
    })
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
/// handshake. A refused peer is counted, and the totals are logged at most
/// once every ten seconds, as there.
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
    let mut connections = Connections::new(&limits);
    let mut shutdown = pin!(shutdown);
    loop {
        tokio::select! {
            biased;
            () = &mut shutdown => break,
            () = connections.reap() => {}
            accepted = accepting.accept() => match accepted {
                Ok((stream, _address)) => {
                    // A local user who can open the socket file can refuse
                    // itself at the speed of `connect`, so a refusal is
                    // counted and reported at most once in a while; the
                    // detail of each is at debug level.
                    let peer = match UdsPeer::of(&stream) {
                        Ok(peer) => peer,
                        Err(error) => {
                            connections.refuse(Refusal::PeerUnreadable);
                            tracing::debug!(%error, "peer credentials unavailable; connection refused");
                            continue;
                        }
                    };
                    if !policy.permits(&peer) {
                        connections.refuse(Refusal::PeerNotPermitted);
                        tracing::debug!(
                            uid = peer.uid,
                            gid = peer.gid,
                            pid = ?peer.pid,
                            "peer is not the expected user; connection refused"
                        );
                        continue;
                    }
                    // A refusal is counted inside `admit`; nothing is logged for
                    // each one.
                    let Some(admission) = connections.admit() else {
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
///
/// The limits that end a connection apply as they do over TLS, except that a
/// local peer has no certificate to lapse and a per-peer cap would only
/// repeat `max_connections`: the policy admits one user.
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
        shutdown,
        ..
    } = admission;
    let state = ConnState::new();
    let service = {
        let state = state.clone();
        service_fn(move |request| {
            let guard = state.begin();
            let cutting = state.abort_signal();
            respond(
                limits.request_timeout,
                guard,
                cutting,
                Ok::<_, StatusCode>(handler(request, peer)),
            )
        })
    };
    let serving = supervise(
        http1_builder(&limits).serve_connection(TokioIo::new(stream), service),
        shutdown,
        state,
        Lifetime::from(&limits),
        || None,
    );
    if let Err(error) = serving.await {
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
                .max_headers(crate::client::MAX_RESPONSE_HEADERS)
                .max_header_size(crate::client::MAX_RESPONSE_HEADER_BYTES)
                .max_buf_size(crate::client::MAX_RESPONSE_HEADER_BYTES)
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

    /// Does `act` at the chosen moment of a bind.
    enum Swap<F: FnMut(&Path)> {
        AfterProbe(F),
        AfterLink(F),
    }

    impl<F: FnMut(&Path)> Interleave for Swap<F> {
        fn after_probe(&mut self, path: &Path) {
            if let Self::AfterProbe(act) = self {
                act(path);
            }
        }

        fn after_link(&mut self, path: &Path) {
            if let Self::AfterLink(act) = self {
                act(path);
            }
        }
    }

    /// A socket file at `path` that nothing listens on.
    fn abandoned_socket(path: &Path) {
        drop(StdUnixListener::bind(path).unwrap());
    }

    fn names(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn pre_created_staging_names_do_not_stop_a_bind() {
        // Another user of the directory who knows the binder's pid could
        // once create every staging name it would try. With random names
        // there is nothing to guess: the bind goes through, uses none of the
        // prepared directories, and leaves them to their owner.
        let dir = tempfile::tempdir().unwrap();
        let process = std::process::id();
        let mut prepared: Vec<String> = (0..STAGING_ATTEMPTS)
            .map(|attempt| format!(".tatarus-{process}-{attempt}"))
            .collect();
        prepared.sort();
        for name in &prepared {
            fs::create_dir(dir.path().join(name)).unwrap();
        }
        let path = dir.path().join("s.sock");
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let mut expected: Vec<String> = prepared.clone();
        expected.push("s.sock".to_owned());
        expected.sort();
        assert_eq!(names(dir.path()), expected, "nothing else is left behind");
        for name in &prepared {
            assert!(
                fs::read_dir(dir.path().join(name))
                    .unwrap()
                    .next()
                    .is_none()
            );
        }
        // The listener takes its socket with it and nothing else.
        drop(listener);
        assert_eq!(names(dir.path()), prepared);
    }

    #[test]
    fn a_long_parent_that_fit_the_shortest_old_staging_name_still_works() {
        use std::os::unix::net::SocketAddr;

        let dir = tempfile::tempdir().unwrap();
        // Find the platform's pathname limit without assuming a sun_path
        // size. The probe of an abandoned socket needs two more bytes than
        // the initial bind, so exercise both paths at that boundary.
        let parent = (1..=128)
            .rev()
            .map(|len| dir.path().join("a".repeat(len)))
            .find(|p| SocketAddr::from_pathname(p.join(".tatarus-1-0/old")).is_ok())
            .unwrap();
        fs::create_dir(&parent).unwrap();
        let path = parent.join("s.sock");
        abandoned_socket(&path);
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        assert!(StdUnixStream::connect(&path).is_ok());
        assert_eq!(names(&parent), ["s.sock"]);
        drop(listener);
        assert!(names(&parent).is_empty());
    }

    #[test]
    fn a_file_swapped_in_after_the_probe_is_put_back_and_not_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let mut race = Swap::AfterProbe(|path: &Path| {
            fs::remove_file(path).unwrap();
            fs::write(path, b"precious").unwrap();
        });
        let error = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap_err();
        assert!(matches!(error, UdsError::NotASocket { .. }), "{error:?}");
        assert_eq!(fs::read(&path).unwrap(), b"precious");
        assert_eq!(names(dir.path()), ["s.sock"], "nothing is left behind");
    }

    #[test]
    fn a_directory_swapped_in_after_the_probe_is_put_back_with_its_contents() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let mut race = Swap::AfterProbe(|path: &Path| {
            fs::remove_file(path).unwrap();
            fs::create_dir(path).unwrap();
            fs::write(path.join("inside"), b"precious").unwrap();
        });
        let error = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap_err();
        assert!(matches!(error, UdsError::NotASocket { .. }), "{error:?}");
        assert_eq!(fs::read(path.join("inside")).unwrap(), b"precious");
        assert_eq!(names(dir.path()), ["s.sock"]);
    }

    #[test]
    fn a_live_socket_swapped_in_after_the_probe_is_put_back_and_still_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let live = std::cell::RefCell::new(None);
        let mut race = Swap::AfterProbe(|path: &Path| {
            fs::remove_file(path).unwrap();
            *live.borrow_mut() = Some(StdUnixListener::bind(path).unwrap());
        });
        let error = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap_err();
        assert!(matches!(error, UdsError::InUse { .. }), "{error:?}");
        assert!(
            StdUnixStream::connect(&path).is_ok(),
            "the live socket was lost"
        );
        assert_eq!(names(dir.path()), ["s.sock"]);
    }

    #[test]
    fn another_abandoned_socket_swapped_in_after_the_probe_is_not_the_one_that_was_probed() {
        // Same kind of file, different object: the identity of the probed
        // socket is what is checked, not only that it is a socket.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let probed = fs::symlink_metadata(&path).unwrap().ino();
        let mut race = Swap::AfterProbe(|path: &Path| {
            // The replacement is created before the original is removed, so
            // the two cannot share an inode number.
            let other = path.with_extension("other");
            abandoned_socket(&other);
            fs::rename(&other, path).unwrap();
        });
        let error = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap_err();
        assert!(matches!(error, UdsError::InUse { .. }), "{error:?}");
        let kept = fs::symlink_metadata(&path).unwrap();
        assert!(kept.file_type().is_socket());
        assert_ne!(kept.ino(), probed, "the swapped-in socket was removed");
        assert_eq!(names(dir.path()), ["s.sock"]);
    }

    /// Puts `moved_in` at the path after the probe, and then, once that has
    /// been moved aside, puts `newcomer` at the path, so that it cannot be
    /// put back: what another binder does if it is not kept out.
    struct Occupied<F: FnMut(&Path), G: FnMut(&Path)> {
        moved_in: F,
        newcomer: G,
    }

    impl<F: FnMut(&Path), G: FnMut(&Path)> Interleave for Occupied<F, G> {
        fn after_probe(&mut self, path: &Path) {
            (self.moved_in)(path);
        }

        fn after_move(&mut self, path: &Path) {
            (self.newcomer)(path);
        }
    }

    /// The one staging directory a failed bind left behind, which holds what
    /// could not be put back.
    fn kept_aside(dir: &Path) -> PathBuf {
        let mut kept: Vec<_> = names(dir)
            .into_iter()
            .filter(|name| name.starts_with(STAGING_PREFIX))
            .collect();
        assert_eq!(kept.len(), 1, "{kept:?}");
        dir.join(kept.remove(0)).join(STALE_NAME)
    }

    #[test]
    fn a_file_that_cannot_be_put_back_is_kept_and_not_deleted() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let mut race = Occupied {
            moved_in: |path: &Path| {
                fs::remove_file(path).unwrap();
                fs::write(path, b"precious").unwrap();
            },
            newcomer: |path: &Path| fs::write(path, b"newcomer").unwrap(),
        };
        let error = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap_err();
        assert!(matches!(error, UdsError::NotASocket { .. }), "{error:?}");
        assert_eq!(fs::read(&path).unwrap(), b"newcomer");
        assert_eq!(fs::read(kept_aside(dir.path())).unwrap(), b"precious");
    }

    #[test]
    fn a_live_socket_that_cannot_be_put_back_is_kept_and_still_answers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let live = std::cell::RefCell::new(None);
        let mut race = Occupied {
            moved_in: |path: &Path| {
                fs::remove_file(path).unwrap();
                *live.borrow_mut() = Some(StdUnixListener::bind(path).unwrap());
            },
            newcomer: |path: &Path| fs::write(path, b"newcomer").unwrap(),
        };
        let error = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap_err();
        assert!(matches!(error, UdsError::InUse { .. }), "{error:?}");
        assert!(
            StdUnixStream::connect(kept_aside(dir.path())).is_ok(),
            "the live socket that was moved aside was deleted"
        );
    }

    #[test]
    fn the_abandoned_socket_that_was_probed_is_replaced_and_nothing_is_left_behind() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        abandoned_socket(&path);
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        assert_eq!(names(dir.path()), ["s.sock"]);
        // The socket answers at the new path although it was bound under a
        // staging name and linked in.
        let connected = StdUnixStream::connect(&path);
        assert!(connected.is_ok(), "{connected:?}");
        drop(listener);
        assert!(names(dir.path()).is_empty());
    }

    #[test]
    fn the_recorded_inode_is_the_one_created_here_even_if_the_path_is_swapped_at_once() {
        // The identity is read from the socket before it is linked in. A
        // user who swaps the path the moment after the link therefore cannot
        // make `Drop` remove their file by having it recorded.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let mut race = Swap::AfterLink(|path: &Path| {
            fs::remove_file(path).unwrap();
            fs::write(path, b"theirs").unwrap();
        });
        let listener = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap();
        drop(listener);
        assert_eq!(fs::read(&path).unwrap(), b"theirs");
    }

    #[test]
    fn a_socket_swapped_for_another_socket_at_once_is_not_removed_either() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let theirs = std::cell::RefCell::new(None);
        let mut race = Swap::AfterLink(|path: &Path| {
            fs::remove_file(path).unwrap();
            *theirs.borrow_mut() = Some(StdUnixListener::bind(path).unwrap());
        });
        let listener = UdsListener::bind_with(&path, SocketMode::OwnerOnly, &mut race).unwrap();
        drop(listener);
        assert!(StdUnixStream::connect(&path).is_ok());
    }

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
