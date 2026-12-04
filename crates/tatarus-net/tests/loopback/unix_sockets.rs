//! Unix domain sockets: who may connect, and that nobody else is served a
//! byte.

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixListener as StdUnixListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_net::{
    ClientError, PeerCredPolicy, ServerLimits, ShutdownReport, SocketMode, UdsClient, UdsError,
    UdsListener, UdsPeer, json_response, serve_uds,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::common::{PATIENCE, get, text};

/// The user and group this process runs as, read from a file it created.
fn me(dir: &Path) -> (u32, u32) {
    let metadata = fs::metadata(dir).unwrap();
    (metadata.uid(), metadata.gid())
}

async fn who(_request: Request<Incoming>, peer: UdsPeer) -> Response<Full<Bytes>> {
    json_response(StatusCode::OK, format!("uid={} gid={}", peer.uid, peer.gid))
}

struct UdsRig {
    dir: tempfile::TempDir,
    path: PathBuf,
    calls: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<Result<ShutdownReport, UdsError>>,
}

impl UdsRig {
    async fn start(policy: PeerCredPolicy) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("engine.sock");
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let calls = Arc::new(AtomicUsize::new(0));
        let counter = calls.clone();
        let handler = move |request: Request<Incoming>, peer: UdsPeer| {
            counter.fetch_add(1, Ordering::SeqCst);
            who(request, peer)
        };
        let (stop, stopped) = oneshot::channel::<()>();
        let task = tokio::spawn(serve_uds(
            listener,
            policy,
            ServerLimits::default(),
            handler,
            async move {
                drop(stopped.await);
            },
        ));
        Self {
            dir,
            path,
            calls,
            stop: Some(stop),
            task,
        }
    }

    async fn serving_me() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let (uid, _) = me(dir.path());
        drop(dir);
        Self::start(PeerCredPolicy { uid, gid: None }).await
    }

    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    async fn stop(mut self) -> ShutdownReport {
        if let Some(stop) = self.stop.take() {
            stop.send(()).unwrap_or_default();
        }
        tokio::time::timeout(PATIENCE, &mut self.task)
            .await
            .unwrap()
            .unwrap()
            .unwrap()
    }
}

#[tokio::test]
async fn a_peer_with_the_expected_user_is_served_and_the_handler_sees_its_credentials() {
    let rig = UdsRig::serving_me().await;
    let (uid, gid) = me(rig.dir.path());
    let client = UdsClient::new(
        &rig.path,
        PeerCredPolicy {
            uid,
            gid: Some(gid),
        },
    );
    let response = client.send(get("/who"), PATIENCE).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(text(response).await, format!("uid={uid} gid={gid}"));
    assert_eq!(rig.calls(), 1);
    rig.stop().await;
}

#[tokio::test]
async fn a_policy_that_names_another_user_refuses_the_connection_before_the_handler_runs() {
    let probe = tempfile::tempdir().unwrap();
    let (uid, gid) = me(probe.path());
    let other_uid = uid.wrapping_add(1);

    for policy in [
        PeerCredPolicy {
            uid: other_uid,
            gid: None,
        },
        // The right user in the wrong group is not the expected peer either.
        PeerCredPolicy {
            uid,
            gid: Some(gid.wrapping_add(1)),
        },
    ] {
        let rig = UdsRig::start(policy).await;

        // By hand: the connection is closed without a byte of an answer.
        let mut stream = UnixStream::connect(&rig.path).await.unwrap();
        drop(
            stream
                .write_all(b"GET /who HTTP/1.1\r\nHost: s\r\nConnection: close\r\n\r\n")
                .await,
        );
        let mut answer = Vec::new();
        let read = tokio::time::timeout(PATIENCE, stream.read_to_end(&mut answer)).await;
        assert!(read.is_ok(), "the server neither answered nor closed");
        assert!(answer.is_empty(), "{}", String::from_utf8_lossy(&answer));

        // Through the client: the request fails and the handler never ran.
        let client = UdsClient::new(&rig.path, PeerCredPolicy { uid, gid: None });
        assert!(client.send(get("/who"), PATIENCE).await.is_err());
        assert_eq!(rig.calls(), 0);
        rig.stop().await;
    }
}

#[tokio::test]
async fn a_client_does_not_send_to_a_server_that_runs_as_another_user() {
    let rig = UdsRig::serving_me().await;
    let (uid, _) = me(rig.dir.path());
    let client = UdsClient::new(
        &rig.path,
        PeerCredPolicy {
            uid: uid.wrapping_add(1),
            gid: None,
        },
    );
    let error = client.send(get("/who"), PATIENCE).await.unwrap_err();
    assert!(matches!(error, ClientError::PeerCredentials), "{error:?}");
    assert!(error.nothing_was_sent());
    assert_eq!(rig.calls(), 0);
    rig.stop().await;
}

#[tokio::test]
async fn a_client_without_a_socket_sends_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let client = UdsClient::new(
        dir.path().join("missing.sock"),
        PeerCredPolicy { uid: 0, gid: None },
    );
    let error = client.send(get("/x"), PATIENCE).await.unwrap_err();
    assert!(matches!(error, ClientError::Connect(_)), "{error:?}");
    assert!(error.nothing_was_sent());
}

#[test]
fn the_socket_file_is_never_accessible_to_other_users() {
    let dir = tempfile::tempdir().unwrap();
    for (mode, expected) in [
        (SocketMode::OwnerOnly, 0o600),
        (SocketMode::OwnerAndGroup, 0o660),
    ] {
        let path = dir.path().join("a.sock");
        let listener = UdsListener::bind(&path, mode).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.file_type().is_socket());
        let bits = metadata.permissions().mode() & 0o777;
        assert_eq!(bits, expected);
        assert_eq!(bits & 0o007, 0, "world-accessible: {bits:o}");
        assert_eq!(listener.path(), path);
        // The private staging directory the socket was created in is gone.
        let leftovers: Vec<_> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .filter(|name| name != "a.sock")
            .collect();
        assert!(leftovers.is_empty(), "{leftovers:?}");
        drop(listener);
        assert!(
            !path.exists(),
            "the socket file stays after the listener is dropped"
        );
    }
}

#[test]
fn only_a_socket_that_nobody_answers_on_is_removed() {
    let dir = tempfile::tempdir().unwrap();

    // A regular file is never removed.
    let path = dir.path().join("file.sock");
    fs::write(&path, b"precious").unwrap();
    assert!(matches!(
        UdsListener::bind(&path, SocketMode::OwnerOnly),
        Err(UdsError::NotASocket { .. })
    ));
    assert_eq!(fs::read(&path).unwrap(), b"precious");

    // A directory and a symbolic link are not sockets either.
    let directory = dir.path().join("dir.sock");
    fs::create_dir(&directory).unwrap();
    assert!(matches!(
        UdsListener::bind(&directory, SocketMode::OwnerOnly),
        Err(UdsError::NotASocket { .. })
    ));
    let link = dir.path().join("link.sock");
    std::os::unix::fs::symlink(&path, &link).unwrap();
    assert!(matches!(
        UdsListener::bind(&link, SocketMode::OwnerOnly),
        Err(UdsError::NotASocket { .. })
    ));
    assert_eq!(fs::read(&path).unwrap(), b"precious");

    // A socket that something listens on is in use.
    let live = dir.path().join("live.sock");
    let holder = StdUnixListener::bind(&live).unwrap();
    assert!(matches!(
        UdsListener::bind(&live, SocketMode::OwnerOnly),
        Err(UdsError::InUse { .. })
    ));
    assert!(fs::symlink_metadata(&live).unwrap().file_type().is_socket());

    // A socket left behind by a process that is gone is replaced.
    let stale = dir.path().join("stale.sock");
    drop(StdUnixListener::bind(&stale).unwrap());
    assert!(
        fs::symlink_metadata(&stale)
            .unwrap()
            .file_type()
            .is_socket()
    );
    let listener = UdsListener::bind(&stale, SocketMode::OwnerOnly).unwrap();
    let bits = fs::symlink_metadata(&stale).unwrap().permissions().mode() & 0o777;
    assert_eq!(bits, 0o600);
    drop(listener);
    drop(holder);

    assert!(matches!(
        UdsListener::bind(Path::new("/"), SocketMode::OwnerOnly),
        Err(UdsError::BadPath { .. })
    ));
}

#[tokio::test]
async fn a_replacement_listener_keeps_its_socket_when_the_old_one_is_dropped() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("s.sock");
    let old = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
    // Simulates a successor that took the path over: the old process's file
    // is removed and a new socket is bound in its place.
    fs::remove_file(&path).unwrap();
    let new = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
    drop(old);
    assert!(
        fs::symlink_metadata(&path).unwrap().file_type().is_socket(),
        "the successor's socket was removed"
    );
    drop(new);
    assert!(!path.exists());
}

#[tokio::test]
async fn shutdown_removes_the_socket_and_ends_the_server() {
    let rig = UdsRig::serving_me().await;
    let path = rig.path.clone();
    assert!(path.exists());
    let report = rig.stop().await;
    assert_eq!(report.connections_cut_off, 0);
    assert!(!path.exists());
}
