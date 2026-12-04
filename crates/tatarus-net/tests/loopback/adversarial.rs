//! Tests written to break the connection limits, the lapse handling and the
//! Unix socket bind after they were hardened: each one builds the input,
//! connection sequence or race that a hostile or merely unlucky peer would.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::pki_types::ServerName;
use tatarus_core::ManualClock;
use tatarus_devpki::DevCa;
use tatarus_net::{
    ClientTls, IdentityPaths, IdentitySource, PeerIdentity, ServerLimits, json_response,
};
use tokio::net::TcpStream;

use crate::common::{
    DAY, HOUR, NOW, PATIENCE, Pki, TestServer, client_tls, describe, server_tls, spiffe, template,
    write_file,
};

/// An HTTP/2 connection driven by hand.
struct H2 {
    sender: http2::SendRequest<Full<Bytes>>,
    ended: tokio::task::JoinHandle<()>,
}

impl H2 {
    async fn connect(addr: std::net::SocketAddr, tls: &ClientTls) -> Self {
        let mut config = (*tls.rustls_config()).clone();
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tcp = TcpStream::connect(addr).await.unwrap();
        let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
        let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .unwrap();
        let (sender, connection) = http2::Builder::new(TokioExecutor::new())
            .timer(TokioTimer::new())
            .keep_alive_interval(Duration::from_millis(40))
            .keep_alive_timeout(Duration::from_secs(5))
            .keep_alive_while_idle(true)
            .handshake(TokioIo::new(stream))
            .await
            .unwrap();
        let ended = tokio::spawn(async move {
            drop(connection.await);
        });
        Self { sender, ended }
    }

    fn request(path: &str) -> Request<Full<Bytes>> {
        Request::builder()
            .uri(format!("https://backend{path}"))
            .body(Full::new(Bytes::new()))
            .unwrap()
    }

    async fn status(&mut self, path: &str) -> Result<StatusCode, hyper::Error> {
        let response = self.sender.send_request(Self::request(path)).await?;
        Ok(response.status())
    }

    async fn has_ended(&mut self) -> bool {
        tokio::time::timeout(PATIENCE, &mut self.ended)
            .await
            .is_ok()
    }
}

/// Files for a server identity that can be reloaded.
fn server_files(pki: &Pki, dir: &std::path::Path) -> IdentityPaths {
    let paths = IdentityPaths {
        certificate_chain: dir.join("cert.pem"),
        private_key: dir.join("key.pem"),
        trust_bundle: dir.join("bundle.pem"),
    };
    let issued = pki.issue(&spiffe("backend"), None);
    write_file(
        &paths.certificate_chain,
        issued.cert_chain_pem().as_bytes(),
        0o644,
    );
    write_file(
        &paths.private_key,
        issued.private_key_pem().as_bytes(),
        0o600,
    );
    write_file(&paths.trust_bundle, pki.ca.bundle_pem().as_bytes(), 0o644);
    paths
}

fn quick() -> ServerLimits {
    ServerLimits {
        credential_check_interval: Duration::from_millis(20),
        idle_timeout: Duration::from_secs(600),
        first_request_timeout: Duration::from_secs(600),
        request_timeout: Duration::from_secs(5),
        ..ServerLimits::default()
    }
}

// ---- The replicas of one service account ---------------------------------

/// A TLS connection to `addr` that offers only HTTP/1.1.
async fn http1_tls(
    addr: std::net::SocketAddr,
    tls: &ClientTls,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap()
}

/// Sends a request on `stream` and reports whether the server answered it.
async fn is_answered(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> bool {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    drop(
        stream
            .write_all(b"GET /hold HTTP/1.1\r\nHost: b\r\n\r\n")
            .await,
    );
    let mut head = [0_u8; 12];
    matches!(
        tokio::time::timeout(PATIENCE, stream.read_exact(&mut head)).await,
        Ok(Ok(_)) if &head == b"HTTP/1.1 200"
    )
}

/// Many pods run as one service account and so share one SPIFFE ID. A cap
/// that counted the SPIFFE ID alone would turn the replica that happens to
/// connect last away, however politely it behaves; it must count the pods.
#[tokio::test]
async fn the_replicas_of_one_service_account_are_not_refused_for_sharing_an_identity() {
    let pki = Pki::new();
    let source = pki.workload("backend", None);
    let limits = ServerLimits {
        max_connections: 16,
        max_connections_per_peer: 1,
        ..ServerLimits::default()
    };
    let server = TestServer::start(server_tls(&source, false), limits, describe).await;

    // Three pods of the service account `agent`, a connection each.
    let pods: Vec<_> = (1..=3)
        .map(|n| client_tls(&pki.workload("agent", Some(n)), &spiffe("backend")))
        .collect();
    let mut held = Vec::new();
    for (index, pod) in pods.iter().enumerate() {
        let mut stream = http1_tls(server.addr, pod).await;
        assert!(
            is_answered(&mut stream).await,
            "pod {} of the same service account was refused",
            index + 1
        );
        held.push(stream);
    }
    // The cap still holds for each pod: a second connection of the first is
    // refused, whichever certificate of that pod it uses.
    let mut second = http1_tls(server.addr, &pods[0]).await;
    assert!(!is_answered(&mut second).await);
    server.stop().await;
}

// ---- A bundle that only gains an authority --------------------------------

/// Rotating a trust bundle by adding the next authority is how every
/// two-phase CA rotation starts, and every peer is still vouched for by the
/// authority it was verified against. It must not cost any of them a request.
#[tokio::test]
async fn adding_an_authority_to_the_servers_bundle_does_not_cut_a_peer_that_is_still_trusted() {
    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    let paths = server_files(&pki, dir.path());
    let source = IdentitySource::from_files(paths.clone(), pki.clock.clone()).unwrap();

    let started = Arc::new(tokio::sync::Notify::new());
    let started_by = started.clone();
    let handler = move |_request: Request<Incoming>, _peer: Arc<PeerIdentity>| {
        let started = started_by.clone();
        async move {
            started.notify_one();
            tokio::time::sleep(Duration::from_millis(600)).await;
            json_response(StatusCode::OK, "finished")
        }
    };
    let server = TestServer::start(server_tls(&source, false), quick(), handler).await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut h2 = H2::connect(server.addr, &client).await;

    let mut in_flight_sender = h2.sender.clone();
    let in_flight = tokio::spawn(async move {
        in_flight_sender
            .send_request(H2::request("/slow"))
            .await
            .map(|response| response.status())
    });
    tokio::time::timeout(PATIENCE, started.notified())
        .await
        .unwrap();

    // The bundle gains an authority; the one that signed the client stays.
    let next = DevCa::generate(pki.ca.trust_domain()).unwrap();
    let both = format!("{}{}", pki.ca.bundle_pem(), next.bundle_pem());
    write_file(&paths.trust_bundle, both.as_bytes(), 0o644);
    source.reload().unwrap();

    // Give the server several check intervals to act on the change.
    tokio::time::sleep(Duration::from_millis(200)).await;

    let outcome = tokio::time::timeout(PATIENCE, in_flight)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        outcome.ok(),
        Some(StatusCode::OK),
        "a request in flight for a peer that the bundle still vouches for was cut"
    );
    assert_eq!(
        h2.status("/after").await.ok(),
        Some(StatusCode::OK),
        "a peer that the bundle still vouches for was refused"
    );
    server.stop().await;
}

// ---- A very large request timeout is no timeout --------------------------

#[tokio::test]
async fn a_connection_at_its_maximum_age_finishes_its_request_when_the_request_timeout_is_unbounded()
 {
    async fn slow(_request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Full<Bytes>> {
        tokio::time::sleep(Duration::from_millis(600)).await;
        json_response(StatusCode::OK, "done")
    }
    let limits = ServerLimits {
        max_connection_age: Duration::from_millis(200),
        // "A duration too large to add to the clock means no limit."
        request_timeout: Duration::MAX,
        ..quick()
    };
    let pki = Pki::new();
    let source = pki.workload("backend", None);
    let server = TestServer::start(server_tls(&source, false), limits, slow).await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut h2 = H2::connect(server.addr, &client).await;
    assert_eq!(
        h2.status("/slow").await.ok(),
        Some(StatusCode::OK),
        "the age limit cut a request it promised to finish"
    );
    assert!(h2.has_ended().await);
    server.stop().await;
}

// ---- The status of a refusal ----------------------------------------------

/// A peer whose certificate ended gets `401` whether or not the server's own
/// timer has already noticed. The timer only decides when the connection is
/// closed; it does not change what an expired caller is told.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_peer_is_always_told_401_even_when_the_supervisor_noticed_first() {
    let pki = Pki::new();
    let server_clock = Arc::new(ManualClock::new(NOW));
    let mut long = template("backend");
    long.not_after = NOW.plus(DAY);
    let source = IdentitySource::fixed(
        pki.identity(&pki.ca.issue_unchecked(&long).unwrap()),
        server_clock.clone(),
    );
    let calls = Arc::new(AtomicBool::new(false));
    let calls_by = calls.clone();
    let handler = move |request: Request<Incoming>, peer: Arc<PeerIdentity>| {
        calls_by.store(true, Ordering::SeqCst);
        describe(request, peer)
    };
    let server = TestServer::start(server_tls(&source, false), quick(), handler).await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));

    let mut unauthorized = 0_u32;
    let mut unavailable = 0_u32;
    for _ in 0..40 {
        server_clock.set(NOW);
        let mut h2 = H2::connect(server.addr, &client).await;
        assert_eq!(h2.status("/one").await.ok(), Some(StatusCode::OK));
        calls.store(false, Ordering::SeqCst);
        server_clock.advance(HOUR * 2);
        match h2.status("/two").await {
            Ok(StatusCode::UNAUTHORIZED) => unauthorized += 1,
            Ok(StatusCode::SERVICE_UNAVAILABLE) => unavailable += 1,
            // The connection was already closed by the server's own timer.
            Err(_) => {}
            Ok(other) => panic!("an expired peer got {other}"),
        }
        assert!(
            !calls.load(Ordering::SeqCst),
            "the handler ran for an expired peer"
        );
    }
    assert_eq!(
        unavailable,
        0,
        "{unavailable} of {} refusals of an expired peer said 503 and not 401",
        unauthorized + unavailable
    );
    server.stop().await;
}

// ---- Unix sockets ---------------------------------------------------------

mod uds {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener as StdUnixListener, UnixStream as StdUnixStream};
    use std::sync::{Arc, Barrier};

    use bytes::Bytes;
    use http::{Request, Response, StatusCode};
    use http_body_util::Full;
    use hyper::body::Incoming;
    use std::sync::atomic::Ordering;
    use tatarus_net::{
        PeerCredPolicy, ServerLimits, SocketMode, UdsListener, UdsPeer, json_response, serve_uds,
    };
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixStream;

    use crate::common::{PATIENCE, count_log_events};

    /// A local user who may open the socket file but is not the user the
    /// policy admits can make the server refuse connections at the speed of
    /// `connect`. What the server writes for each must not grow with them.
    #[tokio::test]
    async fn a_flood_from_the_wrong_local_user_writes_a_bounded_number_of_log_events() {
        async fn never(_request: Request<Incoming>, _peer: UdsPeer) -> Response<Full<Bytes>> {
            json_response(StatusCode::OK, "served")
        }
        let (events, _guard) = count_log_events();
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s.sock");
        let me = std::fs::metadata(dir.path()).unwrap().uid();
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let server = tokio::spawn(serve_uds(
            listener,
            // Every connection here is from `me`, which is not who is admitted.
            PeerCredPolicy {
                uid: me.wrapping_add(1),
                gid: None,
            },
            ServerLimits::default(),
            never,
            async move {
                drop(stopped.await);
            },
        ));
        for _ in 0..300 {
            let mut stream = UnixStream::connect(&path).await.unwrap();
            let mut byte = [0_u8; 1];
            // Closed without a byte: the read ends with end of file or a reset.
            drop(
                tokio::time::timeout(PATIENCE, stream.read(&mut byte))
                    .await
                    .unwrap(),
            );
        }
        let written = events.load(Ordering::SeqCst);
        stop.send(()).unwrap_or_default();
        drop(tokio::time::timeout(PATIENCE, server).await);
        assert!(
            written <= 6,
            "300 refused local connections wrote {written} log events at info level or above"
        );
    }

    /// Several processes starting at once on a path that holds a socket
    /// nobody listens on, as when a service is restarted by two supervisors.
    /// However the threads interleave, at most one of them may be told it
    /// owns the path, and whoever is told so must be reachable there.
    #[test]
    fn concurrent_binds_on_an_abandoned_socket_leave_at_most_one_owner_and_it_is_reachable() {
        const THREADS: usize = 8;
        const ROUNDS: usize = 200;
        let dir = tempfile::tempdir().unwrap();
        let mut split_brain = 0_u32;
        let mut unreachable = 0_u32;
        let mut nobody = 0_u32;
        for round in 0..ROUNDS {
            let path = dir.path().join(format!("r{round}.sock"));
            drop(StdUnixListener::bind(&path).unwrap());
            let barrier = Arc::new(Barrier::new(THREADS));
            let handles: Vec<_> = (0..THREADS)
                .map(|_| {
                    let (path, barrier) = (path.clone(), barrier.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        UdsListener::bind(&path, SocketMode::OwnerOnly)
                    })
                })
                .collect();
            let owners: Vec<_> = handles
                .into_iter()
                .filter_map(|handle| handle.join().unwrap().ok())
                .collect();
            match owners.len() {
                0 => nobody += 1,
                1 => {
                    if StdUnixStream::connect(&path).is_err() {
                        unreachable += 1;
                    }
                }
                _ => split_brain += 1,
            }
            drop(owners);
            // Nothing of the staging directories is left behind.
            let leftovers: Vec<_> = fs::read_dir(dir.path())
                .unwrap()
                .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
                .filter(|name| name.starts_with(".tatarus-"))
                .collect();
            assert!(leftovers.is_empty(), "round {round}: {leftovers:?}");
            fs::remove_file(&path).ok();
        }
        let _ = fs::symlink_metadata(dir.path()).unwrap().ino();
        assert_eq!(
            (split_brain, unreachable, nobody),
            (0, 0, 0),
            "of {ROUNDS} rounds: {split_brain} with two owners, {unreachable} with an owner nobody could reach, {nobody} with none"
        );
    }
}

// ---- The same limits over HTTP/1.1 ---------------------------------------

mod http1 {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn limits() -> ServerLimits {
        ServerLimits {
            first_request_timeout: Duration::from_millis(300),
            idle_timeout: Duration::from_millis(300),
            credential_check_interval: Duration::from_millis(20),
            ..ServerLimits::default()
        }
    }

    async fn ends(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> bool {
        tokio::time::timeout(PATIENCE, async {
            let mut buffer = [0_u8; 512];
            loop {
                match stream.read(&mut buffer).await {
                    Ok(0) | Err(_) => return,
                    Ok(_) => {}
                }
            }
        })
        .await
        .is_ok()
    }

    #[tokio::test]
    async fn a_peer_that_sends_nothing_is_closed_at_the_first_request_deadline() {
        let pki = Pki::new();
        let server = TestServer::start(
            server_tls(&pki.workload("backend", None), false),
            limits(),
            describe,
        )
        .await;
        let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
        let mut stream = http1_tls(server.addr, &client).await;
        let started = std::time::Instant::now();
        assert!(ends(&mut stream).await);
        assert!(
            started.elapsed() < Duration::from_secs(3),
            "closed after {:?}",
            started.elapsed()
        );
        server.stop().await;
    }

    #[tokio::test]
    async fn a_connection_idle_after_its_response_is_closed_and_a_late_request_gets_nothing() {
        let pki = Pki::new();
        let server = TestServer::start(
            server_tls(&pki.workload("backend", None), false),
            limits(),
            describe,
        )
        .await;
        let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
        let mut stream = http1_tls(server.addr, &client).await;
        assert!(is_answered(&mut stream).await);
        assert!(ends(&mut stream).await);
        assert_eq!(server.calls(), 1);
        server.stop().await;
    }

    #[tokio::test]
    async fn an_idle_connection_is_closed_when_the_peers_certificate_ends() {
        let pki = Pki::new();
        let server_clock = Arc::new(ManualClock::new(NOW));
        let mut long = template("backend");
        long.not_after = NOW.plus(DAY);
        let source = IdentitySource::fixed(
            pki.identity(&pki.ca.issue_unchecked(&long).unwrap()),
            server_clock.clone(),
        );
        let server = TestServer::start(
            server_tls(&source, false),
            ServerLimits {
                idle_timeout: Duration::from_secs(600),
                first_request_timeout: Duration::from_secs(600),
                header_read_timeout: Duration::from_secs(600),
                ..limits()
            },
            describe,
        )
        .await;
        let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
        let mut stream = http1_tls(server.addr, &client).await;
        assert!(is_answered(&mut stream).await);
        server_clock.advance(HOUR * 2);
        assert!(
            ends(&mut stream).await,
            "an expired peer kept an idle HTTP/1.1 connection"
        );
        server.stop().await;
    }

    #[tokio::test]
    async fn an_expired_peer_that_asks_is_told_401_and_the_connection_closes() {
        let pki = Pki::new();
        let server_clock = Arc::new(ManualClock::new(NOW));
        let mut long = template("backend");
        long.not_after = NOW.plus(DAY);
        let source = IdentitySource::fixed(
            pki.identity(&pki.ca.issue_unchecked(&long).unwrap()),
            server_clock.clone(),
        );
        let server = TestServer::start(
            server_tls(&source, false),
            ServerLimits {
                credential_check_interval: Duration::from_secs(600),
                idle_timeout: Duration::from_secs(600),
                first_request_timeout: Duration::from_secs(600),
                header_read_timeout: Duration::from_secs(600),
                ..limits()
            },
            describe,
        )
        .await;
        let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
        let mut stream = http1_tls(server.addr, &client).await;
        assert!(is_answered(&mut stream).await);
        server_clock.advance(HOUR * 2);
        stream
            .write_all(b"GET /late HTTP/1.1\r\nHost: b\r\n\r\n")
            .await
            .unwrap();
        let mut answer = Vec::new();
        drop(tokio::time::timeout(PATIENCE, stream.read_to_end(&mut answer)).await);
        // What is left of the first response, then the refusal of the second.
        let answer = String::from_utf8_lossy(&answer);
        assert!(answer.contains("HTTP/1.1 401 Unauthorized"), "{answer:?}");
        assert!(!answer.contains("path=/late"), "{answer:?}");
        assert_eq!(server.calls(), 1, "the handler ran for an expired peer");
        server.stop().await;
    }
}

// ---- A request that never finishes arriving -------------------------------

/// The request's headers start (`HEADERS` without `END_HEADERS`) and the
/// continuation never comes. No request exists for the service, so none of
/// the per-request limits applies; the first-request deadline must.
#[tokio::test]
async fn an_http2_peer_that_starts_a_request_and_never_finishes_its_headers_is_closed() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits {
            first_request_timeout: Duration::from_millis(300),
            idle_timeout: Duration::from_secs(600),
            credential_check_interval: Duration::from_millis(20),
            ..ServerLimits::default()
        },
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut config = (*client.rustls_config()).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(server.addr).await.unwrap();
    let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    let mut bytes = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    // An empty SETTINGS frame, then HEADERS for stream 1 with the pseudo
    // headers `:method GET`, `:scheme https`, `:path /` and no END_HEADERS.
    bytes.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    bytes.extend_from_slice(&[0, 0, 3, 1, 0, 0, 0, 0, 1, 0x82, 0x87, 0x84]);
    stream.write_all(&bytes).await.unwrap();

    let started = std::time::Instant::now();
    let ended = tokio::time::timeout(PATIENCE, async {
        let mut buffer = [0_u8; 512];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(ended.is_ok(), "the connection was never closed");
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "closed after {:?}",
        started.elapsed()
    );
    assert_eq!(server.calls(), 0);
    server.stop().await;
}

// ---- Streams that are reset faster than they are served -------------------

/// A client of the server that speaks HTTP/2 by hand, past the preface and an
/// empty `SETTINGS` frame, so that a test can write the frames it wants.
async fn raw_http2(
    addr: std::net::SocketAddr,
    tls: &ClientTls,
) -> tokio_rustls::client::TlsStream<TcpStream> {
    use tokio::io::AsyncWriteExt;

    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::IpAddress(std::net::Ipv4Addr::LOCALHOST.into());
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    let mut preface = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".to_vec();
    preface.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    stream.write_all(&preface).await.unwrap();
    stream
}

/// What the server sent, read until it closed the connection or `PATIENCE`
/// passed: the error code of every `GOAWAY`, the count of `RST_STREAM`, the
/// acknowledgements of `PING` and `SETTINGS`, and the streams that got a
/// `HEADERS` frame back (a response).
#[derive(Debug, Default)]
struct Frames {
    goaway_codes: Vec<u32>,
    resets: usize,
    ping_acks: usize,
    settings_acks: usize,
    response_streams: Vec<u32>,
    closed: bool,
}

async fn frames_until_close(stream: &mut tokio_rustls::client::TlsStream<TcpStream>) -> Frames {
    frames_for(stream, PATIENCE).await
}

/// Like [`frames_until_close`], but stops reading after `window` when the
/// connection is still open, so a test that expects it to stay open does not
/// wait for `PATIENCE`.
async fn frames_for(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    window: Duration,
) -> Frames {
    use tokio::io::AsyncReadExt;

    let mut seen = Frames::default();
    let mut pending: Vec<u8> = Vec::new();
    let read = tokio::time::timeout(window, async {
        let mut chunk = [0_u8; 4096];
        loop {
            match stream.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => pending.extend_from_slice(chunk.get(..n).unwrap_or(&[])),
            }
        }
    })
    .await;
    seen.closed = read.is_ok();
    let mut rest = pending.as_slice();
    while let Some((head, after)) = rest.split_first_chunk::<9>() {
        let length = usize::try_from(u32::from_be_bytes([0, head[0], head[1], head[2]]))
            .unwrap_or(usize::MAX);
        let Some((payload, next)) = after.split_at_checked(length) else {
            break;
        };
        let flags = head[4];
        match head[3] {
            1 => seen.response_streams.push(u32::from_be_bytes([
                head[5] & 0x7f,
                head[6],
                head[7],
                head[8],
            ])),
            3 => seen.resets = seen.resets.saturating_add(1),
            4 if flags & 1 == 1 => seen.settings_acks = seen.settings_acks.saturating_add(1),
            6 if flags & 1 == 1 => seen.ping_acks = seen.ping_acks.saturating_add(1),
            7 => {
                if let Some(code) = payload.get(4..8) {
                    seen.goaway_codes
                        .push(u32::from_be_bytes([code[0], code[1], code[2], code[3]]));
                }
            }
            _ => {}
        }
        rest = next;
    }
    seen
}

const ENHANCE_YOUR_CALM: u32 = 0xb;

/// HTTP/2 "rapid reset": the peer opens a stream and cancels it at once, over
/// and over, so the server does the work of accepting streams that nobody
/// will wait for. The streams are not open long enough to reach the
/// concurrent-stream limit. The server must close the connection.
#[tokio::test]
async fn an_http2_peer_that_cancels_streams_faster_than_they_are_accepted_is_closed() {
    use tokio::io::AsyncWriteExt;

    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    // One write, so the server reads every frame before it can serve one:
    // HEADERS (END_STREAM and END_HEADERS) for `GET /`, then RST_STREAM CANCEL.
    let mut burst = Vec::new();
    for n in 0_u32..1000 {
        let id = (2 * n + 1).to_be_bytes();
        burst.extend_from_slice(&[0, 0, 3, 1, 5, id[0], id[1], id[2], id[3], 0x82, 0x87, 0x84]);
        burst.extend_from_slice(&[0, 0, 4, 3, 0, id[0], id[1], id[2], id[3], 0, 0, 0, 8]);
    }
    stream.write_all(&burst).await.unwrap();

    let seen = frames_until_close(&mut stream).await;
    assert!(seen.closed, "the connection stayed open: {seen:?}");
    assert!(
        seen.goaway_codes.contains(&ENHANCE_YOUR_CALM),
        "no GOAWAY ENHANCE_YOUR_CALM: {seen:?}"
    );
    assert!(
        server.calls() < 100,
        "the handler ran {} times for streams that were cancelled",
        server.calls()
    );
    server.stop().await;
}

/// The other half of the same exposure: each malformed request costs the
/// server a `RST_STREAM` of its own, and the peer holds no stream open. Here a
/// request has no `:path`.
#[tokio::test]
async fn an_http2_peer_that_provokes_a_reset_for_every_request_is_closed() {
    use tokio::io::AsyncWriteExt;

    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    let mut burst = Vec::new();
    for n in 0_u32..3000 {
        let id = (2 * n + 1).to_be_bytes();
        burst.extend_from_slice(&[0, 0, 2, 1, 5, id[0], id[1], id[2], id[3], 0x82, 0x87]);
    }
    stream.write_all(&burst).await.unwrap();

    let seen = frames_until_close(&mut stream).await;
    assert!(seen.closed, "the connection stayed open: {seen:?}");
    assert!(
        seen.goaway_codes.contains(&ENHANCE_YOUR_CALM),
        "no GOAWAY ENHANCE_YOUR_CALM: {seen:?}"
    );
    assert!(
        seen.resets > 0,
        "the requests were not answered with resets: {seen:?}"
    );
    assert_eq!(server.calls(), 0);
    server.stop().await;
}

/// HTTP/2 "CONTINUATION flood": a header block that never ends. `HEADERS`
/// without `END_HEADERS` is followed by `CONTINUATION` frames without end, so
/// no request ever exists for a per-request limit to apply to, while the server
/// is made to buffer what arrives. The bound is the header limit of the server.
#[tokio::test]
async fn an_http2_peer_that_never_ends_a_header_block_is_closed() {
    use tokio::io::AsyncWriteExt;

    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    // HEADERS for stream 1 (`:method GET`, `:scheme https`, `:path /`), no
    // END_HEADERS, then 16 KiB CONTINUATION frames of padding-like bytes. The
    // server has to stop long before 4 MiB, which is 128 times its header limit.
    let mut headers = vec![0, 0, 3, 1, 0, 0, 0, 0, 1, 0x82, 0x87, 0x84];
    stream.write_all(&headers).await.unwrap();
    headers.clear();
    let mut continuation = vec![0, 0x40, 0, 9, 0, 0, 0, 0, 1];
    continuation.extend(std::iter::repeat_n(0_u8, 16 * 1024));
    // The server may close while the peer is still writing: a failed write is
    // the expected end of the flood, not a failure of the test.
    for _ in 0..256 {
        if stream.write_all(&continuation).await.is_err() {
            break;
        }
    }

    let started = std::time::Instant::now();
    let seen = frames_until_close(&mut stream).await;
    assert!(seen.closed, "the connection stayed open: {seen:?}");
    // Not the first-request timeout (10 s by default), which would also end this
    // connection but only after the server had buffered whatever arrived until then.
    assert!(
        seen.goaway_codes.contains(&ENHANCE_YOUR_CALM),
        "no GOAWAY ENHANCE_YOUR_CALM: {seen:?}"
    );
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "closed after {:?}",
        started.elapsed()
    );
    assert_eq!(server.calls(), 0);
    server.stop().await;
}

// ---- Frames that ask for an answer, sent in bulk --------------------------

/// How much a peer that never reads can make the server take in before the
/// server stops reading. Each answer the server owes is queued behind a socket
/// that the peer does not drain, so the server must apply back-pressure and not
/// grow a queue. The two socket buffers on loopback hold a few MiB; ten times
/// that is far past them and far below what an unbounded queue would take in
/// the time allowed.
const UNREAD_FLOOD_BUDGET: usize = 64 << 20;

/// Writes `frame` over and over without reading anything back, until the
/// budget is written, the write fails, or `window` passes. Returns what it
/// managed to write and how it ended.
async fn flood_without_reading(
    stream: &mut tokio_rustls::client::TlsStream<TcpStream>,
    frame: &[u8],
    window: Duration,
) -> (usize, &'static str) {
    use tokio::io::AsyncWriteExt;

    let chunk: Vec<u8> = frame
        .iter()
        .copied()
        .cycle()
        .take(frame.len().saturating_mul(4096))
        .collect();
    let mut written = 0_usize;
    let outcome = tokio::time::timeout(window, async {
        while written < UNREAD_FLOOD_BUDGET {
            if stream.write_all(&chunk).await.is_err() {
                return "closed";
            }
            written = written.saturating_add(chunk.len());
        }
        "budget written"
    })
    .await
    .unwrap_or("stalled");
    (written, outcome)
}

/// Slow-reader exposure of `PING`: every ping is owed an acknowledgement, and
/// a peer that sends pings and never reads makes the server hold them. Either
/// the server closes the connection or it stops reading from it; what it must
/// not do is keep reading and queue the answers.
#[tokio::test]
async fn an_http2_peer_that_sends_pings_and_never_reads_cannot_make_the_server_queue_the_answers() {
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    let mut ping = vec![0, 0, 8, 6, 0, 0, 0, 0, 0];
    ping.extend_from_slice(&[7; 8]);
    let (written, outcome) =
        flood_without_reading(&mut stream, &ping, Duration::from_secs(5)).await;
    assert_ne!(
        outcome, "budget written",
        "the server took in {written} bytes of pings from a peer that read nothing"
    );
    drop(stream);
    server.stop().await;
}

/// The same for `SETTINGS`, which the server must also acknowledge.
#[tokio::test]
async fn an_http2_peer_that_sends_settings_and_never_reads_cannot_make_the_server_queue_the_answers()
 {
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    let (written, outcome) = flood_without_reading(
        &mut stream,
        &[0, 0, 0, 4, 0, 0, 0, 0, 0],
        Duration::from_secs(5),
    )
    .await;
    assert_ne!(
        outcome, "budget written",
        "the server took in {written} bytes of SETTINGS from a peer that read nothing"
    );
    drop(stream);
    server.stop().await;
}

/// A peer that does read gets one acknowledgement per frame and no more, so
/// the answers are not an amplifier, and a request sent after the flood on the
/// same connection is still served.
#[tokio::test]
async fn pings_and_settings_in_bulk_are_answered_once_each_and_the_connection_still_serves() {
    use tokio::io::AsyncWriteExt;

    const COUNT: u64 = 5_000;
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    let mut burst = Vec::new();
    for n in 0..COUNT {
        burst.extend_from_slice(&[0, 0, 8, 6, 0, 0, 0, 0, 0]);
        burst.extend_from_slice(&n.to_be_bytes());
        burst.extend_from_slice(&[0, 0, 0, 4, 0, 0, 0, 0, 0]);
    }
    // A request for `GET /` on stream 1 (END_STREAM and END_HEADERS), after
    // the flood.
    burst.extend_from_slice(&[0, 0, 3, 1, 5, 0, 0, 0, 1, 0x82, 0x87, 0x84]);
    stream.write_all(&burst).await.unwrap();

    let seen = frames_for(&mut stream, Duration::from_secs(5)).await;
    assert!(!seen.closed, "the server closed the connection: {seen:?}");
    assert!(
        seen.response_streams.contains(&1),
        "the request after the flood was not answered: {seen:?}"
    );
    assert!(
        seen.ping_acks <= usize::try_from(COUNT).unwrap(),
        "{} acknowledgements for {COUNT} pings",
        seen.ping_acks
    );
    // The empty `SETTINGS` of the preface is acknowledged too.
    assert!(
        seen.settings_acks <= usize::try_from(COUNT).unwrap() + 1,
        "{} acknowledgements for {COUNT} settings frames",
        seen.settings_acks
    );
    assert_eq!(server.calls(), 1);
    drop(stream);
    server.stop().await;
}

/// HTTP/2 "empty frames flood": `DATA` frames with no payload and no
/// `END_STREAM` do no work for the peer and cost the server a frame each. The
/// server must close the connection.
#[tokio::test]
async fn an_http2_peer_that_sends_empty_data_frames_is_closed() {
    use tokio::io::AsyncWriteExt;

    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut stream = raw_http2(server.addr, &client).await;

    // HEADERS for stream 1 (`GET /`, END_HEADERS only, so the body stays
    // open), then empty DATA frames without END_STREAM.
    let mut burst = vec![0, 0, 3, 1, 4, 0, 0, 0, 1, 0x82, 0x87, 0x84];
    for _ in 0..20_000 {
        burst.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0, 1]);
    }
    stream.write_all(&burst).await.unwrap();

    let seen = frames_until_close(&mut stream).await;
    assert!(seen.closed, "the connection stayed open: {seen:?}");
    assert!(
        seen.goaway_codes.contains(&ENHANCE_YOUR_CALM),
        "no GOAWAY ENHANCE_YOUR_CALM: {seen:?}"
    );
    drop(stream);
    server.stop().await;
}
