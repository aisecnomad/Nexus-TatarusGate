//! The proxy end to end on loopback: an allowlisted `CONNECT` relays bytes
//! and is recorded, every refusal and outage answers the right status and
//! connects nothing, malformed requests are refused before any decision, a
//! plain request is rebuilt without its proxy headers, and the connection
//! cap holds.
//!
//! A stream that is open is put to the authority again at an interval, and a
//! refusal, an error or a late answer cuts it at once. Those tests use
//! intervals of tens to hundreds of milliseconds on loopback and real time,
//! because the crate does not enable tokio's paused clock. They bound what
//! must happen from below (a question is never early) and give what must be
//! prompt a wide margin over the scheduler, never a tight upper bound.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use tatarus_net::{
    PeerCredPolicy, ServerLimits, SocketMode, UdsListener, UdsPeer, json_response, read_limited,
    serve_uds,
};
use tatarus_sidecar::{
    Authority, AuthorityError, Decision, DenyAllAuthority, EgressRequest, EgressRule,
    MemoryRecorder, Outcome, Proxy, ProxyLimits, RequestKind, UdsAuthority,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tokio::time::timeout;

const SHORT: Duration = Duration::from_secs(5);

/// An authority that allows everything and counts what it was asked.
#[derive(Clone)]
struct AllowAll(Arc<AtomicUsize>);

impl Authority for AllowAll {
    async fn authorize(&self, _request: &EgressRequest) -> Result<Decision, AuthorityError> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(Decision::Allow)
    }
}

/// An authority that fails as an outage.
struct Broken;

impl Authority for Broken {
    async fn authorize(&self, _request: &EgressRequest) -> Result<Decision, AuthorityError> {
        Err(AuthorityError::Protocol("broken on purpose"))
    }
}

fn limits() -> ProxyLimits {
    ProxyLimits {
        authority_timeout: Duration::from_millis(300),
        connect_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(2),
        shutdown_grace: Duration::from_millis(500),
        head: tatarus_sidecar::head::HeadLimits {
            read_timeout: Duration::from_secs(2),
            ..tatarus_sidecar::head::HeadLimits::default()
        },
        ..ProxyLimits::default()
    }
}

/// The local name every test allowlists. It resolves to loopback, which the
/// proxy refuses unless the rule says the destination is internal.
const LOCAL: &str = "localhost";

fn internal_rule(port: u16) -> Vec<EgressRule> {
    vec![EgressRule::new(LOCAL.to_owned(), Some(port)).with_internal(true)]
}

struct Running<A: Authority> {
    address: SocketAddr,
    proxy: Arc<Proxy<A, MemoryRecorder>>,
    stop: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<tatarus_sidecar::ShutdownReport>,
}

impl<A: Authority> Running<A> {
    async fn stop(mut self) -> tatarus_sidecar::ShutdownReport {
        self.stop.take().unwrap().send(()).unwrap();
        self.task.await.unwrap()
    }

    fn records(&self) -> Vec<tatarus_sidecar::DecisionRecord> {
        self.proxy.recorder().records()
    }

    async fn settled_records(&self, expected: usize) -> Vec<tatarus_sidecar::DecisionRecord> {
        let deadline = tokio::time::Instant::now().checked_add(SHORT).unwrap();
        loop {
            let records = self.records();
            if records.len() >= expected || tokio::time::Instant::now() >= deadline {
                return records;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

async fn start<A: Authority>(
    rules: Vec<EgressRule>,
    authority: A,
    limits: ProxyLimits,
) -> Running<A> {
    let proxy = Arc::new(Proxy::new(
        rules,
        authority,
        MemoryRecorder::new(),
        20_001,
        limits,
    ));
    let listener = Proxy::<A, MemoryRecorder>::bind_loopback(0).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let task = tokio::spawn(Arc::clone(&proxy).serve(listener, async {
        stopped.await.ok();
    }));
    Running {
        address,
        proxy,
        stop: Some(stop),
        task,
    }
}

/// A TCP echo server. Returns its address and the count of accepted
/// connections.
async fn echo_server() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buffer = [0u8; 1024];
                while let Ok(n) = stream.read(&mut buffer).await {
                    if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    (address, accepted)
}

/// A listener that only counts connections. Any count above zero means the
/// proxy connected where it should not have.
async fn sentinel() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&accepted);
    tokio::spawn(async move {
        loop {
            let (_stream, _) = listener.accept().await.unwrap();
            counter.fetch_add(1, Ordering::SeqCst);
        }
    });
    (address, accepted)
}

/// An HTTP server that answers every request with the bytes it received.
async fn http_echo_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut received = Vec::new();
                let mut buffer = [0u8; 1024];
                loop {
                    let n = stream.read(&mut buffer).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    received.extend_from_slice(&buffer[..n]);
                    // The proxy half-closes after the body, so reading to
                    // EOF is enough.
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    received.len()
                );
                stream.write_all(head.as_bytes()).await.unwrap();
                stream.write_all(&received).await.unwrap();
                stream.shutdown().await.unwrap();
            });
        }
    });
    address
}

/// What the fake Engine answers.
#[derive(Clone, Copy)]
enum FakeAnswer {
    Allow,
    Deny,
    /// Allows the first question it is asked and denies every later one.
    AllowThenDeny,
    Hang,
    Garbage,
    Array,
    ObjectDecision,
    WrongStatus,
}

/// Serves a fake Engine on a Unix socket in `dir`. Returns the socket path,
/// the requests it decoded, and a handle that stops it when dropped.
async fn fake_authority(
    dir: &Path,
    answer: FakeAnswer,
) -> (
    PathBuf,
    Arc<std::sync::Mutex<Vec<serde_json::Value>>>,
    oneshot::Sender<()>,
) {
    let socket = dir.join("engine.sock");
    let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
    let policy = PeerCredPolicy::current_process().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let (stop, stopped) = oneshot::channel::<()>();
    let handler = {
        let seen = Arc::clone(&seen);
        move |request: Request<Incoming>, _peer: UdsPeer| {
            let seen = Arc::clone(&seen);
            async move {
                assert_eq!(request.uri().path(), tatarus_sidecar::AUTHORIZE_PATH);
                let body = read_limited(request.into_body(), 4096).await.unwrap();
                let value: serde_json::Value = serde_json::from_slice(&body).unwrap();
                let nth = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(value);
                    seen.len()
                };
                let reply: Response<Full<Bytes>> = match answer {
                    FakeAnswer::Allow => {
                        json_response(StatusCode::OK, r#"{"v":1,"decision":"allow"}"#)
                    }
                    FakeAnswer::Deny => json_response(
                        StatusCode::OK,
                        r#"{"v":1,"decision":"deny","reason":"budget exhausted"}"#,
                    ),
                    FakeAnswer::AllowThenDeny if nth == 1 => {
                        json_response(StatusCode::OK, r#"{"v":1,"decision":"allow"}"#)
                    }
                    FakeAnswer::AllowThenDeny => json_response(
                        StatusCode::OK,
                        r#"{"v":1,"decision":"deny","reason":"workload killed"}"#,
                    ),
                    FakeAnswer::Hang => {
                        tokio::time::sleep(Duration::from_secs(3)).await;
                        json_response(StatusCode::OK, r#"{"v":1,"decision":"allow"}"#)
                    }
                    FakeAnswer::Garbage => {
                        json_response(StatusCode::OK, r#"{"v":1,"decision":"maybe"}"#)
                    }
                    FakeAnswer::Array => json_response(StatusCode::OK, r#"[1,"allow",null]"#),
                    FakeAnswer::ObjectDecision => {
                        json_response(StatusCode::OK, r#"{"v":1,"decision":{"allow":null}}"#)
                    }
                    FakeAnswer::WrongStatus => json_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        r#"{"v":1,"decision":"allow"}"#,
                    ),
                };
                reply
            }
        }
    };
    tokio::spawn(serve_uds(
        listener,
        policy,
        ServerLimits::default(),
        handler,
        async {
            stopped.await.ok();
        },
    ));
    (socket, seen, stop)
}

fn uds_authority(socket: &Path) -> UdsAuthority {
    UdsAuthority::new(
        socket,
        PeerCredPolicy::current_process().unwrap(),
        Duration::from_millis(300),
    )
}

/// Reads a response head from `stream` and returns its status code.
async fn read_status(stream: &mut TcpStream) -> u16 {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = timeout(SHORT, stream.read(&mut byte))
            .await
            .unwrap()
            .unwrap();
        assert!(n == 1, "stream ended before a response head: {head:?}");
        head.push(byte[0]);
        if head.ends_with(b"\r\n\r\n") {
            break;
        }
        assert!(head.len() < 8192);
    }
    let text = String::from_utf8(head).unwrap();
    let status = text.split(' ').nth(1).unwrap();
    status.parse().unwrap()
}

async fn send(address: SocketAddr, request: &[u8]) -> (TcpStream, u16) {
    let mut stream = TcpStream::connect(address).await.unwrap();
    stream.write_all(request).await.unwrap();
    let status = read_status(&mut stream).await;
    (stream, status)
}

async fn with_timeout<F: Future>(future: F) -> F::Output {
    timeout(Duration::from_secs(20), future).await.unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowlisted_connect_tunnels_bytes_and_is_recorded() {
    with_timeout(async {
        let (echo, accepted) = echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let (socket, seen, _stop) = fake_authority(dir.path(), FakeAnswer::Allow).await;
        let running = start(internal_rule(echo.port()), uds_authority(&socket), limits()).await;

        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\nHost: {LOCAL}:{}\r\nProxy-Authorization: Basic c2VjcmV0\r\n\r\n", echo.port(), echo.port());
        let (mut stream, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 200);
        stream.write_all(b"ping through the tunnel").await.unwrap();
        let mut back = [0u8; 23];
        timeout(SHORT, stream.read_exact(&mut back)).await.unwrap().unwrap();
        assert_eq!(&back, b"ping through the tunnel");
        stream.shutdown().await.unwrap();
        drop(stream);

        let records = running.settled_records(1).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].outcome, Outcome::Allowed);
        assert_eq!(records[0].status, Some(200));
        assert_eq!(records[0].bytes_up, 23);
        assert_eq!(records[0].bytes_down, 23);
        let request = records[0].request.as_ref().unwrap();
        assert_eq!(request.host, LOCAL);
        assert_eq!(request.port, echo.port());
        assert_eq!(request.kind, RequestKind::Connect);
        assert_eq!(request.agent_uid, 20_001);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);

        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1);
        assert_eq!(seen[0]["v"], 1);
        assert_eq!(seen[0]["host"], LOCAL);
        assert_eq!(seen[0]["port"], echo.port());
        assert_eq!(seen[0]["kind"], "connect");
        assert_eq!(seen[0]["agent_uid"], 20_001);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn host_outside_the_allowlist_gets_403_and_nothing_is_connected() {
    with_timeout(async {
        let (target, accepted) = sentinel().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let running = start(
            vec![EgressRule::new("api.example.com".to_owned(), Some(443))],
            AllowAll(Arc::clone(&asked)),
            limits(),
        )
        .await;
        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", target.port());
        let (_stream, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 403);
        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::DeniedByRules);
        assert_eq!(records[0].status, Some(403));
        assert_eq!(asked.load(Ordering::SeqCst), 0, "the authority was asked");
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "a connection was made");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authority_deny_is_403_and_nothing_is_connected() {
    with_timeout(async {
        let (target, accepted) = sentinel().await;
        let dir = tempfile::tempdir().unwrap();
        let (socket, _seen, _stop) = fake_authority(dir.path(), FakeAnswer::Deny).await;
        let running = start(
            internal_rule(target.port()),
            uds_authority(&socket),
            limits(),
        )
        .await;
        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", target.port());
        let (_stream, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 403);
        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::DeniedByAuthority {
                reason: "budget exhausted".to_owned()
            }
        );
        assert_eq!(accepted.load(Ordering::SeqCst), 0);

        // The in-process control behaves the same.
        let running2 = start(internal_rule(target.port()), DenyAllAuthority, limits()).await;
        let (_stream, status) = send(running2.address, request.as_bytes()).await;
        assert_eq!(status, 403);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        running.stop().await;
        running2.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authority_outages_are_503_and_nothing_is_connected() {
    with_timeout(async {
        let (target, accepted) = sentinel().await;
        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", target.port());
        let dir = tempfile::tempdir().unwrap();

        // Missing socket.
        let missing = uds_authority(&dir.path().join("absent.sock"));
        let running = start(internal_rule(target.port()), missing, limits()).await;
        let (_s, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 503, "missing socket");
        let records = running.settled_records(1).await;
        assert!(
            matches!(records[0].outcome, Outcome::AuthorityUnavailable { .. }),
            "{records:?}"
        );
        running.stop().await;

        // Socket served by the wrong user.
        let (socket, _seen, stop) = fake_authority(dir.path(), FakeAnswer::Allow).await;
        let mut wrong_user = PeerCredPolicy::current_process().unwrap();
        wrong_user.uid = wrong_user.uid.wrapping_add(1);
        let impostor = UdsAuthority::new(&socket, wrong_user, Duration::from_millis(300));
        let running = start(internal_rule(target.port()), impostor, limits()).await;
        let (_s, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 503, "wrong peer uid");
        running.stop().await;
        drop(stop);

        // An authority that hangs past the timeout.
        let dir2 = tempfile::tempdir().unwrap();
        let (socket, _seen, _stop) = fake_authority(dir2.path(), FakeAnswer::Hang).await;
        let running = start(
            internal_rule(target.port()),
            uds_authority(&socket),
            limits(),
        )
        .await;
        let started = tokio::time::Instant::now();
        let (_s, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 503, "hanging authority");
        assert!(started.elapsed() < Duration::from_secs(2));
        running.stop().await;

        // Garbage and a non-200 status are not decisions.
        for answer in [
            FakeAnswer::Garbage,
            FakeAnswer::WrongStatus,
            FakeAnswer::Array,
            FakeAnswer::ObjectDecision,
        ] {
            let dir = tempfile::tempdir().unwrap();
            let (socket, _seen, _stop) = fake_authority(dir.path(), answer).await;
            let running = start(
                internal_rule(target.port()),
                uds_authority(&socket),
                limits(),
            )
            .await;
            let (_s, status) = send(running.address, request.as_bytes()).await;
            assert_eq!(status, 503);
            let records = running.settled_records(1).await;
            assert_eq!(records.len(), 1);
            assert!(matches!(
                records[0].outcome,
                Outcome::AuthorityUnavailable { .. }
            ));
            assert_eq!(accepted.load(Ordering::SeqCst), 0);
            running.stop().await;
        }

        // An authority implementation that errors.
        let running = start(internal_rule(target.port()), Broken, limits()).await;
        let (_s, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 503);
        running.stop().await;

        assert_eq!(accepted.load(Ordering::SeqCst), 0, "a connection was made");
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn loopback_destination_is_refused_unless_the_rule_says_internal() {
    with_timeout(async {
        let (target, accepted) = sentinel().await;
        let rules = vec![EgressRule::new(LOCAL.to_owned(), Some(target.port()))];
        let running = start(rules, AllowAll(Arc::new(AtomicUsize::new(0))), limits()).await;
        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", target.port());
        let (_s, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 403);
        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::AddressRefused);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malformed_requests_are_400_and_nothing_is_consulted() {
    with_timeout(async {
        let (target, accepted) = sentinel().await;
        let asked = Arc::new(AtomicUsize::new(0));
        let mut limits = limits();
        limits.head.max_head_bytes = 1024;
        let running = start(
            internal_rule(target.port()),
            AllowAll(Arc::clone(&asked)),
            limits,
        )
        .await;
        let port = target.port();
        let long_host = "a".repeat(300);
        // Exactly the head limit with no terminator, so nothing is left
        // unread when the proxy answers.
        let mut oversized = format!("CONNECT {LOCAL}:{port} HTTP/1.1\r\n").into_bytes();
        while oversized.len() < 1024 {
            oversized.extend_from_slice(b"X-Pad: y\r\n");
        }
        oversized.truncate(1024);
        let cases: Vec<(&str, Vec<u8>)> = vec![
            (
                "ip literal",
                format!("CONNECT 127.0.0.1:{port} HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            (
                "ipv6 literal",
                format!("CONNECT [::1]:{port} HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            (
                "missing port",
                format!("CONNECT {LOCAL} HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            (
                "non-numeric port",
                format!("CONNECT {LOCAL}:http HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            (
                "300-byte host",
                format!("CONNECT {long_host}.example.com:{port} HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            ("oversized head", oversized),
            (
                "origin form",
                format!("GET / HTTP/1.1\r\nHost: {LOCAL}:{port}\r\n\r\n").into_bytes(),
            ),
            (
                "https absolute",
                format!("GET https://{LOCAL}:{port}/ HTTP/1.1\r\n\r\n").into_bytes(),
            ),
            (
                "bad header",
                format!("CONNECT {LOCAL}:{port} HTTP/1.1\r\nno colon here\r\n\r\n").into_bytes(),
            ),
            (
                "control byte",
                format!("CONNECT {LOCAL}:{port} HTTP/1.1\r\nX: \x01\r\n\r\n").into_bytes(),
            ),
        ];
        let count = cases.len();
        for (name, request) in cases {
            let (_s, status) = send(running.address, &request).await;
            assert_eq!(status, 400, "{name}");
        }
        let records = running.settled_records(count).await;
        assert_eq!(records.len(), count);
        for record in &records {
            assert!(
                matches!(record.outcome, Outcome::Malformed { .. }),
                "{record:?}"
            );
            assert_eq!(record.status, Some(400));
            assert!(record.request.is_none());
        }
        assert_eq!(asked.load(Ordering::SeqCst), 0, "the authority was asked");
        assert_eq!(accepted.load(Ordering::SeqCst), 0, "a connection was made");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn absolute_uri_request_is_forwarded_without_proxy_headers() {
    with_timeout(async {
        let echo = http_echo_server().await;
        let dir = tempfile::tempdir().unwrap();
        let (socket, seen, _stop) = fake_authority(dir.path(), FakeAnswer::Allow).await;
        let running = start(internal_rule(echo.port()), uds_authority(&socket), limits()).await;
        let request = format!(
            "POST http://{LOCAL}:{}/items?x=1 HTTP/1.1\r\nHost: forged.example\r\nProxy-Authorization: Basic c2VjcmV0\r\nProxy-Connection: keep-alive\r\nConnection: X-Hop\r\nX-Hop: dropped\r\nX-Keep: kept\r\nContent-Length: 5\r\n\r\nhello",
            echo.port()
        );
        let mut stream = TcpStream::connect(running.address).await.unwrap();
        stream.write_all(request.as_bytes()).await.unwrap();
        let mut response = Vec::new();
        timeout(SHORT, stream.read_to_end(&mut response)).await.unwrap().unwrap();
        let text = String::from_utf8(response).unwrap();
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        let (_, echoed) = text.split_once("\r\n\r\n").unwrap();
        assert_eq!(
            echoed,
            format!(
                "POST /items?x=1 HTTP/1.1\r\nHost: {LOCAL}:{}\r\nx-keep: kept\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello",
                echo.port()
            )
        );
        assert!(!echoed.to_ascii_lowercase().contains("proxy-"));
        assert!(!echoed.contains("forged"));
        assert!(!echoed.contains("dropped"));

        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::Allowed);
        assert_eq!(records[0].bytes_up, 5);
        assert!(records[0].bytes_down > 0);
        assert_eq!(
            records[0].request.as_ref().unwrap().kind,
            RequestKind::Http {
                method: "POST".to_owned()
            }
        );
        assert_eq!(seen.lock().unwrap()[0]["method"], "POST");
        running.stop().await;
    })
    .await;
}

#[tokio::test]
async fn lifetime_expiry_never_appends_a_second_status_to_a_partial_response() {
    with_timeout(async {
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = upstream.local_addr().unwrap().port();
        let mut limits = limits();
        limits.connection_lifetime = Duration::from_secs(1);
        let running = start(
            internal_rule(port),
            AllowAll(Arc::new(AtomicUsize::new(0))),
            limits,
        )
        .await;
        let mut client = TcpStream::connect(running.address).await.unwrap();
        let request = format!("GET http://{LOCAL}:{port}/ HTTP/1.1\r\n\r\n");
        client.write_all(request.as_bytes()).await.unwrap();
        let (mut origin, _) = upstream.accept().await.unwrap();
        let mut received = Vec::new();
        origin.read_to_end(&mut received).await.unwrap();
        let partial = b"HTTP/1.1 200 OK\r\nContent-Length: 20\r\n\r\npart";
        origin.write_all(partial).await.unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        assert_eq!(response, partial);
        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::TimedOut);
        assert_eq!(records[0].status, None);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connection_cap_refuses_the_next_connection_with_503() {
    with_timeout(async {
        let mut limits = limits();
        limits.max_connections = 2;
        let running = start(Vec::new(), DenyAllAuthority, limits).await;
        // Two connections that hold their slot by sending nothing.
        let held_a = TcpStream::connect(running.address).await.unwrap();
        let held_b = TcpStream::connect(running.address).await.unwrap();
        // Give the accept loop time to admit them before the third arrives.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_third, status) = send(running.address, b"").await;
        assert_eq!(status, 503);
        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::Overloaded);
        assert_eq!(records[0].status, Some(503));
        drop(held_a);
        drop(held_b);
        // Once a slot is free, the next connection is served.
        tokio::time::sleep(Duration::from_millis(100)).await;
        let (_s, status) = send(running.address, b"CONNECT a.example:443 HTTP/1.1\r\n\r\n").await;
        assert_eq!(status, 403);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_read_timeout_answers_408() {
    with_timeout(async {
        let mut limits = limits();
        limits.head.read_timeout = Duration::from_millis(200);
        let running = start(Vec::new(), DenyAllAuthority, limits).await;
        let (_s, status) = send(running.address, b"CONNECT a.example:443 HTTP/1.1\r\n").await;
        assert_eq!(status, 408);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_cuts_connections_past_the_grace_period() {
    with_timeout(async {
        let (echo, _accepted) = echo_server().await;
        let running = start(
            internal_rule(echo.port()),
            AllowAll(Arc::new(AtomicUsize::new(0))),
            limits(),
        )
        .await;
        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", echo.port());
        let (_tunnel, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 200);
        let address = running.address;
        let proxy = Arc::clone(&running.proxy);
        let report = running.stop().await;
        assert_eq!(report.connections_cut_off, 1);
        let records = proxy.recorder().records();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0].status, Some(200));
        assert_eq!(records[0].request.as_ref().unwrap().port, echo.port());
        assert_eq!(
            serde_json::to_value(&records[0]).unwrap()["outcome"],
            "interrupted"
        );
        assert!(TcpStream::connect(address).await.is_err());
    })
    .await;
}

// ---------------------------------------------------------------------------
// A stream that is open is put to the authority again.
// ---------------------------------------------------------------------------

/// What a scripted authority answers to one question.
#[derive(Clone, Copy)]
enum Step {
    Allow,
    AllowAfter(Duration),
    /// A single poll that returns an allow after the test deadline.
    LateAllow,
    Deny(&'static str),
    /// An outage the authority reports itself.
    Fail,
    /// No answer within any limit these tests set.
    Hang,
}

/// One question a scripted authority was asked, and when.
#[derive(Clone)]
struct Asked {
    at: tokio::time::Instant,
    request: EgressRequest,
}

/// An authority that answers from a script, the last step repeating, and
/// keeps every question it was asked.
#[derive(Clone)]
struct Scripted {
    steps: Vec<Step>,
    asked: Arc<std::sync::Mutex<Vec<Asked>>>,
}

impl Scripted {
    fn new(steps: &[Step]) -> Self {
        Self {
            steps: steps.to_vec(),
            asked: Arc::new(std::sync::Mutex::new(Vec::new())),
        }
    }

    fn questions(&self) -> Vec<Asked> {
        self.asked.lock().unwrap().clone()
    }

    fn count(&self) -> usize {
        self.asked.lock().unwrap().len()
    }
}

impl Authority for Scripted {
    async fn authorize(&self, request: &EgressRequest) -> Result<Decision, AuthorityError> {
        let index = {
            let mut asked = self.asked.lock().unwrap();
            asked.push(Asked {
                at: tokio::time::Instant::now(),
                request: request.clone(),
            });
            asked.len().saturating_sub(1)
        };
        let step = self
            .steps
            .get(index)
            .or_else(|| self.steps.last())
            .copied()
            .unwrap_or(Step::Allow);
        match step {
            Step::Allow => Ok(Decision::Allow),
            Step::AllowAfter(delay) => {
                tokio::time::sleep(delay).await;
                Ok(Decision::Allow)
            }
            Step::LateAllow => {
                // Deliberately do not yield. An ordinary sleep future would
                // let the timer win without exercising the completion check.
                std::thread::sleep(
                    limits()
                        .authority_timeout
                        .saturating_add(Duration::from_millis(25)),
                );
                Ok(Decision::Allow)
            }
            Step::Deny(reason) => Ok(Decision::Deny {
                reason: reason.to_owned(),
            }),
            Step::Fail => Err(AuthorityError::Protocol("broken on purpose")),
            Step::Hang => {
                tokio::time::sleep(Duration::from_secs(60)).await;
                Ok(Decision::Allow)
            }
        }
    }
}

/// Allows until the workload is killed and denies from then on. The test
/// picks the moment of the kill, as the Engine's operator would.
#[derive(Clone)]
struct KillSwitch(Arc<AtomicBool>);

impl KillSwitch {
    fn new() -> Self {
        Self(Arc::new(AtomicBool::new(false)))
    }

    fn kill(&self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

impl Authority for KillSwitch {
    async fn authorize(&self, _request: &EgressRequest) -> Result<Decision, AuthorityError> {
        if self.0.load(Ordering::SeqCst) {
            Ok(Decision::Deny {
                reason: "workload killed".to_owned(),
            })
        } else {
            Ok(Decision::Allow)
        }
    }
}

/// Limits for the tests that put open streams to the authority again: a
/// short interval, and an idle limit so long that only the cut, never the
/// idle watchdog, can end an idle tunnel in the time a test waits.
fn reauthorizing(interval: Duration) -> ProxyLimits {
    ProxyLimits {
        reauthorize_interval: interval,
        idle_timeout: Duration::from_secs(60),
        ..limits()
    }
}

/// Polls `condition` every few milliseconds until it holds, and fails the
/// test after `SHORT`.
async fn until(what: &str, mut condition: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now().checked_add(SHORT).unwrap();
    while !condition() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

async fn read_exactly(stream: &mut TcpStream, expected: &[u8]) {
    let mut got = vec![0u8; expected.len()];
    timeout(SHORT, stream.read_exact(&mut got))
        .await
        .expect("timed out reading")
        .expect("the stream ended while reading");
    assert_eq!(got, expected);
}

/// Waits for `stream` to be closed by its peer. Anything but the end of the
/// stream or an error is a failure: a byte arriving after a cut is a byte
/// relayed after it.
async fn expect_closed(stream: &mut TcpStream, who: &str) {
    let mut buffer = [0u8; 256];
    match timeout(SHORT, stream.read(&mut buffer)).await {
        Err(_elapsed) => panic!("{who}: the stream was not closed in time"),
        Ok(Ok(0) | Err(_)) => {}
        Ok(Ok(n)) => panic!(
            "{who}: {n} byte(s) arrived after the cut: {:?}",
            &buffer[..n]
        ),
    }
}

/// Writes to `stream` until a write fails, which it does once the peer is
/// gone. A peer that still has the socket open takes every byte.
async fn expect_writes_fail(stream: &mut TcpStream, who: &str) {
    let deadline = tokio::time::Instant::now().checked_add(SHORT).unwrap();
    loop {
        if stream.write_all(b"x").await.is_err() {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "{who}: writes still succeed, so the peer still has the socket"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Reads from `stream` until it ends, by end of file or by an error.
async fn read_to_close(stream: &mut TcpStream) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buffer = [0u8; 4096];
    timeout(SHORT, async {
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => got.extend_from_slice(&buffer[..n]),
            }
        }
    })
    .await
    .expect("the stream did not end in time");
    got
}

/// A destination the test drives by hand, and the port it listens on.
async fn origin() -> (TcpListener, u16) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    (listener, port)
}

/// Opens a `CONNECT` tunnel through the proxy at `address` to `origin`, and
/// returns the agent's end and the destination's end of it.
async fn tunnel(address: SocketAddr, origin: &TcpListener) -> (TcpStream, TcpStream) {
    let port = origin.local_addr().unwrap().port();
    let request = format!("CONNECT {LOCAL}:{port} HTTP/1.1\r\nHost: {LOCAL}:{port}\r\n\r\n");
    let (client, status) = send(address, request.as_bytes()).await;
    assert_eq!(status, 200);
    let (far, _) = timeout(SHORT, origin.accept()).await.unwrap().unwrap();
    (client, far)
}

/// Sends a plain `GET` through the proxy and returns the agent's end, the
/// destination's end and the head the destination was sent.
async fn plain_get(address: SocketAddr, origin: &TcpListener) -> (TcpStream, TcpStream, String) {
    let port = origin.local_addr().unwrap().port();
    let mut client = TcpStream::connect(address).await.unwrap();
    let request =
        format!("GET http://{LOCAL}:{port}/events HTTP/1.1\r\nHost: {LOCAL}:{port}\r\n\r\n");
    client.write_all(request.as_bytes()).await.unwrap();
    let (mut far, _) = timeout(SHORT, origin.accept()).await.unwrap().unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        let n = timeout(SHORT, far.read(&mut byte)).await.unwrap().unwrap();
        assert_eq!(n, 1, "the request ended early: {head:?}");
        head.push(byte[0]);
        assert!(head.len() < 8192);
    }
    (client, far, String::from_utf8(head).unwrap())
}

/// The destination's side of a streamed response: a head, then `chunks`
/// chunks `gap` apart, then a clean close. Resolves to `true` when a write
/// failed first, which is how it learns that the proxy dropped it.
fn stream_response(
    mut far: TcpStream,
    chunks: usize,
    gap: Duration,
) -> tokio::task::JoinHandle<bool> {
    tokio::spawn(async move {
        let head =
            b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nConnection: close\r\n\r\n";
        if far.write_all(head).await.is_err() {
            return true;
        }
        for _ in 0..chunks {
            if far.write_all(b"data: tick\n\n").await.is_err() {
                return true;
            }
            tokio::time::sleep(gap).await;
        }
        far.shutdown().await.ok();
        false
    })
}

/// How a first question to a failing authority is recorded, to compare with
/// how the same failure is recorded when it comes on a later question.
async fn first_question_outage(step: Step) -> String {
    let (target, accepted) = sentinel().await;
    let authority = Scripted::new(&[step]);
    let running = start(internal_rule(target.port()), authority, limits()).await;
    let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", target.port());
    let (_stream, status) = send(running.address, request.as_bytes()).await;
    assert_eq!(status, 503);
    let records = running.settled_records(1).await;
    assert_eq!(accepted.load(Ordering::SeqCst), 0, "a connection was made");
    running.stop().await;
    let Outcome::AuthorityUnavailable { detail } = &records[0].outcome else {
        panic!(
            "expected an outage at the first question, got {:?}",
            records[0].outcome
        );
    };
    detail.clone()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_second_question_cuts_an_idle_tunnel_at_once_and_the_record_says_why() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow, Step::Deny("workload killed")]);
        let interval = Duration::from_millis(300);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(interval),
        )
        .await;

        let (mut client, mut far) = tunnel(running.address, &origin).await;
        // Data carries both ways while the first question still stands.
        client.write_all(b"ping").await.unwrap();
        read_exactly(&mut far, b"ping").await;
        far.write_all(b"pong").await.unwrap();
        read_exactly(&mut client, b"pong").await;
        assert_eq!(authority.count(), 1, "asked again before the interval");

        // Now both ends are idle and the relay is blocked reading from each.
        // The second question denies, and the cut comes with it: the idle
        // limit is a minute, so nothing else could have ended this.
        expect_closed(&mut client, "the agent").await;
        let agent_saw_the_cut = tokio::time::Instant::now();
        expect_closed(&mut far, "the destination").await;
        let questions = authority.questions();
        assert_eq!(questions.len(), 2);
        assert!(
            questions[1].at.duration_since(questions[0].at) >= interval,
            "the second question came early"
        );
        assert_eq!(
            questions[1].request, questions[0].request,
            "the same question is asked again"
        );
        assert!(
            agent_saw_the_cut.duration_since(questions[1].at) < Duration::from_secs(2),
            "the cut was not prompt"
        );

        // Neither side can send another byte after the cut.
        client.write_all(b"late from the agent").await.ok();
        far.write_all(b"late from the destination").await.ok();
        expect_closed(&mut client, "the agent, after late bytes").await;
        expect_closed(&mut far, "the destination, after late bytes").await;
        expect_writes_fail(&mut far, "the destination").await;

        let records = running.settled_records(1).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationDenied {
                reason: "workload killed".to_owned()
            }
        );
        assert_eq!(records[0].status, Some(200));
        assert_eq!(records[0].bytes_up, 4);
        assert_eq!(records[0].bytes_down, 4);
        assert_eq!(records[0].reauthorizations, 1);
        assert_eq!(records[0].request.as_ref(), Some(&questions[0].request));
        assert_eq!(authority.count(), 2, "nothing was asked after the cut");
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_reaches_a_tunnel_the_agent_has_half_closed() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow, Step::Deny("workload killed")]);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(Duration::from_millis(300)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;

        // The agent says everything it has to say and closes its sending side.
        client.write_all(b"request").await.unwrap();
        client.shutdown().await.unwrap();
        read_exactly(&mut far, b"request").await;
        expect_closed(&mut far, "the destination reading the agent's end").await;
        // The destination keeps answering. One direction is finished and the
        // other is blocked reading from the destination.
        far.write_all(b"reply").await.unwrap();
        read_exactly(&mut client, b"reply").await;

        expect_closed(&mut client, "the agent").await;
        expect_writes_fail(&mut far, "the destination").await;
        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationDenied {
                reason: "workload killed".to_owned()
            }
        );
        assert_eq!(records[0].bytes_up, 7);
        assert_eq!(records[0].bytes_down, 5);
        assert_eq!(records[0].reauthorizations, 1);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_cut_does_not_wait_for_an_agent_that_has_stopped_reading() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let switch = KillSwitch::new();
        let running = start(
            internal_rule(port),
            switch.clone(),
            reauthorizing(Duration::from_millis(100)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;

        // The destination floods and the agent never reads, so the buffers
        // along the path fill and the relay ends up blocked writing to the
        // agent.
        let written = Arc::new(AtomicUsize::new(0));
        let flood = {
            let written = Arc::clone(&written);
            tokio::spawn(async move {
                let chunk = vec![7u8; 64 * 1024];
                while far.write_all(&chunk).await.is_ok() {
                    written.fetch_add(chunk.len(), Ordering::SeqCst);
                }
            })
        };
        let mut last = usize::MAX;
        let mut still = 0;
        let deadline = tokio::time::Instant::now()
            .checked_add(Duration::from_secs(15))
            .unwrap();
        while still < 3 {
            tokio::time::sleep(Duration::from_millis(100)).await;
            let now = written.load(Ordering::SeqCst);
            still = if now == last && now > 0 { still + 1 } else { 0 };
            last = now;
            assert!(
                tokio::time::Instant::now() < deadline,
                "the flood never stalled"
            );
        }

        switch.kill();
        let records = running.settled_records(1).await;
        assert_eq!(records.len(), 1, "the relay did not give way: {records:?}");
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationDenied {
                reason: "workload killed".to_owned()
            }
        );
        // The destination's socket was dropped as well, so the flood stops.
        timeout(SHORT, flood).await.unwrap().unwrap();
        // The agent gets what was already in flight, and then the end.
        let drained = read_to_close(&mut client).await;
        assert!(!drained.is_empty());
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_error_on_a_later_question_cuts_the_tunnel_as_an_outage() {
    with_timeout(async {
        // The words of the outage at the first question.
        let at_the_start = first_question_outage(Step::Fail).await;
        assert_eq!(
            at_the_start,
            AuthorityError::Protocol("broken on purpose").to_string()
        );

        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow, Step::Fail]);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(Duration::from_millis(300)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        client.write_all(b"ping").await.unwrap();
        read_exactly(&mut far, b"ping").await;

        expect_closed(&mut client, "the agent").await;
        expect_closed(&mut far, "the destination").await;
        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationUnavailable {
                detail: at_the_start
            }
        );
        assert_eq!(records[0].status, Some(200));
        assert_eq!(records[0].reauthorizations, 1);
        assert_eq!(authority.count(), 2);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_later_question_that_is_not_answered_in_time_cuts_the_tunnel_as_an_outage() {
    with_timeout(async {
        let at_the_start = first_question_outage(Step::Hang).await;
        assert_eq!(at_the_start, "the authority did not answer in time");

        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow, Step::Hang]);
        let interval = Duration::from_millis(200);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(interval),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        client.write_all(b"ping").await.unwrap();
        read_exactly(&mut far, b"ping").await;

        // The question is put at the interval and given the authority
        // timeout, 300 ms here. The tunnel is cut when that runs out.
        expect_closed(&mut client, "the agent").await;
        let agent_saw_the_cut = tokio::time::Instant::now();
        expect_closed(&mut far, "the destination").await;
        let questions = authority.questions();
        assert_eq!(questions.len(), 2);
        assert!(
            agent_saw_the_cut.duration_since(questions[1].at) >= Duration::from_millis(250),
            "cut before the authority timeout ran out"
        );
        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationUnavailable {
                detail: at_the_start
            }
        );
        assert_eq!(records[0].reauthorizations, 1);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_ready_allow_is_an_outage_before_connect() {
    with_timeout(async {
        assert_eq!(
            first_question_outage(Step::LateAllow).await,
            AuthorityError::Timeout.to_string()
        );
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_ready_allow_cuts_the_tunnel_without_another_question() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority =
            Scripted::new(&[Step::Allow, Step::LateAllow, Step::Deny("unexpected retry")]);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(Duration::from_millis(150)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        expect_closed(&mut client, "the agent").await;
        expect_closed(&mut far, "the destination").await;
        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationUnavailable {
                detail: AuthorityError::Timeout.to_string()
            }
        );
        assert_eq!(records[0].reauthorizations, 1);
        assert_eq!(authority.count(), 2);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reauthorization_intervals_do_not_accumulate_authority_latency() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let slow = Step::AllowAfter(Duration::from_millis(350));
        let authority = Scripted::new(&[slow, slow, slow, slow, Step::Deny("done")]);
        let interval = Duration::from_millis(500);
        let mut limits = reauthorizing(interval);
        limits.authority_timeout = SHORT;
        let running = start(internal_rule(port), authority.clone(), limits).await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        expect_closed(&mut client, "the agent").await;
        expect_closed(&mut far, "the destination").await;
        let questions = authority.questions();
        assert_eq!(questions.len(), 5);
        let elapsed = questions[4].at.duration_since(questions[0].at);
        // Allow a full second of scheduling slack. Waiting a new interval
        // after each reply would add at least 1.4 seconds to the four gaps.
        let target = interval.saturating_mul(4);
        assert!(
            elapsed >= target && elapsed < target.saturating_add(Duration::from_secs(1)),
            "{elapsed:?}"
        );
        let records = running.settled_records(1).await;
        assert_eq!(records[0].reauthorizations, 4);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_overdue_check_finishes_before_the_tunnel_opens() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[
            Step::AllowAfter(Duration::from_millis(200)),
            Step::Deny("withdrawn"),
        ]);
        let mut limits = reauthorizing(Duration::from_millis(100));
        limits.authority_timeout = SHORT;
        let running = start(internal_rule(port), authority.clone(), limits).await;
        let request = format!("CONNECT {LOCAL}:{port} HTTP/1.1\r\n\r\nearly bytes");
        let (_client, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 403);
        let (mut far, _) = origin.accept().await.unwrap();
        expect_closed(&mut far, "the destination before any payload").await;
        let records = running.settled_records(1).await;
        assert_eq!(records[0].status, Some(403));
        assert_eq!(records[0].reauthorizations, 1);
        assert_eq!(records[0].bytes_up, 0);
        assert_eq!(authority.count(), 2);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_stays_up_while_every_question_is_allowed_and_the_record_counts_them() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow]);
        let interval = Duration::from_millis(50);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(interval),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;

        // Four rounds, each after another question has been put and allowed:
        // data goes both ways every time, so the tunnel crossed four intervals.
        // The clock for the first interval starts inside the proxy, before the
        // agent has read the answer to its CONNECT, so the test measures the
        // gaps between the questions themselves, further down, and not its own
        // time since the tunnel opened.
        for asked_by_now in 2..6usize {
            until("the next question", || authority.count() >= asked_by_now).await;
            let up = format!("up {asked_by_now}");
            let down = format!("down {asked_by_now}");
            client.write_all(up.as_bytes()).await.unwrap();
            read_exactly(&mut far, up.as_bytes()).await;
            far.write_all(down.as_bytes()).await.unwrap();
            read_exactly(&mut client, down.as_bytes()).await;
        }

        drop(client);
        drop(far);
        let records = running.settled_records(1).await;
        assert_eq!(records.len(), 1, "{records:?}");
        assert_eq!(records[0].outcome, Outcome::Allowed);
        assert_eq!(records[0].status, Some(200));
        assert!(records[0].reauthorizations >= 4, "{:?}", records[0]);
        let questions = authority.questions();
        assert_eq!(
            usize::try_from(records[0].reauthorizations).unwrap(),
            questions.len() - 1,
            "the record counts every question after the first"
        );
        // Every question is the first one again, and none came early. The
        // interval runs from the start of a check and `Scripted` records its
        // time a little after that start, so on a busy machine two recorded
        // times can sit closer than the interval by the difference of two
        // scheduling delays. A quarter of an interval of allowance still fails
        // a proxy that asks twice as often as it should.
        for pair in questions.windows(2) {
            assert_eq!(pair[1].request, pair[0].request);
            let gap = pair[1].at.duration_since(pair[0].at);
            assert!(
                gap.saturating_add(interval / 4) >= interval,
                "questions {gap:?} apart for an interval of {interval:?}"
            );
        }
        assert_eq!(records[0].request.as_ref(), Some(&questions[0].request));
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nothing_is_asked_again_when_there_is_no_open_stream() {
    with_timeout(async {
        let (target, accepted) = sentinel().await;
        let request = format!("CONNECT {LOCAL}:{} HTTP/1.1\r\n\r\n", target.port());

        // Refused at the first question: no stream, no second question.
        let authority = Scripted::new(&[Step::Deny("budget exhausted")]);
        let running = start(
            internal_rule(target.port()),
            authority.clone(),
            reauthorizing(Duration::from_millis(30)),
        )
        .await;
        let (_stream, status) = send(running.address, request.as_bytes()).await;
        assert_eq!(status, 403);
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(authority.count(), 1);
        let records = running.settled_records(1).await;
        assert_eq!(records[0].reauthorizations, 0);
        assert_eq!(accepted.load(Ordering::SeqCst), 0);
        running.stop().await;

        // A tunnel that ends inside the first interval is not asked again.
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow]);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(Duration::from_secs(30)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        client.write_all(b"quick").await.unwrap();
        read_exactly(&mut far, b"quick").await;
        drop(client);
        drop(far);
        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::Allowed);
        assert_eq!(records[0].reauthorizations, 0);
        assert_eq!(authority.count(), 1);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_count_survives_the_lifetime_limit_ending_the_connection() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow]);
        let mut limits = reauthorizing(Duration::from_millis(50));
        limits.connection_lifetime = Duration::from_millis(600);
        let running = start(internal_rule(port), authority.clone(), limits).await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;

        expect_closed(&mut client, "the agent").await;
        expect_closed(&mut far, "the destination").await;
        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::TimedOut);
        assert!(records[0].reauthorizations >= 2, "{:?}", records[0]);
        assert_eq!(
            usize::try_from(records[0].reauthorizations).unwrap(),
            authority.count() - 1
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_zero_interval_built_directly_does_not_make_the_proxy_ask_without_pausing() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow]);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(Duration::ZERO),
        )
        .await;
        let (client, far) = tunnel(running.address, &origin).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        let asked = authority.count();
        assert!(asked > 1, "a zero interval turned the questions off");
        // A pause of a millisecond allows about three hundred questions in
        // this time. Without a pause the count runs into the tens of thousands.
        assert!(asked < 1_000, "{asked} questions in 300 ms");
        drop(client);
        drop(far);
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_request_with_a_streaming_response_is_cut_by_a_later_deny() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow, Step::Deny("workload killed")]);
        let interval = Duration::from_millis(300);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(interval),
        )
        .await;
        let (mut client, far, head) = plain_get(running.address, &origin).await;
        assert!(head.starts_with("GET /events HTTP/1.1\r\n"), "{head}");

        // An event stream that never ends by itself.
        let streamer = stream_response(far, usize::MAX, Duration::from_millis(20));
        let received = read_to_close(&mut client).await;
        let text = String::from_utf8_lossy(&received);
        assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "{text}");
        assert!(
            text.contains("data: tick"),
            "no event arrived before the cut"
        );
        assert!(
            timeout(SHORT, streamer).await.unwrap().unwrap(),
            "the destination was not dropped"
        );

        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationDenied {
                reason: "workload killed".to_owned()
            }
        );
        // The response had begun, so no status of the proxy's own is added.
        assert_eq!(records[0].status, None);
        assert_eq!(records[0].bytes_up, 0);
        assert!(records[0].bytes_down > 0);
        assert_eq!(records[0].reauthorizations, 1);
        let questions = authority.questions();
        assert_eq!(questions.len(), 2);
        assert_eq!(questions[1].request, questions[0].request);
        assert_eq!(
            questions[0].request.kind,
            RequestKind::Http {
                method: "GET".to_owned()
            }
        );
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_plain_response_that_streams_across_many_intervals_is_asked_about_and_finishes() {
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow]);
        let interval = Duration::from_millis(50);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(interval),
        )
        .await;
        let (mut client, far, _head) = plain_get(running.address, &origin).await;
        let streamer = stream_response(far, 30, Duration::from_millis(20));
        let received = read_to_close(&mut client).await;
        assert!(
            !timeout(SHORT, streamer).await.unwrap().unwrap(),
            "the destination was cut"
        );
        assert_eq!(
            received
                .windows(10)
                .filter(|window| window == b"data: tick")
                .count(),
            30,
            "every event arrived"
        );

        let records = running.settled_records(1).await;
        assert_eq!(records[0].outcome, Outcome::Allowed);
        assert_eq!(records[0].status, None);
        assert_eq!(
            records[0].bytes_down,
            u64::try_from(received.len()).unwrap()
        );
        assert!(records[0].reauthorizations >= 3, "{:?}", records[0]);
        let questions = authority.questions();
        assert_eq!(
            usize::try_from(records[0].reauthorizations).unwrap(),
            questions.len() - 1
        );
        for question in &questions {
            assert_eq!(question.request, questions[0].request);
        }
        running.stop().await;
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_engine_over_its_socket_is_asked_the_same_question_again_and_its_deny_cuts_the_tunnel()
{
    with_timeout(async {
        let (origin, port) = origin().await;
        let dir = tempfile::tempdir().unwrap();
        let (socket, seen, _stop) = fake_authority(dir.path(), FakeAnswer::AllowThenDeny).await;
        let running = start(
            internal_rule(port),
            uds_authority(&socket),
            reauthorizing(Duration::from_millis(300)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        client.write_all(b"ping").await.unwrap();
        read_exactly(&mut far, b"ping").await;

        expect_closed(&mut client, "the agent").await;
        expect_closed(&mut far, "the destination").await;
        let records = running.settled_records(1).await;
        assert_eq!(
            records[0].outcome,
            Outcome::ReauthorizationDenied {
                reason: "workload killed".to_owned()
            }
        );
        assert_eq!(records[0].reauthorizations, 1);
        // On the wire it is the same document both times.
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 2);
        assert_eq!(seen[0], seen[1]);
        assert_eq!(seen[0]["kind"], "connect");
        assert_eq!(seen[0]["port"], port);
        running.stop().await;
    })
    .await;
}

/// A tracing event as a test sees it: its level, its target and its fields
/// as text.
#[derive(Clone, Debug)]
struct Captured {
    level: tracing::Level,
    target: String,
    fields: Vec<(String, String)>,
}

impl Captured {
    fn field(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|(field, _)| field == name)
            .map(|(_, value)| value.as_str())
    }
}

/// A subscriber that keeps every event, so that a test can count them.
#[derive(Clone, Default)]
struct Events(Arc<std::sync::Mutex<Vec<Captured>>>);

struct Fields<'a>(&'a mut Vec<(String, String)>);

impl tracing::field::Visit for Fields<'_> {
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.0.push((field.name().to_owned(), value.to_owned()));
    }

    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        self.0.push((field.name().to_owned(), format!("{value:?}")));
    }
}

impl tracing::Subscriber for Events {
    fn enabled(&self, _metadata: &tracing::Metadata<'_>) -> bool {
        true
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Vec::new();
        event.record(&mut Fields(&mut fields));
        self.0.lock().unwrap().push(Captured {
            level: *event.metadata().level(),
            target: event.metadata().target().to_owned(),
            fields,
        });
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

// The question is logged from one call site, and tracing decides whether
// anything listens to a call site the first time any thread reaches it. With
// one subscriber registered, a thread that has none can leave the call site
// marked as unheard for every thread, so this test's events vanish whenever
// another test in the binary puts a question first. The test therefore runs
// alone, in a child process of this same binary.
const ALONE: &str = "TATARUS_SIDECAR_TEST_RUNS_ALONE";
const LOG_TEST: &str = "each_question_about_an_open_stream_is_one_debug_event_and_none_is_info";

#[test]
fn each_question_about_an_open_stream_is_one_debug_event_and_none_is_info() {
    if std::env::var_os(ALONE).is_some() {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(each_question_is_one_debug_event());
        return;
    }
    let output = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", LOG_TEST, "--test-threads=1", "--nocapture"])
        .env(ALONE, "1")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // A name that no longer matches this function would run no test and
    // still exit cleanly.
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("1 passed"),
        "the child process ran no test; is LOG_TEST still this function's name? {stdout}"
    );
}

// One thread runs the test and the proxy, so the subscriber this thread
// installed sees the proxy's events.
async fn each_question_is_one_debug_event() {
    let events = Events::default();
    let _installed = tracing::subscriber::set_default(events.clone());
    with_timeout(async {
        let (origin, port) = origin().await;
        let authority = Scripted::new(&[Step::Allow, Step::Allow, Step::Allow, Step::Fail]);
        let running = start(
            internal_rule(port),
            authority.clone(),
            reauthorizing(Duration::from_millis(40)),
        )
        .await;
        let (mut client, mut far) = tunnel(running.address, &origin).await;
        expect_closed(&mut client, "the agent").await;
        expect_closed(&mut far, "the destination").await;
        let records = running.settled_records(1).await;
        assert_eq!(records[0].reauthorizations, 3);
        running.stop().await;

        let events = events.0.lock().unwrap().clone();
        let ours: Vec<&Captured> = events
            .iter()
            .filter(|event| event.target == "tatarus_sidecar::reauthorization")
            .collect();
        assert_eq!(ours.len(), 3, "one event per question: {events:?}");
        for event in &ours {
            assert_eq!(event.level, tracing::Level::DEBUG);
            assert_eq!(event.field("host"), Some(LOCAL));
            assert_eq!(event.field("port"), Some(port.to_string().as_str()));
        }
        let decisions: Vec<Option<&str>> =
            ours.iter().map(|event| event.field("decision")).collect();
        assert_eq!(
            decisions,
            [Some("allow"), Some("allow"), Some("unavailable")]
        );
        let counts: Vec<Option<&str>> = ours
            .iter()
            .map(|event| event.field("reauthorizations"))
            .collect();
        assert_eq!(counts, [Some("1"), Some("2"), Some("3")]);
        // Nothing from this crate is above debug: the decision is in the
        // record, and an info event per question would only repeat it.
        for event in events
            .iter()
            .filter(|event| event.target.starts_with("tatarus_sidecar"))
        {
            assert!(
                event.level != tracing::Level::INFO
                    && event.level != tracing::Level::WARN
                    && event.level != tracing::Level::ERROR,
                "{event:?}"
            );
        }
    })
    .await;
}
