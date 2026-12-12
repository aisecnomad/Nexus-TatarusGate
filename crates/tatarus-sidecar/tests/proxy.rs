//! The proxy end to end on loopback: an allowlisted `CONNECT` relays bytes
//! and is recorded, every refusal and outage answers the right status and
//! connects nothing, malformed requests are refused before any decision, a
//! plain request is rebuilt without its proxy headers, and the connection
//! cap holds.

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
use std::sync::atomic::{AtomicUsize, Ordering};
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
                seen.lock().unwrap().push(value);
                let reply: Response<Full<Bytes>> = match answer {
                    FakeAnswer::Allow => {
                        json_response(StatusCode::OK, r#"{"v":1,"decision":"allow"}"#)
                    }
                    FakeAnswer::Deny => json_response(
                        StatusCode::OK,
                        r#"{"v":1,"decision":"deny","reason":"budget exhausted"}"#,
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
