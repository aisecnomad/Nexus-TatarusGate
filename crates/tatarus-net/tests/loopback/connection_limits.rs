//! What one authenticated workload can make the server hold, and when the
//! server lets go: the per-identity connection cap, the idle, first-request
//! and age limits, and closing a connection whose authentication lapsed.
//!
//! A certificate proves who a peer is, not that it behaves. A workload with a
//! valid one can open connections and keep them alive with HTTP/2 pings, and
//! without these limits that is enough to fill the listener.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
use tatarus_net::{ClientTls, IdentitySource, PeerIdentity, ServerLimits, json_response};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;

use crate::common::{
    DAY, HOUR, NOW, PATIENCE, Pki, TestServer, client_tls, count_log_events, describe, server_tls,
    spiffe, template,
};

type Tls = tokio_rustls::client::TlsStream<TcpStream>;

/// Limits with the timers a test can wait for, and nothing else changed.
fn quick() -> ServerLimits {
    ServerLimits {
        first_request_timeout: Duration::from_millis(300),
        idle_timeout: Duration::from_millis(300),
        credential_check_interval: Duration::from_millis(20),
        request_timeout: Duration::from_secs(5),
        ..ServerLimits::default()
    }
}

/// A TLS connection to `addr` that offers only `alpn`.
async fn raw_tls(addr: SocketAddr, tls: &ClientTls, alpn: &[u8]) -> Tls {
    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = vec![alpn.to_vec()];
    let tcp = TcpStream::connect(addr).await.unwrap();
    let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap()
}

/// Whether the server ends the connection without sending a byte, within
/// [`PATIENCE`]. A TLS 1.3 client finishes before the server has judged it,
/// so this is how a connection that the server dropped shows.
async fn is_dropped_unserved(stream: &mut Tls) -> bool {
    let mut buffer = [0_u8; 64];
    match tokio::time::timeout(PATIENCE, stream.read(&mut buffer)).await {
        Ok(Ok(0) | Err(_)) => true,
        Ok(Ok(_)) | Err(_) => false,
    }
}

/// Whether the connection ends within [`PATIENCE`], whatever the server sends
/// before it does. An HTTP/2 server speaks first, with its settings.
async fn ends_within_patience(stream: &mut Tls) -> bool {
    tokio::time::timeout(PATIENCE, async {
        let mut buffer = [0_u8; 256];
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

/// An HTTP/1.1 connection that has been served one request and is kept open.
async fn held_http1(addr: SocketAddr, tls: &ClientTls) -> Tls {
    let mut stream = raw_tls(addr, tls, b"http/1.1").await;
    stream
        .write_all(b"GET /hold HTTP/1.1\r\nHost: b\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0_u8; 12];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    stream
}

/// Whether a request sent on `stream` gets no answer because the server has
/// closed the connection.
async fn request_goes_unanswered(stream: &mut Tls) -> bool {
    // The server may already have closed; a failed write says the same.
    drop(
        stream
            .write_all(b"GET /refused HTTP/1.1\r\nHost: b\r\n\r\n")
            .await,
    );
    is_dropped_unserved(stream).await
}

/// An HTTP/2 client connection driven by hand, with the keep-alive pings a
/// real client sends, so that the connection is never silent.
struct H2 {
    sender: http2::SendRequest<Full<Bytes>>,
    /// Resolves when the connection has ended, for whatever reason.
    ended: JoinHandle<()>,
}

impl H2 {
    async fn connect(addr: SocketAddr, tls: &ClientTls) -> Self {
        let stream = raw_tls(addr, tls, b"h2").await;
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

    async fn get(&mut self, path: &str) -> Result<Response<Incoming>, hyper::Error> {
        let request = Request::builder()
            .uri(format!("https://backend{path}"))
            .body(Full::new(Bytes::new()))
            .unwrap();
        self.sender.send_request(request).await
    }

    /// Whether the connection ended within [`PATIENCE`].
    async fn has_ended(&mut self) -> bool {
        tokio::time::timeout(PATIENCE, &mut self.ended)
            .await
            .is_ok()
    }

    /// Whether the connection ended within `wait`.
    async fn ends_within(&mut self, wait: Duration) -> bool {
        tokio::time::timeout(wait, &mut self.ended).await.is_ok()
    }

    /// Whether the connection is still open after `wait`.
    async fn survives(&mut self, wait: Duration) -> bool {
        tokio::time::timeout(wait, &mut self.ended).await.is_err()
    }
}

/// A server on `pki` as `backend`, and the TLS settings of a client that is
/// `name` with its own certificate.
struct Bench {
    pki: Pki,
    server: TestServer,
}

impl Bench {
    async fn with<H, Fut, B>(limits: ServerLimits, handler: H) -> Self
    where
        H: Fn(Request<Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response<B>> + Send + 'static,
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<tatarus_net::BoxError>,
    {
        let pki = Pki::new();
        let source = pki.workload("backend", None);
        let server = TestServer::start(server_tls(&source, false), limits, handler).await;
        Self { pki, server }
    }

    async fn describing(limits: ServerLimits) -> Self {
        Self::with(limits, describe).await
    }

    /// A client identity, with a certificate of its own on every call.
    fn client(&self, name: &str) -> ClientTls {
        client_tls(&self.pki.workload(name, None), &spiffe("backend"))
    }
}

// ---- The per-identity cap -------------------------------------------------

#[tokio::test]
async fn one_identity_cannot_hold_more_than_its_share_whatever_certificates_it_has() {
    let limits = ServerLimits {
        max_connections: 16,
        max_connections_per_peer: 2,
        ..ServerLimits::default()
    };
    let bench = Bench::describing(limits).await;
    let addr = bench.server.addr;

    // One workload, two valid certificates with different keys for the one
    // SPIFFE ID. The cap counts the identity and not the certificate.
    let first_certificate = bench.client("agent");
    let second_certificate = bench.client("agent");
    let one = held_http1(addr, &first_certificate).await;
    let two = held_http1(addr, &second_certificate).await;
    assert_eq!(bench.server.calls(), 2);

    // The third connection finishes its handshake, as TLS 1.3 lets any
    // client, and is then dropped. No request of it reaches the handler,
    // whichever certificate it uses.
    for certificate in [&first_certificate, &second_certificate] {
        let mut over = raw_tls(addr, certificate, b"http/1.1").await;
        assert!(request_goes_unanswered(&mut over).await);
    }
    assert_eq!(bench.server.calls(), 2);

    // Another identity is not affected by what the first one holds.
    let other = bench.client("other-agent");
    let mut three = held_http1(addr, &other).await;
    assert_eq!(bench.server.calls(), 3);

    // The slot comes back when a connection ends.
    drop(one);
    let served = tokio::time::timeout(PATIENCE, async {
        loop {
            let mut stream = raw_tls(addr, &first_certificate, b"http/1.1").await;
            stream
                .write_all(b"GET /again HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
            let mut head = [0_u8; 12];
            if stream.read_exact(&mut head).await.is_ok() && &head == b"HTTP/1.1 200" {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(served.is_ok(), "the peer's slot was never released");
    drop((two, &mut three));
    bench.server.stop().await;
}

#[tokio::test]
async fn the_per_identity_and_the_global_cap_both_apply_before_a_handler_runs() {
    let limits = ServerLimits {
        max_connections: 3,
        max_connections_per_peer: 2,
        ..ServerLimits::default()
    };
    let bench = Bench::describing(limits).await;
    let addr = bench.server.addr;
    let agent = bench.client("agent");
    let other = bench.client("other-agent");
    let third = bench.client("third-agent");

    let _a1 = held_http1(addr, &agent).await;
    let _a2 = held_http1(addr, &agent).await;
    // Under the global cap and over this identity's: refused by identity.
    let mut over_peer = raw_tls(addr, &agent, b"http/1.1").await;
    assert!(request_goes_unanswered(&mut over_peer).await);
    let _b1 = held_http1(addr, &other).await;
    // A different identity with room of its own, but the listener is full:
    // refused by the global cap, before its handshake.
    let attempt = async {
        let tcp = TcpStream::connect(addr).await.unwrap();
        third.connect(tcp).await.is_ok()
    };
    assert!(!tokio::time::timeout(PATIENCE, attempt).await.unwrap());
    assert_eq!(bench.server.calls(), 3, "only the served requests ran");
    bench.server.stop().await;
}

#[tokio::test]
async fn a_zero_per_identity_cap_serves_nobody() {
    let limits = ServerLimits {
        max_connections_per_peer: 0,
        ..ServerLimits::default()
    };
    let bench = Bench::describing(limits).await;
    let mut stream = raw_tls(bench.server.addr, &bench.client("agent"), b"http/1.1").await;
    assert!(request_goes_unanswered(&mut stream).await);
    assert_eq!(bench.server.calls(), 0);
    bench.server.stop().await;
}

#[tokio::test]
async fn a_handler_that_panics_does_not_keep_the_slots_of_the_connection_it_was_serving() {
    async fn explode(
        _request: Request<Incoming>,
        _peer: Arc<PeerIdentity>,
    ) -> Response<Full<Bytes>> {
        panic!("a handler that fails on purpose");
    }
    // One slot in the listener and one for the peer. HTTP/1.1 runs the
    // handler inside the connection's own task, so the panic takes the
    // connection down with it, and both slots must come back each time.
    let limits = ServerLimits {
        max_connections: 1,
        max_connections_per_peer: 1,
        ..ServerLimits::default()
    };
    let bench = Bench::with(limits, explode).await;
    let agent = bench.client("agent");
    for expected_calls in 1..=3 {
        // A connection made while the previous slot is still being given
        // back is refused and closed; the loop asks again until a request
        // gets through to the handler. A slot that never came back would
        // leave this waiting until it gives up.
        let reached = tokio::time::timeout(PATIENCE, async {
            while bench.server.calls() < expected_calls {
                let mut stream = raw_tls(bench.server.addr, &agent, b"http/1.1").await;
                drop(
                    stream
                        .write_all(b"GET /boom HTTP/1.1\r\nHost: b\r\n\r\n")
                        .await,
                );
                // The connection ends either way: panicked or refused.
                assert!(is_dropped_unserved(&mut stream).await);
            }
        })
        .await;
        assert!(
            reached.is_ok(),
            "the slots of a panicked connection were never released"
        );
    }
    bench.server.stop().await;
}

// ---- A peer that never starts, or stops using, its connection -------------

#[tokio::test]
async fn a_peer_that_never_sends_the_http2_preface_is_closed_and_its_slot_freed() {
    let limits = ServerLimits {
        max_connections_per_peer: 1,
        ..quick()
    };
    let bench = Bench::describing(limits).await;
    let agent = bench.client("agent");

    // TLS completes and nothing follows. HTTP/1's header timeout does not
    // apply to HTTP/2; the first-request deadline does.
    let mut silent = raw_tls(bench.server.addr, &agent, b"h2").await;
    assert!(
        ends_within_patience(&mut silent).await,
        "a silent peer kept its connection"
    );

    // Its slot is free again, so the same identity can use the listener.
    let mut served = H2::connect(bench.server.addr, &agent).await;
    let response = served.get("/after").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(bench.server.calls(), 1);
    bench.server.stop().await;
}

#[tokio::test]
async fn a_peer_that_sends_the_preface_and_no_request_is_closed() {
    let bench = Bench::describing(quick()).await;
    let mut stream = raw_tls(bench.server.addr, &bench.client("agent"), b"h2").await;
    // The client connection preface and an empty SETTINGS frame, then
    // silence. The server answers with its own SETTINGS, which is not data
    // of a request.
    stream
        .write_all(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        .await
        .unwrap();
    stream
        .write_all(&[0, 0, 0, 4, 0, 0, 0, 0, 0])
        .await
        .unwrap();
    assert!(
        ends_within_patience(&mut stream).await,
        "the server kept a connection that sent no request"
    );
    assert_eq!(bench.server.calls(), 0);
    bench.server.stop().await;
}

#[tokio::test]
async fn an_idle_http2_connection_is_closed_even_when_pings_keep_it_alive() {
    let bench = Bench::describing(quick()).await;
    let mut h2 = H2::connect(bench.server.addr, &bench.client("agent")).await;
    assert_eq!(h2.get("/once").await.unwrap().status(), StatusCode::OK);
    // Pings every 40 ms are answered, so the keep-alive never gives up.
    // Only the idle limit can end this connection.
    assert!(h2.has_ended().await, "an idle connection was kept open");
    bench.server.stop().await;
}

#[tokio::test]
async fn a_connection_with_a_request_in_flight_is_not_idle() {
    async fn slow(_request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Full<Bytes>> {
        tokio::time::sleep(Duration::from_millis(900)).await;
        json_response(StatusCode::OK, "done")
    }
    // The handler runs three times as long as the idle limit.
    let bench = Bench::with(quick(), slow).await;
    let mut h2 = H2::connect(bench.server.addr, &bench.client("agent")).await;
    let response = h2.get("/slow").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    bench.server.stop().await;
}

#[tokio::test]
async fn a_response_that_is_still_being_written_is_not_idle() {
    // The head is out at once and the body is not: the request is over for
    // the handler and not for the connection.
    async fn trickle(
        _request: Request<Incoming>,
        _peer: Arc<PeerIdentity>,
    ) -> Response<TrickleBody> {
        Response::new(TrickleBody {
            sleep: Box::pin(tokio::time::sleep(Duration::from_millis(900))),
            done: false,
        })
    }
    struct TrickleBody {
        sleep: std::pin::Pin<Box<tokio::time::Sleep>>,
        done: bool,
    }
    impl hyper::body::Body for TrickleBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;
        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<hyper::body::Frame<Bytes>, Self::Error>>> {
            if self.done {
                return std::task::Poll::Ready(None);
            }
            if self.sleep.as_mut().poll(cx).is_pending() {
                return std::task::Poll::Pending;
            }
            self.done = true;
            std::task::Poll::Ready(Some(Ok(hyper::body::Frame::data(Bytes::from_static(
                b"late body",
            )))))
        }
    }
    let bench = Bench::with(quick(), trickle).await;
    let mut h2 = H2::connect(bench.server.addr, &bench.client("agent")).await;
    let response = h2.get("/trickle").await.unwrap();
    let body = http_body_util::BodyExt::collect(response.into_body())
        .await
        .unwrap()
        .to_bytes();
    assert_eq!(&body[..], b"late body");
    bench.server.stop().await;
}

#[tokio::test]
async fn a_connection_that_reaches_the_maximum_age_is_closed_but_finishes_its_request() {
    async fn slow(_request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Full<Bytes>> {
        tokio::time::sleep(Duration::from_millis(500)).await;
        json_response(StatusCode::OK, "done")
    }
    let limits = ServerLimits {
        max_connection_age: Duration::from_millis(200),
        idle_timeout: Duration::from_secs(60),
        first_request_timeout: Duration::from_secs(60),
        ..quick()
    };
    let bench = Bench::with(limits, slow).await;
    let mut h2 = H2::connect(bench.server.addr, &bench.client("agent")).await;
    // The request starts before the age limit and outlasts it. It is not
    // cut: the connection takes no more requests and ends after it.
    let response = h2.get("/slow").await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert!(
        h2.has_ended().await,
        "the connection outlived its age limit"
    );
    bench.server.stop().await;
}

// ---- Authentication that lapses closes the connection ---------------------

/// A server whose clock the test controls, with a certificate that outlives
/// every clock move, and a client certificate that lasts one hour.
async fn on_a_clock_the_test_moves(limits: ServerLimits) -> (Bench, Arc<ManualClock>, ClientTls) {
    let pki = Pki::new();
    let server_clock = Arc::new(ManualClock::new(NOW));
    let mut long = template("backend");
    long.not_after = NOW.plus(DAY);
    let source = IdentitySource::fixed(
        pki.identity(&pki.ca.issue_unchecked(&long).unwrap()),
        server_clock.clone(),
    );
    let server = TestServer::start(server_tls(&source, false), limits, describe).await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    (Bench { pki, server }, server_clock, client)
}

#[tokio::test]
async fn a_connection_is_closed_after_it_is_refused_for_an_expired_certificate() {
    // The periodic check is set far away, so that what closes the connection
    // is the refusal itself and not the next look at the clock.
    let limits = ServerLimits {
        credential_check_interval: Duration::from_secs(600),
        ..ServerLimits::default()
    };
    let (bench, clock, client) = on_a_clock_the_test_moves(limits).await;
    let mut h2 = H2::connect(bench.server.addr, &client).await;
    assert_eq!(h2.get("/one").await.unwrap().status(), StatusCode::OK);

    clock.advance(HOUR * 2);
    // The request is refused, and the refusal is delivered...
    assert_eq!(
        h2.get("/two").await.unwrap().status(),
        StatusCode::UNAUTHORIZED
    );
    // ...and the connection does not stay open for the next one.
    assert!(
        h2.ends_within(Duration::from_secs(3)).await,
        "the expired peer kept its connection"
    );
    assert_eq!(bench.server.calls(), 1);
    bench.server.stop().await;
}

#[tokio::test]
async fn an_idle_connection_is_closed_when_the_peers_certificate_ends_without_a_request() {
    let limits = ServerLimits {
        idle_timeout: Duration::from_secs(600),
        first_request_timeout: Duration::from_secs(600),
        ..quick()
    };
    let (bench, clock, client) = on_a_clock_the_test_moves(limits).await;
    let mut h2 = H2::connect(bench.server.addr, &client).await;
    assert_eq!(h2.get("/one").await.unwrap().status(), StatusCode::OK);
    assert!(
        h2.survives(Duration::from_millis(150)).await,
        "closed before the certificate ended"
    );

    // Nobody sends anything; time alone passes the end of the certificate.
    clock.advance(HOUR * 2);
    assert!(
        h2.has_ended().await,
        "an expired peer kept an idle connection open"
    );
    bench.server.stop().await;
}

#[tokio::test]
async fn an_idle_connection_is_closed_when_the_servers_own_certificate_ends() {
    let limits = ServerLimits {
        idle_timeout: Duration::from_secs(600),
        first_request_timeout: Duration::from_secs(600),
        ..quick()
    };
    let pki = Pki::new();
    let clock = Arc::new(ManualClock::new(NOW));
    let source = IdentitySource::fixed(
        pki.identity(&pki.issue(&spiffe("backend"), None)),
        clock.clone(),
    );
    let server = TestServer::start(server_tls(&source, false), limits, describe).await;
    let mut long = template("agent");
    long.not_after = NOW.plus(DAY);
    let client = client_tls(
        &pki.source(&pki.ca.issue_unchecked(&long).unwrap()),
        &spiffe("backend"),
    );
    let mut h2 = H2::connect(server.addr, &client).await;
    assert_eq!(h2.get("/one").await.unwrap().status(), StatusCode::OK);

    clock.advance(HOUR * 2);
    assert!(
        h2.has_ended().await,
        "a node whose rotation lapsed kept serving an open connection"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_connection_whose_handler_is_running_is_cut_when_the_certificate_ends() {
    /// Sets a flag when the handler's future is dropped, finished or not.
    struct Dropped(Arc<AtomicBool>);
    impl Drop for Dropped {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
        }
    }
    let started = Arc::new(tokio::sync::Notify::new());
    let finished = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let (started_by, finished_by, dropped_by) =
        (started.clone(), finished.clone(), dropped.clone());
    let handler = move |_request: Request<Incoming>, _peer: Arc<PeerIdentity>| {
        let (started, finished) = (started_by.clone(), finished_by.clone());
        let witness = Dropped(dropped_by.clone());
        async move {
            let _witness = witness;
            started.notify_one();
            tokio::time::sleep(Duration::from_secs(30)).await;
            finished.store(true, Ordering::SeqCst);
            json_response(StatusCode::OK, "too late")
        }
    };
    let pki = Pki::new();
    let clock = Arc::new(ManualClock::new(NOW));
    let mut long = template("backend");
    long.not_after = NOW.plus(DAY);
    let source = IdentitySource::fixed(
        pki.identity(&pki.ca.issue_unchecked(&long).unwrap()),
        clock.clone(),
    );
    let server = TestServer::start(
        server_tls(&source, false),
        ServerLimits {
            request_timeout: Duration::from_secs(60),
            ..quick()
        },
        handler,
    )
    .await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut h2 = H2::connect(server.addr, &client).await;
    let sender = h2.sender.clone();
    let in_flight = tokio::spawn(async move {
        let mut sender = sender;
        let request = Request::builder()
            .uri("https://backend/slow")
            .body(Full::new(Bytes::new()))
            .unwrap();
        sender.send_request(request).await.map(|r| r.status())
    });
    tokio::time::timeout(PATIENCE, started.notified())
        .await
        .unwrap();

    clock.advance(HOUR * 2);
    // The caller's authority ended, so the work done in its name is cut off
    // at once, and not when the connection is dropped two seconds later or
    // left to run for the rest of the request timeout.
    let cut_off = tokio::time::timeout(Duration::from_millis(1000), async {
        while !dropped.load(Ordering::SeqCst) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await;
    assert!(
        cut_off.is_ok(),
        "the handler kept running for an expired caller"
    );
    let outcome = tokio::time::timeout(PATIENCE, in_flight)
        .await
        .expect("the request outlived the certificate")
        .unwrap();
    assert!(
        matches!(outcome, Err(_) | Ok(StatusCode::SERVICE_UNAVAILABLE)),
        "{outcome:?}"
    );
    assert!(h2.has_ended().await);
    assert!(
        !finished.load(Ordering::SeqCst),
        "the handler ran to the end"
    );
    server.stop().await;
}

#[tokio::test]
async fn replacing_the_servers_trust_bundle_closes_connections_verified_against_the_old_one() {
    use tatarus_devpki::DevCa;
    use tatarus_net::IdentityPaths;

    let pki = Pki::new();
    let dir = tempfile::tempdir().unwrap();
    let paths = IdentityPaths {
        certificate_chain: dir.path().join("cert.pem"),
        private_key: dir.path().join("key.pem"),
        trust_bundle: dir.path().join("bundle.pem"),
    };
    let issued = pki.issue(&spiffe("backend"), None);
    crate::common::write_file(
        &paths.certificate_chain,
        issued.cert_chain_pem().as_bytes(),
        0o644,
    );
    crate::common::write_file(
        &paths.private_key,
        issued.private_key_pem().as_bytes(),
        0o600,
    );
    crate::common::write_file(&paths.trust_bundle, pki.ca.bundle_pem().as_bytes(), 0o644);
    let source = IdentitySource::from_files(paths.clone(), pki.clock.clone()).unwrap();
    let limits = ServerLimits {
        idle_timeout: Duration::from_secs(600),
        first_request_timeout: Duration::from_secs(600),
        ..quick()
    };
    let server = TestServer::start(server_tls(&source, false), limits, describe).await;
    let client = client_tls(&pki.workload("agent", None), &spiffe("backend"));
    let mut h2 = H2::connect(server.addr, &client).await;
    assert_eq!(h2.get("/one").await.unwrap().status(), StatusCode::OK);

    // The mesh stops trusting the authority that signed this client. The
    // client's certificate is still inside its validity period.
    let other = DevCa::generate(pki.ca.trust_domain()).unwrap();
    crate::common::write_file(&paths.trust_bundle, other.bundle_pem().as_bytes(), 0o644);
    source.reload().unwrap();

    assert!(
        h2.has_ended().await,
        "a peer verified against a removed authority kept its connection"
    );
    assert_eq!(server.calls(), 1);
    server.stop().await;
}

// ---- Refusing costs little and writes little ------------------------------

#[tokio::test]
async fn a_flood_of_refused_connections_writes_a_bounded_number_of_log_events() {
    let (events, _guard) = count_log_events();

    // Refused by the listener's own cap, as soon as they are accepted.
    let full = Bench::describing(ServerLimits {
        max_connections: 1,
        ..ServerLimits::default()
    })
    .await;
    let holder = held_http1(full.server.addr, &full.client("agent")).await;
    for _ in 0..200 {
        let mut tcp = TcpStream::connect(full.server.addr).await.unwrap();
        let mut byte = [0_u8; 1];
        // Closed at once: a read ends, with end of file or a reset.
        drop(
            tokio::time::timeout(PATIENCE, tcp.read(&mut byte))
                .await
                .unwrap(),
        );
    }
    drop(holder);

    // Refused by the identity's cap, after the handshake.
    let capped = Bench::describing(ServerLimits {
        max_connections_per_peer: 1,
        ..ServerLimits::default()
    })
    .await;
    let agent = capped.client("agent");
    let holder = held_http1(capped.server.addr, &agent).await;
    for _ in 0..50 {
        let mut over = raw_tls(capped.server.addr, &agent, b"http/1.1").await;
        assert!(request_goes_unanswered(&mut over).await);
    }
    drop(holder);

    // Garbage instead of a handshake, from a peer that is not even a TLS
    // client, on a listener that has room for it.
    let open = Bench::describing(ServerLimits::default()).await;
    for _ in 0..50 {
        let mut tcp = TcpStream::connect(open.server.addr).await.unwrap();
        drop(tcp.write_all(b"not a TLS client hello\r\n\r\n").await);
        let mut buffer = [0_u8; 64];
        drop(
            tokio::time::timeout(PATIENCE, tcp.read(&mut buffer))
                .await
                .unwrap(),
        );
    }
    let written = events.load(Ordering::SeqCst);
    assert!(
        written <= 6,
        "300 refused connections wrote {written} log events at info level or above"
    );
    open.server.stop().await;
    capped.server.stop().await;
    full.server.stop().await;
}

#[tokio::test]
async fn a_flood_at_a_listener_whose_own_certificate_has_ended_writes_a_bounded_number_of_log_events()
 {
    // Found by review. The listener refuses every connection once its own
    // certificate has ended, before it reads a byte, and it reported the
    // expiry at error level each time: one event for every connection that
    // anyone who can reach the port opened.
    let pki = Pki::new();
    let clock = Arc::new(ManualClock::new(NOW));
    let source = IdentitySource::fixed(
        pki.identity(&pki.issue(&spiffe("backend"), None)),
        clock.clone(),
    );
    let server = TestServer::start(
        server_tls(&source, false),
        ServerLimits::default(),
        describe,
    )
    .await;
    clock.advance(HOUR * 2);

    let (events, _guard) = count_log_events();
    for _ in 0..200 {
        let mut tcp = TcpStream::connect(server.addr).await.unwrap();
        let mut byte = [0_u8; 1];
        // Closed at once: a read ends, with end of file or a reset.
        drop(
            tokio::time::timeout(PATIENCE, tcp.read(&mut byte))
                .await
                .unwrap(),
        );
    }
    let written = events.load(Ordering::SeqCst);
    assert!(
        written >= 1,
        "an operator is told that the certificate has ended"
    );
    assert!(
        written <= 6,
        "200 refused connections wrote {written} log events at info level or above"
    );
    server.stop().await;
}

#[test]
fn the_defaults_bound_what_one_peer_can_hold() {
    let limits = ServerLimits::default();
    assert!(limits.max_connections_per_peer > 0);
    assert!(
        limits.max_connections_per_peer.saturating_mul(8) <= limits.max_connections,
        "one identity may not hold more than an eighth of the listener"
    );
    for (name, limit) in [
        ("idle_timeout", limits.idle_timeout),
        ("first_request_timeout", limits.first_request_timeout),
        ("max_connection_age", limits.max_connection_age),
        (
            "credential_check_interval",
            limits.credential_check_interval,
        ),
    ] {
        assert!(!limit.is_zero(), "{name} is zero");
        assert!(limit <= Duration::from_secs(60 * 60), "{name} is {limit:?}");
    }
    assert!(limits.first_request_timeout < limits.idle_timeout);
    // Workload certificates last an hour in the specification.
    assert!(limits.max_connection_age <= Duration::from_secs(60 * 60));
    assert_eq!(limits.handshake_budget(), 256);
    assert!(limits.max_handshakes_per_remote > 0);
    assert!(
        limits.max_handshakes_per_remote.saturating_mul(4) <= limits.handshake_budget(),
        "one remote may not hold more than a quarter of the handshake budget"
    );
}

#[tokio::test]
async fn stalled_handshakes_are_bounded_below_max_connections_and_do_not_starve_established_peers()
{
    let limits = ServerLimits {
        max_connections: 12,
        max_connections_per_peer: 8,
        tls_handshake_timeout: Duration::from_millis(250),
        ..ServerLimits::default()
    };
    assert_eq!(limits.handshake_budget(), 3);
    let bench = Bench::describing(limits).await;
    let addr = bench.server.addr;
    let agent = bench.client("agent");

    // 1. Authenticated mTLS connections release their pre-handshake permits immediately, so 5
    //    authenticated sessions (> handshake_budget = 3) are all established concurrently!
    let mut active_h2 = H2::connect(addr, &agent).await;
    assert_eq!(active_h2.get("/initial").await.unwrap().status(), 200);
    let mut established = Vec::new();
    for _ in 0..4 {
        established.push(held_http1(addr, &agent).await);
    }
    assert_eq!(bench.server.calls(), 5);

    // 2. Flood with 10 unauthenticated stalled TCP sockets (sending zero TLS bytes).
    //    Only `handshake_budget = 3` are admitted to wait on TLS; sockets 4..=10 are closed
    //    immediately before spawning tasks or consuming the remaining `max_connections` slots!
    let mut stalled = Vec::new();
    let mut immediately_closed = 0_usize;
    for _ in 0..10 {
        let mut tcp = TcpStream::connect(addr).await.unwrap();
        let mut probe = [0_u8; 1];
        match tokio::time::timeout(Duration::from_millis(30), tcp.read(&mut probe)).await {
            Ok(Ok(0) | Err(_)) => immediately_closed += 1,
            Ok(Ok(_)) | Err(_) => stalled.push(tcp),
        }
    }
    assert!(
        immediately_closed >= 6,
        "expected excess pre-handshake sockets beyond handshake_budget=3 to close immediately, closed={immediately_closed}"
    );

    // 3. Existing authenticated sessions remain 100% responsive during the pre-handshake flood,
    //    and once the 250ms handshake timeout clears the 3 stalled sockets, new mTLS handshakes succeed!
    assert_eq!(active_h2.get("/still-alive").await.unwrap().status(), 200);
    assert_eq!(bench.server.calls(), 6);

    tokio::time::sleep(Duration::from_millis(300)).await;
    let fresh = held_http1(addr, &bench.client("other-agent")).await;
    assert_eq!(bench.server.calls(), 7);
    drop((active_h2, established, stalled, fresh));
    bench.server.stop().await;
}

#[tokio::test]
async fn one_remote_address_cannot_fill_the_pre_handshake_budget_and_starve_new_peers() {
    // The defaults a production listener runs with: a budget of 256
    // pre-handshake sockets, and a five second handshake timeout.
    let limits = ServerLimits::default();
    assert_eq!(limits.handshake_budget(), 256);
    let bench = Bench::describing(limits).await;
    let addr = bench.server.addr;

    // One host opens as many silent TCP connections as the whole budget and
    // sends nothing. Its per-remote cap admits only a few of them to the
    // budget; the rest are closed at accept, so this host cannot fill it.
    let mut silent = Vec::new();
    for _ in 0..limits.handshake_budget() {
        silent.push(TcpStream::connect(addr).await.unwrap());
    }
    // Let the accept loop take them all.
    tokio::time::sleep(Duration::from_millis(200)).await;

    // A legitimate peer on another address still completes its handshake and
    // is served, although the silent sockets are still open.
    // 127.0.0.2 is on the loopback /8, which Linux routes to `lo` by default.
    // macOS configures only 127.0.0.1 unless the alias is added first.
    let other = std::net::SocketAddr::new(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)), 0);
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind(other).unwrap();
    let tcp = socket.connect(addr).await.unwrap();
    let tls = bench.client("watcher");
    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
    let mut stream = tokio_rustls::TlsConnector::from(Arc::new(config))
        .connect(name, tcp)
        .await
        .unwrap();
    stream
        .write_all(b"GET /new-peer HTTP/1.1\r\nHost: b\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0_u8; 12];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut head))
        .await
        .expect("a new peer was starved by another address's silent sockets")
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");
    assert_eq!(bench.server.calls(), 1);
    drop((silent, stream));
    bench.server.stop().await;
}
