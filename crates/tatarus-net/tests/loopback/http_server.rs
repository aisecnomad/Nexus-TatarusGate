//! The HTTP server: identity from the TLS session, both HTTP versions, body
//! and header limits, timeouts, the connection cap and graceful shutdown.

use std::future::Future;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{HeaderName, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use rustls::pki_types::ServerName;
use tatarus_core::{ManualClock, SpiffeId};
use tatarus_net::{
    BodyError, Client, ClientError, ClientTls, IdentitySource, PeerIdentity, ServerLimits,
    empty_response, json_response, read_limited, strip_untrusted_headers,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{Notify, Semaphore};

use crate::common::{
    DAY, HOUR, NOW, PATIENCE, Pki, TestServer, client_tls, describe, destination, field, get, pod,
    post, server_tls, spiffe, template, text,
};

/// A client, a server, and what is needed to talk to the server by hand.
struct Rig {
    client_source: Arc<IdentitySource>,
    client: Client,
    client_tls: ClientTls,
    server: TestServer,
}

impl Rig {
    async fn describing() -> Self {
        Self::with_limits(ServerLimits::default()).await
    }

    async fn with_limits(limits: ServerLimits) -> Self {
        Self::with_handler(limits, describe).await
    }

    async fn with_handler<H, Fut, B>(limits: ServerLimits, handler: H) -> Self
    where
        H: Fn(Request<Incoming>, Arc<PeerIdentity>) -> Fut + Clone + Send + Sync + 'static,
        Fut: Future<Output = Response<B>> + Send + 'static,
        B: hyper::body::Body<Data = Bytes> + Send + 'static,
        B::Error: Into<tatarus_net::BoxError>,
    {
        let pki = Pki::new();
        let client_source = pki.workload("agent", Some(1));
        let server_source = pki.workload("backend", Some(2));
        let server = TestServer::start(server_tls(&server_source, false), limits, handler).await;
        Self {
            client: Client::new(client_source.clone()),
            client_tls: client_tls(&client_source, &spiffe("backend")),
            client_source,
            server,
        }
    }

    fn backend(&self) -> SpiffeId {
        spiffe("backend")
    }

    async fn send(&self, request: Request<Full<Bytes>>) -> Response<Incoming> {
        self.client
            .send(
                &destination(self.server.addr, &self.backend()),
                request,
                PATIENCE,
            )
            .await
            .unwrap()
    }

    /// A TLS connection that speaks HTTP/1.1 only, for sending bytes by hand.
    async fn raw_http1(&self) -> tokio_rustls::client::TlsStream<TcpStream> {
        let mut config = (*self.client_tls.rustls_config()).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(self.server.addr).await.unwrap();
        let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .unwrap()
    }

    /// Sends `request` over HTTP/1.1 by hand and returns everything the
    /// server answers before it closes the connection.
    async fn raw_exchange(&self, request: &[u8]) -> String {
        let mut stream = self.raw_http1().await;
        stream.write_all(request).await.unwrap();
        stream.flush().await.unwrap();
        read_all(&mut stream).await
    }

    async fn stop(self) -> tatarus_net::ShutdownReport {
        self.server.stop().await
    }
}

/// Reads until the peer closes or fails, or `PATIENCE` passes.
async fn read_all<S: AsyncReadExt + Unpin>(stream: &mut S) -> String {
    let mut collected = Vec::new();
    let read = tokio::time::timeout(PATIENCE, async {
        let mut buffer = [0_u8; 4096];
        loop {
            match stream.read(&mut buffer).await {
                Ok(0) | Err(_) => break,
                Ok(n) => collected.extend(&buffer[..n]),
            }
        }
    })
    .await;
    assert!(
        read.is_ok(),
        "the server neither answered nor closed the connection"
    );
    String::from_utf8_lossy(&collected).into_owned()
}

fn status(raw: &str) -> Option<u16> {
    raw.strip_prefix("HTTP/1.1 ")?.get(..3)?.parse().ok()
}

fn body_of(raw: &str) -> &str {
    raw.split_once("\r\n\r\n").map_or("", |(_, body)| body)
}

// ---- Identity ------------------------------------------------------------

#[tokio::test]
async fn the_handler_gets_the_identity_from_the_tls_session_and_not_from_a_header() {
    let rig = Rig::describing().await;
    let spoofed = Request::builder()
        .uri("/who")
        .header(
            "x-tatarus-spiffe-id",
            "spiffe://dev.example/ns/test/sa/admin",
        )
        .header(
            "x-forwarded-client-cert",
            "URI=spiffe://dev.example/ns/test/sa/admin",
        )
        .header("forwarded", "for=203.0.113.9")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let report = text(rig.send(spoofed).await).await;
    assert_eq!(field(&report, "spiffe_id"), spiffe("agent").as_str());
    assert_eq!(field(&report, "pod_uid"), pod(1).as_str());
    assert_eq!(
        field(&report, "thumbprint"),
        rig.client_source
            .current()
            .certificate_thumbprint()
            .to_hex()
    );
    // The claim in the header arrived as data and changed nothing.
    assert_eq!(
        field(&report, "claimed"),
        "spiffe://dev.example/ns/test/sa/admin"
    );
    rig.stop().await;
}

#[tokio::test]
async fn both_http_versions_are_served_with_the_same_identity() {
    let rig = Rig::describing().await;

    // The client prefers HTTP/2 and gets it.
    let response = rig.send(get("/h2")).await;
    assert_eq!(response.version(), http::Version::HTTP_2);
    let report = text(response).await;
    assert_eq!(field(&report, "version"), "HTTP/2.0");
    assert_eq!(field(&report, "spiffe_id"), spiffe("agent").as_str());
    assert_eq!(field(&report, "path"), "/h2");

    // A peer that offers HTTP/1.1 only gets that, and the same identity.
    let raw = rig
        .raw_exchange(b"GET /h1 HTTP/1.1\r\nHost: backend\r\nConnection: close\r\n\r\n")
        .await;
    assert_eq!(status(&raw), Some(200), "{raw}");
    assert_eq!(field(body_of(&raw), "version"), "HTTP/1.1");
    assert_eq!(field(body_of(&raw), "spiffe_id"), spiffe("agent").as_str());
    assert_eq!(field(body_of(&raw), "path"), "/h1");
    rig.stop().await;
}

// ---- Bodies ---------------------------------------------------------------

/// Reads the body up to 16 bytes and says how it went.
async fn bounded(request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Full<Bytes>> {
    match read_limited(request.into_body(), 16).await {
        Ok(body) => json_response(StatusCode::OK, format!("len={}", body.len())),
        Err(BodyError::TooLarge { .. }) => empty_response(StatusCode::PAYLOAD_TOO_LARGE),
        Err(BodyError::Read(_) | BodyError::DeadlineExceeded) => {
            empty_response(StatusCode::BAD_REQUEST)
        }
    }
}

#[tokio::test]
async fn a_body_one_byte_over_the_limit_is_refused_with_a_content_length() {
    let rig = Rig::with_handler(ServerLimits::default(), bounded).await;

    // Over HTTP/2, where the length is announced in the headers.
    let over = rig.send(post("/p", b"0123456789abcdefX")).await;
    assert_eq!(over.status(), StatusCode::PAYLOAD_TOO_LARGE);
    let at = rig.send(post("/p", b"0123456789abcdef")).await;
    assert_eq!(at.status(), StatusCode::OK);
    assert_eq!(text(at).await, "len=16");

    // Over HTTP/1.1 with a Content-Length header.
    let raw = rig
        .raw_exchange(
            b"POST /p HTTP/1.1\r\nHost: b\r\nContent-Length: 17\r\nConnection: close\r\n\r\n0123456789abcdefX",
        )
        .await;
    assert_eq!(status(&raw), Some(413), "{raw}");
    let raw = rig
        .raw_exchange(
            b"POST /p HTTP/1.1\r\nHost: b\r\nContent-Length: 16\r\nConnection: close\r\n\r\n0123456789abcdef",
        )
        .await;
    assert_eq!(status(&raw), Some(200), "{raw}");
    assert_eq!(body_of(&raw), "len=16");
    rig.stop().await;
}

#[tokio::test]
async fn a_body_one_byte_over_the_limit_is_refused_without_a_content_length() {
    let rig = Rig::with_handler(ServerLimits::default(), bounded).await;
    // Chunked bodies announce no length. One chunk of 17 bytes...
    let raw = rig
        .raw_exchange(
            b"POST /p HTTP/1.1\r\nHost: b\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n11\r\n0123456789abcdefX\r\n0\r\n\r\n",
        )
        .await;
    assert_eq!(status(&raw), Some(413), "{raw}");
    // ...and the same bytes in two chunks.
    let raw = rig
        .raw_exchange(
            b"POST /p HTTP/1.1\r\nHost: b\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n01234567\r\n9\r\n89abcdefX\r\n0\r\n\r\n",
        )
        .await;
    assert_eq!(status(&raw), Some(413), "{raw}");
    // Exactly at the limit is accepted, chunked or not.
    let raw = rig
        .raw_exchange(
            b"POST /p HTTP/1.1\r\nHost: b\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n8\r\n01234567\r\n8\r\n89abcdef\r\n0\r\n\r\n",
        )
        .await;
    assert_eq!(status(&raw), Some(200), "{raw}");
    assert_eq!(body_of(&raw), "len=16");
    rig.stop().await;
}

#[tokio::test]
async fn an_announced_length_over_the_limit_is_refused_before_the_body_arrives() {
    let rig = Rig::with_handler(ServerLimits::default(), bounded).await;
    // The peer announces a megabyte and sends none of it. The refusal must
    // not wait for it.
    let mut stream = rig.raw_http1().await;
    stream
        .write_all(
            b"POST /p HTTP/1.1\r\nHost: b\r\nContent-Length: 1048576\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let mut head = [0_u8; 12];
    tokio::time::timeout(PATIENCE, stream.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 413");
    drop(stream);
    rig.stop().await;
}

// ---- A connection does not outlive the certificates behind it ------------

/// A client whose certificate lives a day, and whose clock stays at [`NOW`]
/// while the server's moves on, so that the client keeps using a connection
/// that the server has reason to distrust.
fn long_lived_agent(pki: &Pki) -> Client {
    let mut long = template("agent");
    long.not_after = NOW.plus(DAY);
    Client::new(pki.source(&pki.ca.issue_unchecked(&long).unwrap()))
}

#[tokio::test]
async fn a_request_on_an_open_connection_is_refused_once_the_clients_certificate_has_expired() {
    // An identity is a one-hour certificate, and a short lifetime is the only
    // revocation this design has. An HTTP/2 connection that lasts for days
    // must not carry a caller past the end of the certificate it proved.
    let pki = Pki::new();
    let server_clock = Arc::new(ManualClock::new(NOW));
    let mut long = template("backend");
    long.not_after = NOW.plus(DAY);
    let server_source = IdentitySource::fixed(
        pki.identity(&pki.ca.issue_unchecked(&long).unwrap()),
        server_clock.clone(),
    );
    let server = TestServer::describing(server_tls(&server_source, false)).await;
    // Ordinary workload certificate: valid for one hour from NOW.
    let client = Client::new(pki.workload("agent", None));

    let first = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            get("/one"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(server.calls(), 1);

    // The server's clock passes the end of the client's certificate. The
    // client's own clock has not moved, so it reuses the connection.
    server_clock.advance(HOUR * 2);
    let second = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            get("/two"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(second.status(), 401);
    assert_eq!(server.calls(), 1, "the handler must not see the request");
    server.stop().await;
}

#[tokio::test]
async fn a_request_on_an_open_connection_is_refused_once_the_servers_own_certificate_has_expired() {
    // "A node whose rotation lapses stops serving" (Architecture
    // specification, "Identity and trust", identity rule 7) holds for the
    // connections already open as well as for new ones.
    let pki = Pki::new();
    let server_clock = Arc::new(ManualClock::new(NOW));
    let server_source = IdentitySource::fixed(
        pki.identity(&pki.issue(&spiffe("backend"), None)),
        server_clock.clone(),
    );
    let server = TestServer::describing(server_tls(&server_source, false)).await;
    let client = long_lived_agent(&pki);

    let first = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            get("/one"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(first.status(), 200);

    // The serving certificate is still valid at notAfter. The next tick
    // must refuse the same request before it reaches the handler.
    server_clock.advance(HOUR);
    let at_not_after = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            get("/two"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(at_not_after.status(), 200);
    assert_eq!(server.calls(), 2);

    server_clock.advance(Duration::from_millis(1));
    let expired = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            get("/two"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(expired.status(), 503);
    assert_eq!(server.calls(), 2, "the handler must not see the request");
    server.stop().await;
}

// ---- Header stripping through the server ---------------------------------

#[tokio::test]
async fn a_handler_that_strips_headers_sees_only_the_ones_that_are_not_claims() {
    async fn seen(request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Full<Bytes>> {
        let mut headers = request.headers().clone();
        let keep = [HeaderName::from_static("x-tatarus-approval-ticket")];
        let removed = strip_untrusted_headers(&mut headers, &keep);
        let mut names: Vec<&str> = headers.keys().map(HeaderName::as_str).collect();
        names.sort_unstable();
        json_response(
            StatusCode::OK,
            format!("removed={removed}\nkept={}\n", names.join(",")),
        )
    }
    let rig = Rig::with_handler(ServerLimits::default(), seen).await;
    let raw = rig
        .raw_exchange(
            b"GET / HTTP/1.1\r\nHost: b\r\nConnection: close\r\nAuthorization: Bearer t\r\n\
Forwarded: for=1.2.3.4\r\nX-Forwarded-For: 1.2.3.4\r\nX-Forwarded-Proto: https\r\n\
X-Real-IP: 1.2.3.4\r\nX-Tatarus-Spiffe-Id: spiffe://dev.example/x\r\n\
X-Tatarus-Approval-Ticket: ticket\r\nX-Request-Id: r1\r\n\r\n",
        )
        .await;
    let body = body_of(&raw);
    assert_eq!(field(body, "removed"), "5", "{raw}");
    assert_eq!(
        field(body, "kept"),
        "authorization,connection,host,x-request-id,x-tatarus-approval-ticket"
    );
    rig.stop().await;
}

// ---- Limits ---------------------------------------------------------------

fn quick() -> ServerLimits {
    ServerLimits {
        tls_handshake_timeout: Duration::from_millis(150),
        header_read_timeout: Duration::from_millis(150),
        ..ServerLimits::default()
    }
}

#[tokio::test]
async fn a_peer_that_does_not_finish_the_tls_handshake_is_closed() {
    let rig = Rig::with_limits(quick()).await;
    let mut idle = TcpStream::connect(rig.server.addr).await.unwrap();
    // Not a byte is sent. The server gives up and closes.
    let answer = read_all(&mut idle).await;
    assert!(answer.is_empty(), "{answer:?}");

    // A peer that starts a handshake and stops halfway is closed as well.
    let mut halfway = TcpStream::connect(rig.server.addr).await.unwrap();
    halfway
        .write_all(&[0x16, 0x03, 0x01, 0x00, 0x05, 0x01])
        .await
        .unwrap();
    let answer = read_all(&mut halfway).await;
    assert!(!answer.starts_with('\u{16}'), "{answer:?}");
    assert_eq!(rig.server.calls(), 0);
    rig.stop().await;
}

#[tokio::test]
async fn a_request_head_that_is_never_finished_is_closed() {
    let rig = Rig::with_limits(quick()).await;
    let mut stream = rig.raw_http1().await;
    // The head stops before its blank line.
    stream
        .write_all(b"GET / HTTP/1.1\r\nHost: b\r\nX-Slow: ")
        .await
        .unwrap();
    stream.flush().await.unwrap();
    let answer = read_all(&mut stream).await;
    assert!(!answer.contains("200"), "{answer}");
    assert_eq!(rig.server.calls(), 0);
    rig.stop().await;
}

#[tokio::test]
async fn a_request_head_over_the_limit_is_refused_before_the_handler_runs() {
    let limits = ServerLimits {
        max_header_bytes: 8 * 1024,
        ..ServerLimits::default()
    };
    let rig = Rig::with_limits(limits).await;
    let mut request = b"GET / HTTP/1.1\r\nHost: b\r\nConnection: close\r\nX-Big: ".to_vec();
    request.extend(vec![b'a'; 64 * 1024]);
    request.extend(b"\r\n\r\n");
    let mut stream = rig.raw_http1().await;
    // The server may close before the whole request is written.
    drop(stream.write_all(&request).await);
    let answer = read_all(&mut stream).await;
    assert!(
        answer.is_empty() || matches!(status(&answer), Some(431 | 400)),
        "{answer}"
    );
    assert_eq!(rig.server.calls(), 0);

    // The same header under the limit is served.
    let mut small = b"GET / HTTP/1.1\r\nHost: b\r\nConnection: close\r\nX-Big: ".to_vec();
    small.extend(vec![b'a'; 1024]);
    small.extend(b"\r\n\r\n");
    let answer = rig.raw_exchange(&small).await;
    assert_eq!(status(&answer), Some(200), "{answer}");
    rig.stop().await;
}

#[tokio::test]
async fn a_handler_that_takes_too_long_is_answered_with_503() {
    async fn stuck(_request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Full<Bytes>> {
        std::future::pending().await
    }
    let limits = ServerLimits {
        request_timeout: Duration::from_millis(100),
        ..ServerLimits::default()
    };
    let rig = Rig::with_handler(limits, stuck).await;
    let response = rig.send(get("/slow")).await;
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let raw = rig
        .raw_exchange(b"GET / HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n")
        .await;
    assert_eq!(status(&raw), Some(503), "{raw}");
    rig.stop().await;
}

#[tokio::test]
async fn connections_beyond_the_limit_are_refused_and_a_freed_slot_is_reused() {
    let limits = ServerLimits {
        max_connections: 1,
        ..ServerLimits::default()
    };
    let rig = Rig::with_limits(limits).await;

    // The first connection holds the only slot.
    let mut first = rig.raw_http1().await;
    first
        .write_all(b"GET /one HTTP/1.1\r\nHost: b\r\n\r\n")
        .await
        .unwrap();
    let mut head = [0_u8; 12];
    tokio::time::timeout(PATIENCE, first.read_exact(&mut head))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&head, b"HTTP/1.1 200");

    // A second is closed straight away, before any TLS: it is not queued. A
    // complete, valid handshake attempt is what proves it is the limit and
    // not a bad handshake that ends the connection.
    assert!(
        rig.raw_http1_result().await.is_none(),
        "a connection beyond the limit was served"
    );

    // The first still works.
    first
        .write_all(b"GET /two HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let rest = read_all(&mut first).await;
    assert!(rest.contains("path=/two"), "{rest}");
    drop(first);

    // Once the first has gone, the slot is free again.
    let served = tokio::time::timeout(PATIENCE, async {
        loop {
            let mut stream = rig.raw_http1_result().await;
            if let Some(stream) = stream.as_mut() {
                stream
                    .write_all(b"GET /three HTTP/1.1\r\nHost: b\r\nConnection: close\r\n\r\n")
                    .await
                    .unwrap();
                let answer = read_all(stream).await;
                if status(&answer) == Some(200) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    assert!(served.is_ok(), "the slot was never freed");
    rig.stop().await;
}

impl Rig {
    /// Like [`Rig::raw_http1`], and `None` when the handshake fails.
    async fn raw_http1_result(&self) -> Option<tokio_rustls::client::TlsStream<TcpStream>> {
        let mut config = (*self.client_tls.rustls_config()).clone();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let tcp = TcpStream::connect(self.server.addr).await.ok()?;
        let name = ServerName::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST).into());
        tokio_rustls::TlsConnector::from(Arc::new(config))
            .connect(name, tcp)
            .await
            .ok()
    }
}

// ---- Shutdown -------------------------------------------------------------

/// The future a [`gated`] handler returns.
type Gated = std::pin::Pin<Box<dyn Future<Output = Response<Full<Bytes>>> + Send>>;

/// A handler that reports that it started and then waits to be released.
fn gated(
    started: Arc<Notify>,
    gate: Arc<Semaphore>,
) -> impl Fn(Request<Incoming>, Arc<PeerIdentity>) -> Gated + Clone + Send + Sync + 'static {
    move |_request, _peer| {
        let started = started.clone();
        let gate = gate.clone();
        Box::pin(async move {
            started.notify_one();
            gate.acquire().await.unwrap().forget();
            json_response(StatusCode::OK, "finished")
        })
    }
}

#[tokio::test]
async fn shutdown_stops_accepting_and_lets_a_request_in_flight_finish() {
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Semaphore::new(0));
    let rig = Rig::with_handler(
        ServerLimits::default(),
        gated(started.clone(), gate.clone()),
    )
    .await;
    let addr = rig.server.addr;

    let client = rig.client.clone();
    let target = destination(addr, &rig.backend());
    let in_flight = tokio::spawn(async move { client.send(&target, get("/slow"), PATIENCE).await });
    tokio::time::timeout(PATIENCE, started.notified())
        .await
        .unwrap();

    let mut server = rig.server;
    server.signal_stop();

    // The listener is closed: no new peer gets in.
    tokio::time::timeout(PATIENCE, async {
        while TcpStream::connect(addr).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the listener stayed open after shutdown was requested");

    // The request that was already running finishes and is answered.
    gate.add_permits(1);
    let response = in_flight.await.unwrap().unwrap();
    assert_eq!(text(response).await, "finished");

    let report = server.stop().await;
    assert_eq!(report.connections_cut_off, 0);
}

#[tokio::test]
async fn a_request_that_outlasts_the_grace_period_is_cut_off() {
    let started = Arc::new(Notify::new());
    let gate = Arc::new(Semaphore::new(0));
    let limits = ServerLimits {
        shutdown_grace: Duration::from_millis(100),
        ..ServerLimits::default()
    };
    let rig = Rig::with_handler(limits, gated(started.clone(), gate)).await;
    let client = rig.client.clone();
    let target = destination(rig.server.addr, &rig.backend());
    let in_flight =
        tokio::spawn(async move { client.send(&target, get("/never"), PATIENCE).await });
    tokio::time::timeout(PATIENCE, started.notified())
        .await
        .unwrap();

    let report = rig.stop().await;
    assert_eq!(report.connections_cut_off, 1);

    // The caller learns that the request's fate is unknown: it was sent.
    let error = in_flight.await.unwrap().unwrap_err();
    assert!(matches!(error, ClientError::AfterSend(_)), "{error:?}");
    assert!(!error.nothing_was_sent());
}
