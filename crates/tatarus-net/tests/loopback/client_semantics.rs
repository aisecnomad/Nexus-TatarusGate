//! The HTTP client: which failures mean "nothing was sent" and which mean
//! "unknown", pinning, pooling, deadlines and redirects.

use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::{Body, Frame, Incoming, SizeHint};
use tatarus_core::Outcome;
use tatarus_devpki::DevCa;
use tatarus_net::{
    AfterSendError, BodyError, Client, ClientError, Destination, ExpectedServer, HandshakeError,
    IdentitySource, PeerIdentity, PeerIdentityError, ServerLimits, ServerTls, json_response,
    read_limited_within, server_identity,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::Instant;

use crate::common::{
    HOUR, NOW, PATIENCE, Pki, TestServer, describe, destination, get, identity_trusting, post,
    send_get, server_tls, spiffe, text, trust_domain,
};

async fn connection_id(
    _request: Request<Incoming>,
    peer: Arc<PeerIdentity>,
) -> Response<Full<Bytes>> {
    json_response(StatusCode::OK, format!("{:p}", Arc::as_ptr(&peer)))
}

// ---- Nothing was sent ----------------------------------------------------

#[tokio::test]
async fn a_refused_connection_means_nothing_was_sent() {
    let pki = Pki::new();
    let client = Client::new(pki.workload("agent", None));
    // A port that was free a moment ago and has no listener now.
    let address = {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        listener.local_addr().unwrap()
    };
    let error = send_get(&client, address, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::Connect(_)), "{error:?}");
    assert!(error.nothing_was_sent());
    assert_eq!(error.outcome(), Outcome::NotSent);
}

#[tokio::test]
async fn connect_time_dial_policy_blocks_metadata_and_loopback_before_dialling() {
    use tatarus_net::{Address, DialPolicy, RefusedAddressError};

    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;

    // 1. Default Client::new (`DialPolicy::Default`) blocks cloud metadata / unspecified /
    //    link-local / IPv6-mapped metadata BEFORE any TCP SYN is sent.
    let default_client = Client::new(pki.workload("agent", None));
    assert_eq!(default_client.dial_policy(), DialPolicy::Default);
    for denied_host in [
        "169.254.169.254",
        "::ffff:169.254.169.254",
        "100.100.100.200",
        "fd00:ec2::254",
        "0.0.0.0",
        "fe80::1",
        "64:ff9b::169.254.169.254",
    ] {
        let dest = Destination {
            address: Address::new(denied_host, 8443).unwrap(),
            expected: ExpectedServer::Exact(spiffe("backend")),
        };
        let err = default_client
            .send(&dest, get("/"), PATIENCE)
            .await
            .unwrap_err();
        assert_eq!(
            err.refused_address(),
            Some(&RefusedAddressError::DisallowedIp {
                policy: DialPolicy::Default,
                ip: denied_host.parse().unwrap(),
            }),
            "host {denied_host} produced unexpected error: {err:?}"
        );
        assert!(err.nothing_was_sent());
        assert_eq!(err.outcome(), Outcome::NotSent);
    }

    // 2. `ClusterInternal` and `PublicOnly` refuse a live loopback server BEFORE dialling.
    for policy in [DialPolicy::ClusterInternal, DialPolicy::PublicOnly] {
        let strict = Client::with_dial_policy(pki.workload("agent", None), policy);
        assert_eq!(strict.dial_policy(), policy);
        let err = send_get(&strict, server.addr, &spiffe("backend"))
            .await
            .unwrap_err();
        assert_eq!(
            err.refused_address(),
            Some(&RefusedAddressError::DisallowedIp {
                policy,
                ip: server.addr.ip(),
            }),
            "policy {policy:?} got {err:?}"
        );
        assert!(err.nothing_was_sent());
        assert_eq!(err.outcome(), Outcome::NotSent);
    }

    // Confirm zero requests reached the live loopback server.
    assert_eq!(server.calls(), 0);
    let _ = server.stop().await;
}

#[tokio::test]
async fn a_server_with_the_wrong_spiffe_id_is_an_identity_mismatch_and_nothing_is_sent() {
    let pki = Pki::new();
    let server = TestServer::describing(server_tls(&pki.workload("imposter", None), false)).await;
    let client = Client::new(pki.workload("agent", None));
    let error = send_get(&client, server.addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            ClientError::IdentityMismatch(PeerIdentityError::UnexpectedServer)
        ),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert_eq!(error.outcome(), Outcome::NotSent);
    // The request never reached the application: not a byte of it was written.
    let report = server.stop().await;
    assert_eq!(report.connections_cut_off, 0);
}

#[tokio::test]
async fn the_pin_is_checked_on_every_destination_even_when_a_connection_is_pooled() {
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        describe,
    )
    .await;
    let client = Client::new(pki.workload("agent", None));
    assert_eq!(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(server.calls(), 1);

    // The same address, a different expected identity: the pooled connection
    // to "backend" must not be used for it.
    let error = send_get(&client, server.addr, &spiffe("someone-else"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, ClientError::IdentityMismatch(_)),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert_eq!(server.calls(), 1);

    // A set that includes the real identity is a different destination too,
    // and works.
    let either = Destination {
        address: tatarus_net::Address::from(server.addr),
        expected: ExpectedServer::AnyOf(
            [spiffe("someone-else"), spiffe("backend")]
                .into_iter()
                .collect::<BTreeSet<_>>(),
        ),
    };
    assert_eq!(
        client
            .send(&either, get("/x"), PATIENCE)
            .await
            .unwrap()
            .status(),
        200
    );
    assert_eq!(server.calls(), 2);
    server.stop().await;
}

#[tokio::test]
async fn a_server_certificate_from_an_unrelated_authority_means_nothing_was_sent() {
    let pki = Pki::new();
    let other = DevCa::generate(&trust_domain()).unwrap();
    let forged = other
        .issue_workload(&spiffe("backend"), None, HOUR, NOW)
        .unwrap();
    let forged_source = IdentitySource::fixed(
        identity_trusting(&forged, pki.ca.bundle_pem()),
        pki.clock.clone(),
    );
    let server = TestServer::describing(server_tls(&forged_source, false)).await;
    let client = Client::new(pki.workload("agent", None));
    let error = send_get(&client, server.addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            ClientError::Handshake(HandshakeError::Certificate(_))
        ),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert_eq!(server.calls(), 0);
    server.stop().await;
}

#[tokio::test]
async fn a_server_that_refuses_our_certificate_means_nothing_was_sent() {
    // In TLS 1.3 this client finishes its handshake before the server has
    // judged the client's certificate, and may even have written its request.
    // The server's alert, which arrives on the first read, says it was not
    // accepted, and the error says so.
    let pki = Pki::new();
    let other = DevCa::generate(&trust_domain()).unwrap();
    let forged = other
        .issue_workload(&spiffe("agent"), None, HOUR, NOW)
        .unwrap();
    let rogue = IdentitySource::fixed(
        identity_trusting(&forged, pki.ca.bundle_pem()),
        pki.clock.clone(),
    );
    let server = TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;
    let client = Client::new(rogue);
    for _ in 0..3 {
        let error = send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap_err();
        assert!(
            matches!(
                error,
                ClientError::Handshake(HandshakeError::RefusedByPeer(_))
            ),
            "{error:?}"
        );
        assert!(error.nothing_was_sent());
    }
    assert_eq!(server.calls(), 0);
    server.stop().await;
}

#[tokio::test]
async fn a_client_whose_own_certificate_has_expired_sends_nothing() {
    let pki = Pki::new();
    let server = TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;
    let client = Client::new(pki.workload("agent", None));
    pki.clock.advance(HOUR * 2);
    let error = send_get(&client, server.addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(
        matches!(
            error,
            ClientError::Handshake(HandshakeError::OwnIdentityExpired)
        ),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert_eq!(server.calls(), 0);
    server.stop().await;
}

#[tokio::test]
async fn requests_the_client_does_not_send_are_refused_before_any_connection() {
    let pki = Pki::new();
    let client = Client::new(pki.workload("agent", None));
    // No listener at all: a connection attempt would be a Connect error.
    let address: SocketAddr = "127.0.0.1:9".parse().unwrap();
    let destination = destination(address, &spiffe("backend"));

    let plain = Request::builder()
        .uri("http://api.example/")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let error = client
        .send(&destination, plain, PATIENCE)
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::InvalidRequest(_)), "{error:?}");
    assert!(error.nothing_was_sent());

    let connect = Request::builder()
        .method("CONNECT")
        .uri("api.example:443")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let error = client
        .send(&destination, connect, PATIENCE)
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::InvalidRequest(_)), "{error:?}");
}

// ---- After the request was written ---------------------------------------

/// What a hand-made HTTP/1.1 server does once it has read a request.
#[derive(Clone, Copy)]
enum AfterRequest {
    /// Closes the connection without answering.
    Close,
    /// Keeps the connection open and never answers.
    Hold,
}

/// A server that reads requests and never answers them.
struct SilentServer {
    addr: SocketAddr,
    /// How many complete request heads were read.
    requests: Arc<AtomicUsize>,
    arrived: Arc<Notify>,
    task: JoinHandle<()>,
}

impl Drop for SilentServer {
    fn drop(&mut self) {
        self.task.abort();
    }
}

async fn silent_http1_server(tls: &ServerTls, then: AfterRequest) -> SilentServer {
    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let arrived = Arc::new(Notify::new());
    let (counter, signal) = (requests.clone(), arrived.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, counter, signal) = (acceptor.clone(), counter.clone(), signal.clone());
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut seen: Vec<u8> = Vec::new();
                let mut buffer = [0_u8; 1024];
                while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
                    match stream.read(&mut buffer).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend(&buffer[..n]),
                    }
                }
                counter.fetch_add(1, Ordering::SeqCst);
                signal.notify_one();
                match then {
                    AfterRequest::Close => drop(stream),
                    AfterRequest::Hold => std::future::pending::<()>().await,
                }
            });
        }
    });
    SilentServer {
        addr,
        requests,
        arrived,
        task,
    }
}

#[tokio::test]
async fn a_server_that_reads_the_request_and_closes_leaves_the_outcome_unknown() {
    let pki = Pki::new();
    let silent = silent_http1_server(
        &server_tls(&pki.workload("backend", None), false),
        AfterRequest::Close,
    )
    .await;
    let client = Client::new(pki.workload("agent", None));
    let error = send_get(&client, silent.addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, ClientError::AfterSend(AfterSendError::Transport(_))),
        "{error:?}"
    );
    assert!(!error.nothing_was_sent());
    assert_eq!(error.outcome(), Outcome::Unknown);
    // The server really did read the request, and the client did not send it
    // a second time.
    assert_eq!(silent.requests.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn a_request_that_got_no_answer_is_not_sent_again() {
    // Only the very first request on the very first connection is answered.
    // Every other request is read, and then the connection is closed. The
    // second request may travel on the pooled connection or on a new one,
    // depending on how quickly the pool takes the first connection back; in
    // both cases it was written, so it must not be sent again.
    let pki = Pki::new();
    let tls = server_tls(&pki.workload("backend", None), false);
    let mut config = (*tls.rustls_config()).clone();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let heads = Arc::new(AtomicUsize::new(0));
    let connections = Arc::new(AtomicUsize::new(0));
    let (counted, numbered) = (heads.clone(), connections.clone());
    let task = tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let index = numbered.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            let counted = counted.clone();
            tokio::spawn(async move {
                let Ok(mut stream) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut seen: Vec<u8> = Vec::new();
                let mut buffer = [0_u8; 1024];
                for nth in 0..2 {
                    seen.clear();
                    while !seen.windows(4).any(|window| window == b"\r\n\r\n") {
                        match stream.read(&mut buffer).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => seen.extend(&buffer[..n]),
                        }
                    }
                    counted.fetch_add(1, Ordering::SeqCst);
                    if index == 0 && nth == 0 {
                        drop(
                            stream
                                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
                                .await,
                        );
                    } else {
                        return;
                    }
                }
            });
        }
    });
    let client = Client::new(pki.workload("agent", None));
    let first = send_get(&client, addr, &spiffe("backend")).await.unwrap();
    assert_eq!(text(first).await, "ok");
    // Give the pool the chance to take the connection back.
    for _ in 0..50 {
        tokio::task::yield_now().await;
    }
    let error = send_get(&client, addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(matches!(error, ClientError::AfterSend(_)), "{error:?}");
    assert_eq!(error.outcome(), Outcome::Unknown);
    assert_eq!(
        heads.load(Ordering::SeqCst),
        2,
        "exactly two request heads reached the server"
    );
    task.abort();
}

// ---- Deadlines -----------------------------------------------------------

#[tokio::test]
async fn a_deadline_that_passes_while_connecting_means_nothing_was_sent() {
    let pki = Pki::new();
    // A listener that accepts TCP connections and never speaks.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let held = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((tcp, _)) = listener.accept().await {
            held.push(tcp);
        }
    });
    let client = Client::new(pki.workload("agent", None));
    let started = Instant::now();
    let error = client
        .send(
            &destination(addr, &spiffe("backend")),
            get("/x"),
            Duration::from_millis(200),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, ClientError::DeadlineBeforeSend),
        "{error:?}"
    );
    assert!(error.nothing_was_sent());
    assert!(started.elapsed() < PATIENCE);
    held.abort();
}

#[tokio::test]
async fn a_deadline_that_passes_after_the_request_was_written_leaves_the_outcome_unknown() {
    let pki = Pki::new();
    let silent = silent_http1_server(
        &server_tls(&pki.workload("backend", None), false),
        AfterRequest::Hold,
    )
    .await;
    let client = Client::new(pki.workload("agent", None));
    let error = client
        .send(
            &destination(silent.addr, &spiffe("backend")),
            get("/x"),
            Duration::from_millis(300),
        )
        .await
        .unwrap_err();
    assert!(
        matches!(error, ClientError::AfterSend(AfterSendError::Deadline)),
        "{error:?}"
    );
    assert!(!error.nothing_was_sent());
    assert_eq!(error.outcome(), Outcome::Unknown);
    tokio::time::timeout(PATIENCE, silent.arrived.notified())
        .await
        .unwrap();
    assert_eq!(silent.requests.load(Ordering::SeqCst), 1);
}

/// A body that sends a few bytes and then stalls.
struct Stalled(bool);

impl Body for Stalled {
    type Data = Bytes;
    type Error = std::convert::Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Self::Error>>> {
        if self.0 {
            return Poll::Pending;
        }
        self.0 = true;
        Poll::Ready(Some(Ok(Frame::data(Bytes::from_static(b"partial")))))
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::default()
    }
}

#[tokio::test]
async fn a_response_body_that_stalls_is_cut_off_by_the_body_deadline() {
    async fn stalling(_request: Request<Incoming>, _peer: Arc<PeerIdentity>) -> Response<Stalled> {
        Response::new(Stalled(false))
    }
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        stalling,
    )
    .await;
    let client = Client::new(pki.workload("agent", None));
    // One deadline covers the request and the reading of the body.
    let deadline = Instant::now() + Duration::from_millis(400);
    let response = client
        .send_until(
            &destination(server.addr, &spiffe("backend")),
            get("/x"),
            deadline,
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let error = read_limited_within(response.into_body(), 1024, deadline)
        .await
        .unwrap_err();
    assert!(matches!(error, BodyError::DeadlineExceeded), "{error:?}");
    server.stop().await;
}

// ---- Connecting, pooling and redirects ------------------------------------

#[tokio::test]
async fn the_client_connects_to_the_given_address_whatever_the_uri_says() {
    let pki = Pki::new();
    let server = TestServer::describing(server_tls(&pki.workload("backend", Some(2)), false)).await;
    let client = Client::new(pki.workload("agent", Some(1)));
    let request = Request::builder()
        .uri("https://not-a-real-host.invalid/over/there")
        .body(Full::new(Bytes::new()))
        .unwrap();
    let response = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            request,
            PATIENCE,
        )
        .await
        .unwrap();
    // The identity the server proved travels with the response.
    let proven = server_identity(&response).unwrap();
    assert_eq!(proven.spiffe_id(), &spiffe("backend"));
    assert_eq!(proven.pod_uid(), Some(&crate::common::pod(2)));
    let report = text(response).await;
    assert_eq!(crate::common::field(&report, "path"), "/over/there");
    server.stop().await;
}

#[tokio::test]
async fn redirects_are_returned_and_never_followed() {
    async fn redirect(
        _request: Request<Incoming>,
        _peer: Arc<PeerIdentity>,
    ) -> Response<Full<Bytes>> {
        let mut response = Response::new(Full::new(Bytes::new()));
        *response.status_mut() = StatusCode::FOUND;
        response.headers_mut().insert(
            http::header::LOCATION,
            http::HeaderValue::from_static("https://elsewhere.invalid/"),
        );
        response
    }
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        redirect,
    )
    .await;
    let client = Client::new(pki.workload("agent", None));
    let response = send_get(&client, server.addr, &spiffe("backend"))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::FOUND);
    assert_eq!(
        response.headers().get(http::header::LOCATION).unwrap(),
        "https://elsewhere.invalid/"
    );
    assert_eq!(server.calls(), 1);
    server.stop().await;
}

#[tokio::test]
async fn requests_to_one_destination_share_a_connection_and_other_destinations_do_not() {
    let pki = Pki::new();
    let server = TestServer::start(
        server_tls(&pki.workload("backend", None), false),
        ServerLimits::default(),
        connection_id,
    )
    .await;
    let client = Client::new(pki.workload("agent", None));
    let one = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    let two = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(one, two, "the second request reused the connection");

    // Concurrent requests share the one HTTP/2 connection too.
    let requests = (0..4).map(|_| {
        let client = client.clone();
        let addr = server.addr;
        tokio::spawn(async move {
            text(send_get(&client, addr, &spiffe("backend")).await.unwrap()).await
        })
    });
    for request in requests.collect::<Vec<_>>() {
        assert_eq!(request.await.unwrap(), one);
    }

    // A different destination description, even for the same server, is
    // another pool entry and another connection.
    let either = Destination {
        address: tatarus_net::Address::from(server.addr),
        expected: ExpectedServer::AnyOf(std::iter::once(spiffe("backend")).collect()),
    };
    let other = text(client.send(&either, get("/x"), PATIENCE).await.unwrap()).await;
    assert_ne!(other, one);

    // Another client has a pool of its own.
    let second_client = Client::new(pki.workload("agent", None));
    let third = text(
        send_get(&second_client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(third, one);
    server.stop().await;
}

#[tokio::test]
async fn a_connection_is_not_reused_after_this_workloads_certificate_is_replaced() {
    let pki = Pki::new();
    let server = TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;

    let dir = tempfile::tempdir().unwrap();
    let paths = tatarus_net::IdentityPaths {
        certificate_chain: dir.path().join("cert.pem"),
        private_key: dir.path().join("key.pem"),
        trust_bundle: dir.path().join("bundle.pem"),
    };
    let write = |pod_n: u8| {
        let issued = pki.issue(&spiffe("agent"), Some(&crate::common::pod(pod_n)));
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
    };
    write(1);
    let source = IdentitySource::from_files(paths.clone(), pki.clock.clone()).unwrap();
    let client = Client::new(source.clone());

    let before = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        crate::common::field(&before, "pod_uid"),
        crate::common::pod(1).as_str()
    );
    let again = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        crate::common::field(&again, "thumbprint"),
        crate::common::field(&before, "thumbprint")
    );

    // A token bound to the new certificate must travel on a connection that
    // presented it, so the next request opens a new one.
    write(2);
    source.reload().unwrap();
    let after = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(
        crate::common::field(&after, "pod_uid"),
        crate::common::pod(2).as_str()
    );
    assert_ne!(
        crate::common::field(&after, "thumbprint"),
        crate::common::field(&before, "thumbprint")
    );
    server.stop().await;
}

#[tokio::test]
async fn a_connection_to_a_server_whose_certificate_has_expired_is_not_reused() {
    let pki = Pki::new();
    let server = TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;
    // The client's certificate outlives the server's.
    let mut long = crate::common::template("agent");
    long.not_after = NOW.plus(HOUR * 24);
    let client_cert = pki.ca.issue_unchecked(&long).unwrap();
    let client = Client::new(pki.source(&client_cert));

    assert_eq!(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap()
            .status(),
        200
    );
    pki.clock.advance(HOUR * 2);
    // Were the pooled connection reused, this would be answered.
    let error = send_get(&client, server.addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(error.nothing_was_sent(), "{error:?}");
    assert_eq!(server.calls(), 1);
    server.stop().await;
}

#[tokio::test]
async fn requests_with_a_body_reach_the_server_whole() {
    let pki = Pki::new();
    let server = TestServer::describing(server_tls(&pki.workload("backend", None), false)).await;
    let client = Client::new(pki.workload("agent", None));
    let response = client
        .send(
            &destination(server.addr, &spiffe("backend")),
            post("/p", b"twelve bytes"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(
        crate::common::field(&text(response).await, "body_len"),
        "12"
    );
    server.stop().await;
}

#[tokio::test]
async fn a_pooled_connection_whose_trust_bundle_is_replaced_is_retired_before_send() {
    let pki = Pki::new();
    let other_ca = DevCa::generate(&trust_domain()).unwrap();
    let combined_bundle = format!("{}{}", pki.ca.bundle_pem(), other_ca.bundle_pem());
    let server_identity = identity_trusting(&pki.issue(&spiffe("backend"), None), &combined_bundle);
    let server_source = IdentitySource::fixed(server_identity, pki.clock.clone());
    let server = TestServer::start(
        server_tls(&server_source, false),
        ServerLimits::default(),
        connection_id,
    )
    .await;

    let agent_cert = pki.issue(&spiffe("agent"), None);
    let dir = tempfile::tempdir().unwrap();
    let paths = tatarus_net::IdentityPaths {
        certificate_chain: dir.path().join("cert.pem"),
        private_key: dir.path().join("key.pem"),
        trust_bundle: dir.path().join("bundle.pem"),
    };
    crate::common::write_file(
        &paths.certificate_chain,
        agent_cert.cert_chain_pem().as_bytes(),
        0o644,
    );
    crate::common::write_file(
        &paths.private_key,
        agent_cert.private_key_pem().as_bytes(),
        0o600,
    );
    crate::common::write_file(&paths.trust_bundle, combined_bundle.as_bytes(), 0o644);

    let source = IdentitySource::from_files(paths.clone(), pki.clock.clone()).unwrap();
    let client = Client::new(source.clone());

    let first = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    let second = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(first, second, "pooled HTTP/2 connection should be reused");

    // Replacing only the trust bundle (keeping the client leaf cert and key identical)
    // rotates the trust generation and forces connection retirement before send.
    crate::common::write_file(&paths.trust_bundle, pki.ca.bundle_pem().as_bytes(), 0o644);
    source.reload().unwrap();
    let third = text(
        send_get(&client, server.addr, &spiffe("backend"))
            .await
            .unwrap(),
    )
    .await;
    assert_ne!(
        third, first,
        "pooled connection from prior trust bundle generation must be retired before send"
    );
    server.stop().await;
}

#[tokio::test]
async fn oversized_response_headers_are_refused_on_http1_and_http2() {
    let pki = Pki::new();
    let server_source = pki.workload("backend", None);
    let tls = server_tls(&server_source, false);
    let client = Client::new(pki.workload("agent", None));

    // 1. HTTP/2: 20 KiB header exceeds MAX_HTTP2_HEADER_LIST_BYTES (16 KiB)
    //    even though it is below HTTP/1.1's 32 KiB cap, pinning that HTTP/2 stays at 16 KiB.
    let h2_server = TestServer::start(
        tls.clone(),
        ServerLimits::default(),
        |req, _peer| async move {
            let mut response = json_response(StatusCode::OK, "ok");
            if req.uri().path() == "/huge" {
                let value = http::HeaderValue::from_str(&"a".repeat(20 * 1024)).unwrap();
                response.headers_mut().insert("x-huge", value);
            }
            response
        },
    )
    .await;

    let ok = client
        .send(
            &destination(h2_server.addr, &spiffe("backend")),
            get("/small"),
            PATIENCE,
        )
        .await
        .unwrap();
    assert_eq!(ok.status(), StatusCode::OK);

    let err = client
        .send(
            &destination(h2_server.addr, &spiffe("backend")),
            get("/huge"),
            PATIENCE,
        )
        .await
        .unwrap_err();
    assert!(
        matches!(err, ClientError::AfterSend(_)),
        "expected HTTP/2 response with 20 KiB header to fail, got {err:?}"
    );
    h2_server.stop().await;

    // 2. HTTP/1.1: 40 KiB response head exceeds MAX_RESPONSE_HEADER_BYTES (32 KiB).
    let mut h1_config = (*tls.rustls_config()).clone();
    h1_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(h1_config));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let h1_addr = listener.local_addr().unwrap();
    let h1_task = tokio::spawn(async move {
        let Ok((tcp, _)) = listener.accept().await else {
            return;
        };
        let Ok(mut stream) = acceptor.accept(tcp).await else {
            return;
        };
        let mut seen = Vec::new();
        let mut buf = [0_u8; 1024];
        while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut buf).await {
                Ok(0) | Err(_) => return,
                Ok(n) => seen.extend_from_slice(&buf[..n]),
            }
        }
        let huge_head = format!(
            "HTTP/1.1 200 OK\r\nX-Huge: {}\r\nContent-Length: 2\r\n\r\nok",
            "b".repeat(40 * 1024)
        );
        if stream.write_all(huge_head.as_bytes()).await.is_ok() {
            drop(stream.shutdown().await);
        }
    });

    let h1_err = send_get(&client, h1_addr, &spiffe("backend"))
        .await
        .unwrap_err();
    assert!(
        matches!(h1_err, ClientError::AfterSend(_)),
        "expected HTTP/1.1 response with 40 KiB header to fail, got {h1_err:?}"
    );
    h1_task.abort();
}
