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
    write_file(&paths.private_key, issued.private_key_pem().as_bytes(), 0o600);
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
        unavailable, 0,
        "{unavailable} of {} refusals of an expired peer said 503 and not 401",
        unauthorized + unavailable
    );
    server.stop().await;
}
