//! SPIFFE Workload API bootstrap and the native credential lifecycle.

use std::io::Write;
use std::net::{Ipv4Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::Empty;
use hyper::client::conn::http2;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tatarus_core::{Clock, SpiffeId, SystemClock, TrustDomain};
use tatarus_net::workload::{WorkloadApi, WorkloadApiError};
use tatarus_net::{
    ClientTls, ExpectedServer, HandshakeError, IdentitySource, PeerCredPolicy, PeerIdentity,
    ServerLimits, ServerTlsPolicy, client_config, empty_response, serve, server_config,
};
use tokio::net::{TcpListener, TcpStream, UnixListener};
use tokio::sync::oneshot;

const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

#[tokio::test]
async fn workload_source_requires_the_unix_socket_to_bootstrap() {
    let directory = tempfile::tempdir().unwrap();
    let expected = SpiffeId::parse("spiffe://spire-rehearsal.test/workload/server").unwrap();
    let result = IdentitySource::from_workload_api(
        directory.path().join("missing.sock"),
        expected,
        Arc::new(SystemClock),
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(result, Err(WorkloadApiError::Unavailable)));
}

#[tokio::test]
#[ignore = "requires a disposable SPIRE agent with two registrations and an operator to withdraw one"]
async fn live_spire_socket_rotates_and_withdraws_the_selected_credential() {
    let path = PathBuf::from(std::env::var_os("TATARUS_SPIRE_SOCKET").unwrap());
    let server_id = SpiffeId::parse("spiffe://spire-rehearsal.test/workload/server").unwrap();
    let client_id = SpiffeId::parse("spiffe://spire-rehearsal.test/workload/client").unwrap();
    let clock = Arc::new(SystemClock);
    let source = IdentitySource::from_workload_api(
        path.clone(),
        server_id.clone(),
        clock.clone(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let client = IdentitySource::from_workload_api(
        path,
        client_id.clone(),
        clock.clone(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(source.current().spiffe_id(), &server_id);
    assert_eq!(client.current().spiffe_id(), &client_id);

    let server = server_config(
        source.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: [TrustDomain::parse("spire-rehearsal.test").unwrap()].into(),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let client_tls = client_config(client, ExpectedServer::Exact(server_id.clone())).unwrap();
    let mut updates = source.subscribe();
    let original = *updates.borrow().certificate_thumbprint();
    let (caller, listener) = tokio::io::duplex(16 * 1024);
    let (accepted, connected) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(server.accept(listener), client_tls.connect(caller))
    })
    .await
    .unwrap();
    assert_eq!(accepted.unwrap().1.spiffe_id(), &client_id);
    assert_eq!(connected.unwrap().1.spiffe_id(), &server_id);

    tokio::time::timeout(Duration::from_secs(45), async {
        while *updates.borrow().certificate_thumbprint() == original {
            updates.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    assert_eq!(source.current().spiffe_id(), &server_id);
    let rotated = *source.current().certificate_thumbprint();
    let (caller, listener) = tokio::io::duplex(16 * 1024);
    let (accepted, connected) = tokio::time::timeout(Duration::from_secs(3), async {
        tokio::join!(server.accept(listener), client_tls.connect(caller))
    })
    .await
    .unwrap();
    assert_eq!(accepted.unwrap().1.spiffe_id(), &client_id);
    assert_eq!(connected.unwrap().1.certificate_thumbprint(), &rotated);
    // The disposable SPIRE harness removes this registration after seeing the marker.
    #[allow(clippy::print_stdout)]
    {
        println!("SPIRE_ROTATION_VERIFIED");
    }

    tokio::time::timeout(Duration::from_secs(12), async {
        loop {
            let (_caller, listener) = tokio::io::duplex(16 * 1024);
            let handshake =
                tokio::time::timeout(Duration::from_millis(100), server.accept(listener)).await;
            if matches!(handshake, Ok(Err(HandshakeError::OwnIdentityExpired))) {
                return;
            }
        }
    })
    .await
    .unwrap();
    // The certificate had time left. This refusal came from the Workload API update.
    assert!(source.current().not_after() > clock.now());
}

async fn open_request_stream(
    tls: &ClientTls,
    address: SocketAddr,
) -> Result<(http2::SendRequest<Empty<Bytes>>, PeerIdentity), Box<dyn std::error::Error>> {
    let tcp = tokio::time::timeout(PROBE_TIMEOUT, TcpStream::connect(address)).await??;
    let (stream, peer) = tokio::time::timeout(PROBE_TIMEOUT, tls.connect(tcp)).await??;
    let (sender, connection) = http2::handshake(TokioExecutor::new(), TokioIo::new(stream)).await?;
    tokio::spawn(connection);
    Ok((sender, peer))
}

fn probe() -> Request<Empty<Bytes>> {
    let mut request = Request::new(Empty::new());
    *request.uri_mut() = http::Uri::from_static("https://spire-rehearsal.test/health");
    request
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires a disposable SPIRE agent that the harness can pause and resume"]
async fn live_spire_outage_stops_serving_at_expiry_and_recovers_after_renewal() {
    let socket = PathBuf::from(std::env::var_os("TATARUS_SPIRE_SOCKET").unwrap());
    let server_id =
        SpiffeId::parse("spiffe://spire-rehearsal.test/workload/outage-server").unwrap();
    let client_id =
        SpiffeId::parse("spiffe://spire-rehearsal.test/workload/outage-client").unwrap();
    let clock = Arc::new(SystemClock);
    let source = IdentitySource::from_workload_api(
        socket.clone(),
        server_id.clone(),
        clock.clone(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let client = IdentitySource::from_workload_api(
        socket,
        client_id.clone(),
        clock.clone(),
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    let server_tls = server_config(
        source.clone(),
        ServerTlsPolicy {
            allowed_trust_domains: [TrustDomain::parse("spire-rehearsal.test").unwrap()].into(),
            require_pod_uid: false,
        },
    )
    .unwrap();
    let caller = client_config(client, ExpectedServer::Exact(server_id)).unwrap();
    let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
    let address = tcp.local_addr().unwrap();
    let (shutdown, stopped) = oneshot::channel();
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let listener = tokio::spawn(serve(
        tcp,
        server_tls,
        ServerLimits {
            idle_timeout: Duration::from_secs(90),
            ..ServerLimits::default()
        },
        move |_, peer| {
            assert_eq!(peer.spiffe_id(), &client_id);
            count.fetch_add(1, Ordering::Relaxed);
            async { empty_response(StatusCode::NO_CONTENT) }
        },
        async { stopped.await.unwrap_or_default() },
    ));
    let (mut stream, _) = open_request_stream(&caller, address).await.unwrap();
    let reply = tokio::time::timeout(PROBE_TIMEOUT, stream.send_request(probe()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(reply.status(), StatusCode::NO_CONTENT);

    writeln!(std::io::stdout().lock(), "SPIRE_OUTAGE_READY").unwrap();
    let mut paused = String::new();
    std::io::stdin().read_line(&mut paused).unwrap();
    assert_eq!(paused, "\n");
    let held = source.current();
    let original = *held.certificate_thumbprint();
    let deadline = held.not_after();
    assert!(deadline > clock.now());
    let before_expiry = tokio::time::timeout(PROBE_TIMEOUT, stream.send_request(probe()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(before_expiry.status(), StatusCode::NO_CONTENT);

    tokio::time::timeout(Duration::from_secs(55), async {
        while clock.now() < deadline {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    assert_eq!(source.current().certificate_thumbprint(), &original);
    let expired = tokio::time::timeout(PROBE_TIMEOUT, stream.send_request(probe()))
        .await
        .unwrap();
    if let Ok(refusal) = expired {
        assert_eq!(refusal.status(), StatusCode::SERVICE_UNAVAILABLE);
    }
    let fresh_handshake = tokio::time::timeout(PROBE_TIMEOUT, async {
        caller
            .connect(TcpStream::connect(address).await.unwrap())
            .await
    })
    .await
    .unwrap();
    assert!(
        fresh_handshake.is_err(),
        "an expired serving SVID must end new handshakes"
    );
    assert_eq!(calls.load(Ordering::Relaxed), 2);
    writeln!(std::io::stdout().lock(), "SPIRE_EXPIRY_REFUSED").unwrap();

    let mut updates = source.subscribe();
    let renewed = tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            let identity = source.current();
            if identity.certificate_thumbprint() != &original && identity.not_after() > clock.now()
            {
                break *identity.certificate_thumbprint();
            }
            updates.changed().await.unwrap();
        }
    })
    .await
    .unwrap();
    let (mut stream, peer) = open_request_stream(&caller, address).await.unwrap();
    assert_eq!(peer.certificate_thumbprint(), &renewed);
    let resumed = tokio::time::timeout(PROBE_TIMEOUT, stream.send_request(probe()))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(resumed.status(), StatusCode::NO_CONTENT);
    assert_eq!(calls.load(Ordering::Relaxed), 3);
    shutdown.send(()).unwrap();
    tokio::time::timeout(PROBE_TIMEOUT, listener)
        .await
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn workload_api_peer_policy_refuses_unexpected_socket_owner_before_handshake() {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncReadExt;

    let dir = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(dir.path()).unwrap().uid();
    let sock_path = dir.path().join("spire-agent.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();

    let (tx_bytes, rx_bytes) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.unwrap_or(0);
        tx_bytes.send(n).unwrap();
    });

    let err = match WorkloadApi::connect_with_peer_policy(
        &sock_path,
        PeerCredPolicy {
            uid: uid.wrapping_add(1),
            gid: None,
        },
    )
    .await
    {
        Ok(_) => panic!("expected PeerCredentials rejection"),
        Err(err) => err,
    };
    assert!(matches!(err, WorkloadApiError::PeerCredentials));

    let received = tokio::time::timeout(PROBE_TIMEOUT, rx_bytes)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        received, 0,
        "client must not send an HTTP/2 preface after PeerCredPolicy rejection"
    );
    server.await.unwrap();
}

#[tokio::test]
async fn peer_cred_policy_current_process_matches_own_uid_and_rejects_other_uid() {
    use std::os::unix::fs::MetadataExt;

    let dir = tempfile::tempdir().unwrap();
    let expected_uid = std::fs::metadata(dir.path()).unwrap().uid();
    let policy = PeerCredPolicy::current_process().unwrap();
    assert_eq!(policy.uid, expected_uid);
    assert_eq!(policy.gid, None);
    let own_peer = tatarus_net::UdsPeer {
        uid: expected_uid,
        gid: 0,
        pid: None,
    };
    let other_peer = tatarus_net::UdsPeer {
        uid: expected_uid.wrapping_add(1),
        gid: 0,
        pid: None,
    };
    assert!(
        policy.permits(&own_peer),
        "PeerCredPolicy::current_process must permit own UID"
    );
    assert!(
        !policy.permits(&other_peer),
        "PeerCredPolicy::current_process must reject other UID"
    );

    // Connecting with default `WorkloadApi::connect` enforces `PeerCredPolicy::current_process()`
    // before HTTP/2 handshake; connecting to a same-UID listener proceeds past peer-cred verification.
    let sock_path = dir.path().join("same-uid.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let server = tokio::spawn(async move {
        let (_conn, _) = listener.accept().await.unwrap();
        // Close immediately so HTTP/2 fails after peer-cred check passes.
    });
    let result = WorkloadApi::connect(&sock_path).await;
    assert!(
        !matches!(result, Err(WorkloadApiError::PeerCredentials)),
        "same-UID peer must pass default PeerCredPolicy::current_process check"
    );
    server.await.unwrap();
}

/// `IdentitySource::from_workload_api_with_peer_policy` applies the policy it
/// is given, and the current process's when given none. Neither path skips
/// the check, and a refused agent is sent no byte of the HTTP/2 preface.
#[tokio::test]
async fn the_identity_source_checks_the_agent_under_the_named_or_the_default_peer_policy() {
    use std::os::unix::fs::MetadataExt;
    use tokio::io::AsyncReadExt;

    let dir = tempfile::tempdir().unwrap();
    let uid = std::fs::metadata(dir.path()).unwrap().uid();
    let expected = SpiffeId::parse("spiffe://spire-rehearsal.test/workload/server").unwrap();

    // A policy naming another user: refused before anything is written.
    let sock_path = dir.path().join("other-uid.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let (tx_bytes, rx_bytes) = oneshot::channel();
    let server = tokio::spawn(async move {
        let (mut conn, _) = listener.accept().await.unwrap();
        let mut buf = [0u8; 64];
        let n = conn.read(&mut buf).await.unwrap_or(0);
        tx_bytes.send(n).unwrap();
    });
    let refused = IdentitySource::from_workload_api_with_peer_policy(
        sock_path,
        expected.clone(),
        Arc::new(SystemClock),
        PROBE_TIMEOUT,
        Some(PeerCredPolicy {
            uid: uid.wrapping_add(1),
            gid: None,
        }),
    )
    .await;
    assert!(matches!(
        refused.err(),
        Some(WorkloadApiError::PeerCredentials)
    ));
    let received = tokio::time::timeout(PROBE_TIMEOUT, rx_bytes)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(received, 0, "a refused agent must be sent nothing");
    server.await.unwrap();

    // No policy named: the current process's user is checked, which a
    // listener in this process satisfies, so what fails is the fake agent
    // and not the peer check.
    let sock_path = dir.path().join("own-uid.sock");
    let listener = UnixListener::bind(&sock_path).unwrap();
    let server = tokio::spawn(async move {
        let (_conn, _) = listener.accept().await.unwrap();
        // Closed at once, so the stream fails after the peer check passed.
    });
    let unchecked_by_name = IdentitySource::from_workload_api_with_peer_policy(
        sock_path,
        expected,
        Arc::new(SystemClock),
        PROBE_TIMEOUT,
        None,
    )
    .await;
    assert!(
        matches!(
            unchecked_by_name.err(),
            Some(WorkloadApiError::Unavailable | WorkloadApiError::Deadline)
        ),
        "the default policy must pass the process's own user"
    );
    server.await.unwrap();
}
