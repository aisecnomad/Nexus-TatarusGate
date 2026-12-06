//! SPIFFE Workload API bootstrap and the native credential lifecycle.

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use tatarus_core::{Clock, SpiffeId, SystemClock, TrustDomain};
use tatarus_net::workload::WorkloadApiError;
use tatarus_net::{
    ExpectedServer, HandshakeError, IdentitySource, ServerTlsPolicy, client_config, server_config,
};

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
