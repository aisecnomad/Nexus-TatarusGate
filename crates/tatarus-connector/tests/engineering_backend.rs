//! Positive RC-1 rehearsal. Only the connector client and transient test
//! identities run here. A separate, network-disabled container owns the store.

#![allow(clippy::unwrap_used, clippy::indexing_slicing)]

mod common;

use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::sync::Arc;
use std::time::Duration;

use common::{World, body_json, get_record, mcp};
use http::StatusCode;
use tatarus_connector::Connector;
use tatarus_connector::uds::{BackendCredential, UdsBackend};
use tatarus_crypto::sha256;
use tatarus_net::PeerCredPolicy;
use zeroize::Zeroizing;

const SOCKET: &str = "/socket/private/records.sock";

#[tokio::test]
#[ignore = "runs as the connector UID in tools/ci/engineering_backend.py"]
async fn approved_read_over_private_socket() {
    assert_eq!(PeerCredPolicy::current_process().unwrap().uid, 65532);
    let raw = Zeroizing::new(fs::read_to_string("/auth/private/value").unwrap());
    let credential = BackendCredential::parse(&raw).unwrap();
    let expected = std::env::var("TATARUS_RECORD_SHA256").unwrap();

    let world = World::new();
    let mut service = world.token_service();
    let gateway = world.gateway_peer().await;
    let agent = world.agent_peer().await;
    let body = get_record(1, "inv-2026-001");
    let token = world.bound(&mut service, &gateway, &agent, &body, None);

    // Wait only for startup, never retry the dispatch.
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            if let Ok(socket) = fs::symlink_metadata(SOCKET)
                && socket.file_type().is_socket()
                && socket.uid() == 65531
                && socket.gid() == 65530
                && socket.mode() & 0o777 == 0o660
            {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .unwrap();
    let peer = PeerCredPolicy {
        uid: 65531,
        gid: Some(65530),
    };
    let backend = Arc::new(UdsBackend::new(SOCKET, peer, credential));
    let connector =
        Connector::new(world.authorizer(&service), backend, world.clock.clone()).unwrap();
    let response = connector
        .handle(mcp(&body, Some(&token.compact_jws)), &gateway)
        .await;
    assert_eq!(response.status(), StatusCode::OK);
    let reply = body_json(response).await;
    assert_eq!(reply["id"], 1);
    assert_eq!(reply["result"]["isError"], false);
    let record = &reply["result"]["structuredContent"];
    assert_eq!(record["id"], "inv-2026-001");
    let returned = record["body"].as_str().unwrap();
    assert_eq!(sha256(returned.as_bytes()).to_hex(), expected);
}
