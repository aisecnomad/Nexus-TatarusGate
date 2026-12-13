//! The backend behind its socket: the connector reaches it with the
//! credential, a process without the credential does not, and the operator's
//! retraction reverses a write.

#![cfg(test)]
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use tatarus_connector::uds::{BackendCredential, UdsBackend, serve_backend};
use tatarus_connector::{
    Annotation, BackendError, BackendPort, CommitEvidence, MemoryBackend, Record, RecordId,
};
use tatarus_core::{OperationId, Sha256Digest, SystemClock, UnixMillis};
use tatarus_net::{PeerCredPolicy, ServerLimits, SocketMode, UdsClient, UdsListener};
use tokio::sync::oneshot;

fn id(text: &str) -> RecordId {
    RecordId::parse(text).unwrap()
}

// Exercise the authenticated socket's wire contract directly. An external
// caller cannot construct the connector's opaque WriteContext.
async fn post(client: &UdsClient, body: serde_json::Value) -> (StatusCode, Bytes) {
    let request = Request::post("/records/inv-1/notes")
        .header("authorization", format!("Bearer {}", "c".repeat(48)))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))
        .unwrap();
    let response = client.send(request, Duration::from_secs(5)).await.unwrap();
    (
        response.status(),
        response.into_body().collect().await.unwrap().to_bytes(),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connector_reads_and_writes_through_the_socket_and_the_operator_reverses() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("backend.sock");
    let store = Arc::new(
        MemoryBackend::open_durable(
            &dir.path().join("store"),
            PeerCredPolicy::current_process().unwrap().uid,
            Some(vec![Record {
                id: id("inv-1"),
                body: "one".to_owned(),
                notes: Vec::new(),
            }]),
            Arc::new(SystemClock),
        )
        .unwrap(),
    );
    let credential = BackendCredential::parse(&"c".repeat(48)).unwrap();
    let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
    let policy = PeerCredPolicy::current_process().unwrap();
    let (stop, stopped) = oneshot::channel::<()>();
    let server = tokio::spawn(serve_backend(
        listener,
        policy,
        ServerLimits::default(),
        store.clone(),
        Arc::new(credential.clone()),
        async {
            stopped.await.ok();
        },
    ));

    let backend = UdsBackend::new(&socket, policy, credential).with_timeout(Duration::from_secs(5));
    let record = backend.read(&id("inv-1")).await.unwrap();
    assert_eq!(record.body, "one");
    assert_eq!(
        backend.read(&id("inv-2")).await,
        Err(BackendError::NotFound)
    );

    let client = UdsClient::new(&socket, policy);
    let mut write = serde_json::json!({"text":"paid", "key":"k-1"});
    assert_eq!(
        post(&client, write.clone()).await.0,
        StatusCode::BAD_REQUEST
    );
    assert!(store.journal().is_empty());

    let evidence = CommitEvidence {
        operation: OperationId::from_random([4; 16]),
        approval_h: Sha256Digest::from_bytes([3; 32]),
        request_digest: Sha256Digest::from_bytes([2; 32]),
        expected_preview: record.preview_digest().unwrap(),
        expires_at: UnixMillis(i64::MAX),
    };
    assert_eq!(
        backend.commit(&evidence.operation).await,
        Err(BackendError::NotFound)
    );
    write["evidence"] = serde_json::json!(evidence);
    let (status, bytes) = post(&client, write.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let first: Annotation = serde_json::from_slice(&bytes).unwrap();
    assert!(!first.replayed);
    let commit = backend.resolve(&evidence.operation).await.unwrap();
    assert_eq!(commit.evidence, evidence);
    assert_eq!(commit.note.id, first.note);
    let (status, bytes) = post(&client, write.clone()).await;
    assert_eq!(status, StatusCode::OK);
    let again: Annotation = serde_json::from_slice(&bytes).unwrap();
    assert!(again.replayed);
    assert_eq!(again.note, first.note);
    write["text"] = serde_json::json!("unpaid");
    assert_eq!(post(&client, write.clone()).await.0, StatusCode::CONFLICT);
    write["key"] = serde_json::json!("k-2");
    write["evidence"]["operation"] = serde_json::json!(OperationId::from_random([5; 16]));
    assert_eq!(post(&client, write.clone()).await.0, StatusCode::CONFLICT);
    write["evidence"]["approval_h"] = serde_json::json!(Sha256Digest::from_bytes([6; 32]));
    assert_eq!(
        post(&client, write).await.0,
        StatusCode::PRECONDITION_FAILED
    );
    assert_eq!(backend.read(&id("inv-1")).await.unwrap().notes.len(), 1);

    // A caller on the socket without the credential gets nothing.
    let wrong = BackendCredential::parse(&"d".repeat(48)).unwrap();
    let intruder = UdsBackend::new(&socket, policy, wrong);
    assert_eq!(
        intruder.read(&id("inv-1")).await,
        Err(BackendError::Refused)
    );

    assert_eq!(
        intruder.commit(&evidence.operation).await,
        Err(BackendError::Refused)
    );

    // The operator reverses the write at the backend; the read shows it.
    store.retract(&id("inv-1"), first.note).unwrap();
    assert!(backend.read(&id("inv-1")).await.unwrap().notes.is_empty());

    assert!(backend.commit(&evidence.operation).await.unwrap().retracted);
    stop.send(()).ok();
    server.await.unwrap().unwrap();

    // With the backend gone, nothing was sent.
    assert_eq!(
        backend.read(&id("inv-1")).await,
        Err(BackendError::Unavailable)
    );
}
