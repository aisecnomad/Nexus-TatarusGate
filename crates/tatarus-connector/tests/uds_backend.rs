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

use tatarus_connector::uds::{BackendCredential, UdsBackend, serve_backend};
use tatarus_connector::{
    BackendError, BackendPort, IdempotencyKey, MemoryBackend, NoteText, Record, RecordId,
};
use tatarus_net::{PeerCredPolicy, ServerLimits, SocketMode, UdsListener};
use tokio::sync::oneshot;

fn id(text: &str) -> RecordId {
    RecordId::parse(text).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_connector_reads_and_writes_through_the_socket_and_the_operator_reverses() {
    let dir = tempfile::tempdir().unwrap();
    let socket = dir.path().join("backend.sock");
    let store = Arc::new(MemoryBackend::new());
    store
        .seed(Record {
            id: id("inv-1"),
            body: "one".to_owned(),
            notes: Vec::new(),
        })
        .unwrap_or_else(|e| panic!("{e}"));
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

    let key = IdempotencyKey::parse("k-1").unwrap();
    let first = backend
        .annotate(&id("inv-1"), NoteText::parse("paid").unwrap(), key.clone())
        .await
        .unwrap();
    assert!(!first.replayed);
    let again = backend
        .annotate(&id("inv-1"), NoteText::parse("paid").unwrap(), key.clone())
        .await
        .unwrap();
    assert!(again.replayed);
    assert_eq!(again.note, first.note);
    assert_eq!(
        backend
            .annotate(&id("inv-1"), NoteText::parse("unpaid").unwrap(), key)
            .await,
        Err(BackendError::Conflict)
    );
    assert_eq!(backend.read(&id("inv-1")).await.unwrap().notes.len(), 1);

    // A caller on the socket without the credential gets nothing.
    let wrong = BackendCredential::parse(&"d".repeat(48)).unwrap();
    let intruder = UdsBackend::new(&socket, policy, wrong);
    assert_eq!(
        intruder.read(&id("inv-1")).await,
        Err(BackendError::Refused)
    );

    // The operator reverses the write at the backend; the read shows it.
    store.retract(&id("inv-1"), first.note).unwrap();
    assert!(backend.read(&id("inv-1")).await.unwrap().notes.is_empty());

    stop.send(()).ok();
    server.await.unwrap().unwrap();

    // With the backend gone, nothing was sent.
    assert_eq!(
        backend.read(&id("inv-1")).await,
        Err(BackendError::Unavailable)
    );
}
