//! A completed resource write survives a backend process restart and an exact retry.

#![allow(clippy::unwrap_used)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::time::Duration;

use bytes::Bytes;
use http::{Request, StatusCode};
use http_body_util::{BodyExt, Full};
use tatarus_connector::uds::{BackendCredential, UdsBackend};
use tatarus_connector::{Annotation, BackendError, BackendPort, CommitEvidence, Record, RecordId};
use tatarus_core::{OperationId, Sha256Digest, UnixMillis};
use tatarus_net::{PeerCredPolicy, UdsClient};
use tokio::process::{Child, Command};
use tokio::time::{sleep, timeout};

const CREDENTIAL: &str = "cccccccccccccccccccccccccccccccccccccccccccccccc";
const DEADLINE: Duration = Duration::from_secs(10);

fn start(dir: &Path, seed: Option<&Path>) -> Child {
    let mut command = Command::new(env!("CARGO_BIN_EXE_tatarus-connector"));
    command
        .arg("backend")
        .arg("--socket")
        .arg(dir.join("backend.sock"))
        .arg("--credential")
        .arg(dir.join("credential"))
        .arg("--state-dir")
        .arg(dir.join("state"))
        .kill_on_drop(true);
    if let Some(seed) = seed {
        command.arg("--seed").arg(seed);
    }
    command.spawn().unwrap()
}

async fn read_when_ready(child: &mut Child, backend: &UdsBackend, id: &RecordId) -> Record {
    timeout(DEADLINE, async {
        loop {
            assert!(child.try_wait().unwrap().is_none(), "backend exited early");
            match backend.read(id).await {
                Err(BackendError::Unavailable) => sleep(Duration::from_millis(20)).await,
                result => return result.unwrap(),
            }
        }
    })
    .await
    .unwrap()
}

async fn annotate(client: &UdsClient, body: &[u8]) -> Annotation {
    let request = Request::post("/records/inv-1/notes")
        .header("authorization", format!("Bearer {CREDENTIAL}"))
        .header("content-type", "application/json")
        .body(Full::new(Bytes::copy_from_slice(body)))
        .unwrap();
    let response = client.send(request, DEADLINE).await.unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let bytes = timeout(DEADLINE, response.into_body().collect())
        .await
        .unwrap()
        .unwrap()
        .to_bytes();
    serde_json::from_slice(&bytes).unwrap()
}

#[tokio::test]
async fn an_acknowledged_annotation_survives_a_backend_process_restart_exactly_once() {
    let dir = tempfile::tempdir().unwrap();
    let seed = dir.path().join("seed.json");
    fs::write(&seed, br#"[{"id":"inv-1","body":"invoice","notes":[]}]"#).unwrap();
    fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(dir.path().join("credential"))
        .unwrap()
        .write_all(CREDENTIAL.as_bytes())
        .unwrap();

    let id = RecordId::parse("inv-1").unwrap();
    let peer = PeerCredPolicy::current_process().unwrap();
    let socket = dir.path().join("backend.sock");
    let backend = UdsBackend::new(&socket, peer, BackendCredential::parse(CREDENTIAL).unwrap());
    let client = UdsClient::new(socket, peer);
    let mut process = start(dir.path(), Some(&seed));
    let original = read_when_ready(&mut process, &backend, &id).await;
    assert!(original.notes.is_empty());
    let evidence = CommitEvidence {
        operation: OperationId::from_random([4; 16]),
        approval_h: Sha256Digest::from_bytes([3; 32]),
        request_digest: Sha256Digest::from_bytes([2; 32]),
        expected_preview: original.preview_digest().unwrap(),
        expires_at: UnixMillis(i64::MAX),
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "text": "paid", "key": "k-1", "evidence": evidence,
    }))
    .unwrap();
    let first = annotate(&client, &body).await;
    assert!(!first.replayed);
    process.kill().await.unwrap();

    // Reopen the same volume without a seed. Inspect the resource's own
    // state and commit journal before sending any new write to the process.
    let mut process = start(dir.path(), None);
    let restored = read_when_ready(&mut process, &backend, &id).await;
    let commit = backend.commit(&evidence.operation).await.unwrap();
    assert_eq!(commit.evidence, evidence);
    assert_eq!(commit.note.id, first.note);
    assert_eq!(
        restored.notes.as_slice(),
        std::slice::from_ref(&commit.note)
    );
    let replay = annotate(&client, &body).await;
    assert!(replay.replayed);
    assert_eq!(replay.note, first.note);
    assert_eq!(backend.read(&id).await.unwrap(), restored);
    assert_eq!(backend.commit(&evidence.operation).await.unwrap(), commit);
    process.kill().await.unwrap();
}
