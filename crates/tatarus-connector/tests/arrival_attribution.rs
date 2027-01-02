//! Positive and adversarial security tests for independent backend arrival
//! attribution (`QL-15`).

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::fs;
use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::process::Command;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{AUTHORIZATION, CONTENT_TYPE, HeaderName};
use http::{HeaderValue, Method, Request, StatusCode};
use http_body_util::Full;
use tatarus_canon::canonical_bytes_of;
use tatarus_connector::uds::{
    ARRIVAL_ATTRIBUTION_HEADER, BackendCredential, BackendServerOptions, UdsBackend,
    serve_backend_with_options,
};
use tatarus_connector::{
    ARRIVAL_LOG_FILE, ArrivalAttribution, ArrivalKind, BackendError, BackendPort, CommitEvidence,
    DEFAULT_MAX_ARRIVAL_BYTES, IdempotencyKey, MemoryBackend, NoteText, Record, RecordId,
    verify_arrival_log,
};
use tatarus_core::{
    OperationId, PodUid, ResourceUri, Sha256Digest, SpiffeId, SystemClock, Txn, UnixMillis,
};
use tatarus_crypto::b64url_encode;
use tatarus_net::{PeerCredPolicy, ServerLimits, SocketMode, UdsClient, UdsListener};
use tokio::sync::oneshot;

fn sample_record() -> Record {
    Record {
        id: RecordId::parse("inv-101").unwrap(),
        body: "invoice payload".to_owned(),
        notes: Vec::new(),
    }
}

fn sample_attribution(op_byte: u8, req_byte: u8, pod: &str) -> ArrivalAttribution {
    ArrivalAttribution {
        operation: OperationId::from_random([op_byte; 16]),
        txn: Txn::from_random([0xaa; 16]),
        request_digest: Sha256Digest::from_bytes([req_byte; 32]),
        audience: ResourceUri::parse("https://records.tatarus.example/mcp").unwrap(),
        gateway: SpiffeId::parse("spiffe://tatarus.example/ns/gateway/sa/envoy-client").unwrap(),
        gateway_pod: Some(PodUid::parse(pod).unwrap()),
        gateway_thumbprint: Sha256Digest::from_bytes([0xbb; 32]),
    }
}

fn encode_header(attr: &ArrivalAttribution) -> HeaderValue {
    let bytes = canonical_bytes_of(attr).unwrap();
    HeaderValue::from_str(&b64url_encode(&bytes)).unwrap()
}

fn credential() -> BackendCredential {
    BackendCredential::parse(&"k".repeat(48)).unwrap()
}

#[tokio::test]
async fn attributed_read_and_write_persist_hash_chained_arrivals_across_restart() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("store");
    let socket_path = dir.path().join("backend.sock");
    let owner = PeerCredPolicy::current_process().unwrap().uid;
    let cred = credential();

    let store = Arc::new(
        MemoryBackend::open_durable(
            &state_dir,
            owner,
            Some(vec![sample_record()]),
            Arc::new(SystemClock),
        )
        .unwrap(),
    );
    let listener = UdsListener::bind(&socket_path, SocketMode::OwnerOnly).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_backend_with_options(
        listener,
        PeerCredPolicy::current_process().unwrap(),
        ServerLimits::default(),
        store.clone(),
        Arc::new(cred.clone()),
        BackendServerOptions {
            require_attribution: true,
        },
        async {
            drop(stop_rx.await);
        },
    ));

    let client = UdsBackend::new(
        &socket_path,
        PeerCredPolicy::current_process().unwrap(),
        cred,
    );
    let rec_id = RecordId::parse("inv-101").unwrap();
    let read_attr = sample_attribution(1, 0x11, "pod-gw-01");
    let record = client.read_attributed(&rec_id, &read_attr).await.unwrap();
    assert_eq!(record.id, rec_id);

    // Annotate via raw UDS client so we can supply CommitEvidence directly
    // (WriteContext::new is crate-private) while proving cross-check passes.
    let write_attr = sample_attribution(2, 0x22, "pod-gw-02");
    let raw_client = UdsClient::new(&socket_path, PeerCredPolicy::current_process().unwrap());
    let write_body = serde_json::json!({
        "evidence": CommitEvidence {
            operation: write_attr.operation.clone(),
            approval_h: Sha256Digest::from_bytes([0x33; 32]),
            expected_preview: record.preview_digest().unwrap(),
            request_digest: write_attr.request_digest,
            expires_at: UnixMillis(i64::MAX),
        },
        "text": NoteText::parse("approved review note").unwrap(),
        "key": IdempotencyKey::parse("key-1").unwrap(),
    });
    let write_req = Request::builder()
        .method(Method::POST)
        .uri("/records/inv-101/notes")
        .header(AUTHORIZATION, format!("Bearer {}", "k".repeat(48)))
        .header(CONTENT_TYPE, "application/json")
        .header(
            HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
            encode_header(&write_attr),
        )
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&write_body).unwrap(),
        )))
        .unwrap();
    let write_resp = raw_client
        .send(write_req, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(write_resp.status(), StatusCode::OK);

    // Stop server and release directory lock before reopening and CLI export.
    stop_tx.send(()).ok();
    server.await.unwrap().unwrap();
    drop(store);

    // Verify private permissions (0600) and single hard link on arrivals.v1.jsonl.
    let log_path = state_dir.join(ARRIVAL_LOG_FILE);
    let meta = fs::symlink_metadata(&log_path).unwrap();
    assert_eq!(meta.mode() & 0o777, 0o600);
    assert_eq!(meta.nlink(), 1);
    assert_eq!(meta.uid(), owner);

    // Verify offline hash chain and both read + annotation attribution fields.
    let entries = verify_arrival_log(&state_dir, owner, DEFAULT_MAX_ARRIVAL_BYTES).unwrap();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].record.seq, 1);
    assert_eq!(entries[0].record.kind, ArrivalKind::Read);
    assert_eq!(entries[0].record.attribution, read_attr);
    assert!(entries[0].record.arrived_at_ns() > 0);
    assert_eq!(entries[1].record.seq, 2);
    assert_eq!(entries[1].record.kind, ArrivalKind::Annotation);
    assert_eq!(entries[1].record.attribution, write_attr);
    assert_eq!(entries[1].prev_sha256, entries[0].entry_sha256);
    assert!(entries[1].record.arrived_at_ns() >= entries[0].record.arrived_at_ns());

    // Verify records.v1 keeps its exact existing top-level keys (zero regression for claim_journal.py).
    let raw_snapshot = fs::read(state_dir.join("records.v1")).unwrap();
    let snapshot_json: serde_json::Value = serde_json::from_slice(&raw_snapshot[32..]).unwrap();
    let mut keys: Vec<&str> = snapshot_json
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, vec!["journal", "next_note", "records"]);

    // Reopen durable backend and verify sequence continues monotonically across restart.
    let reopened =
        MemoryBackend::open_durable(&state_dir, owner, None, Arc::new(SystemClock)).unwrap();
    assert_eq!(reopened.arrivals().unwrap(), entries);
    let read_attr_2 = sample_attribution(3, 0x33, "pod-gw-01");
    reopened
        .read_attributed(&rec_id, &read_attr_2)
        .await
        .unwrap();
    let history = reopened.arrivals().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(history[2].record.seq, 3);
    assert_eq!(history[2].prev_sha256, entries[1].entry_sha256);
    drop(reopened);

    // Verify `tatarus-connector export-arrivals` CLI works for both full export and --verify-only.
    let bin = env!("CARGO_BIN_EXE_tatarus-connector");
    let summary_out = Command::new(bin)
        .args([
            "export-arrivals",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--verify-only",
        ])
        .output()
        .unwrap();
    assert!(
        summary_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&summary_out.stderr)
    );
    let summary: serde_json::Value = serde_json::from_slice(&summary_out.stdout).unwrap();
    assert_eq!(summary["total"], 3);
    assert_eq!(summary["reads"], 2);
    assert_eq!(summary["annotations"], 1);
}

#[tokio::test]
async fn adversarial_attribution_smuggling_mismatch_and_missing_fail_closed() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("store");
    let socket_path = dir.path().join("backend.sock");
    let owner = PeerCredPolicy::current_process().unwrap().uid;
    let cred = credential();

    let store = Arc::new(
        MemoryBackend::open_durable(
            &state_dir,
            owner,
            Some(vec![sample_record()]),
            Arc::new(SystemClock),
        )
        .unwrap(),
    );
    let listener = UdsListener::bind(&socket_path, SocketMode::OwnerOnly).unwrap();
    let (stop_tx, stop_rx) = oneshot::channel();
    let server = tokio::spawn(serve_backend_with_options(
        listener,
        PeerCredPolicy::current_process().unwrap(),
        ServerLimits::default(),
        store.clone(),
        Arc::new(cred),
        BackendServerOptions {
            require_attribution: true,
        },
        async {
            drop(stop_rx.await);
        },
    ));

    let raw_client = UdsClient::new(&socket_path, PeerCredPolicy::current_process().unwrap());
    let bearer = format!("Bearer {}", "k".repeat(48));
    let attr = sample_attribution(9, 0x99, "pod-gw-adv");

    // 1. Missing attribution under require_attribution=true -> 400.
    let missing_req = Request::builder()
        .method(Method::GET)
        .uri("/records/inv-101")
        .header(AUTHORIZATION, &bearer)
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        raw_client
            .send(missing_req, Duration::from_secs(5))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 2. Duplicate x-tatarus-arrival-attribution header -> 400.
    let dup_req = Request::builder()
        .method(Method::GET)
        .uri("/records/inv-101")
        .header(AUTHORIZATION, &bearer)
        .header(
            HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
            encode_header(&attr),
        )
        .header(
            HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
            encode_header(&attr),
        )
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        raw_client
            .send(dup_req, Duration::from_secs(5))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 3. Non-canonical JSON (pretty-printed whitespace) -> 400.
    let pretty_json = serde_json::to_vec_pretty(&attr).unwrap();
    let non_canon_req = Request::builder()
        .method(Method::GET)
        .uri("/records/inv-101")
        .header(AUTHORIZATION, &bearer)
        .header(
            HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
            b64url_encode(&pretty_json),
        )
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        raw_client
            .send(non_canon_req, Duration::from_secs(5))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 4. Write with attribution.operation != CommitEvidence.operation -> 400 and zero mutation.
    let mismatched_op = OperationId::from_random([0xfe; 16]);
    let write_body = serde_json::json!({
        "evidence": CommitEvidence {
            operation: mismatched_op,
            approval_h: Sha256Digest::from_bytes([0x44; 32]),
            expected_preview: sample_record().preview_digest().unwrap(),
            request_digest: attr.request_digest,
            expires_at: UnixMillis(i64::MAX),
        },
        "text": NoteText::parse("should not commit").unwrap(),
        "key": IdempotencyKey::parse("key-bad").unwrap(),
    });
    let mismatch_req = Request::builder()
        .method(Method::POST)
        .uri("/records/inv-101/notes")
        .header(AUTHORIZATION, &bearer)
        .header(CONTENT_TYPE, "application/json")
        .header(
            HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
            encode_header(&attr),
        )
        .body(Full::new(Bytes::from(
            serde_json::to_vec(&write_body).unwrap(),
        )))
        .unwrap();
    assert_eq!(
        raw_client
            .send(mismatch_req, Duration::from_secs(5))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );

    // 5. Wrong bearer credential -> 401 and zero arrivals.
    let unauth_req = Request::builder()
        .method(Method::GET)
        .uri("/records/inv-101")
        .header(AUTHORIZATION, format!("Bearer {}", "x".repeat(48)))
        .header(
            HeaderName::from_static(ARRIVAL_ATTRIBUTION_HEADER),
            encode_header(&attr),
        )
        .body(Full::new(Bytes::new()))
        .unwrap();
    assert_eq!(
        raw_client
            .send(unauth_req, Duration::from_secs(5))
            .await
            .unwrap()
            .status(),
        StatusCode::UNAUTHORIZED
    );

    assert!(store.arrivals().unwrap().is_empty());
    assert!(store.journal().is_empty());

    stop_tx.send(()).ok();
    server.await.unwrap().unwrap();
}

#[tokio::test]
async fn live_inspection_requires_the_complete_recorded_history() {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("store");
    let record = sample_record();
    let id = record.id.clone();
    let backend = MemoryBackend::open_durable(
        &state,
        PeerCredPolicy::current_process().unwrap().uid,
        Some(vec![record]),
        Arc::new(SystemClock),
    )
    .unwrap();
    assert!(backend.arrivals().unwrap().is_empty());
    let log = state.join(ARRIVAL_LOG_FILE);
    for op in [1, 2] {
        backend
            .read_attributed(&id, &sample_attribution(op, 0x55, "pod-gw-01"))
            .await
            .unwrap();
    }
    let entries = backend.arrivals().unwrap();
    assert_eq!(entries.len(), 2);
    let original = fs::read(&log).unwrap();
    fs::write(&log, b"corrupt\n").unwrap();
    assert!(backend.arrivals().is_err());
    let mut prefix = canonical_bytes_of(&entries[0]).unwrap();
    prefix.push(b'\n');
    fs::write(&log, &prefix).unwrap();
    assert!(backend.arrivals().is_err());
    // A valid two-row chain of the right length still needs the live head.
    let mut other = entries[1].record.clone();
    other.attribution = sample_attribution(3, 0x55, "pod-gw-01");
    let row = tatarus_connector::ChainedArrival::chain(other, entries[0].entry_sha256).unwrap();
    prefix.extend(canonical_bytes_of(&row).unwrap());
    prefix.push(b'\n');
    fs::write(&log, prefix).unwrap();
    assert!(backend.arrivals().is_err());
    fs::remove_file(&log).unwrap();
    assert!(backend.arrivals().is_err());
    // Even a byte-for-byte replacement leaves the writer on the old inode.
    fs::write(&log, &original).unwrap();
    fs::set_permissions(&log, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(backend.arrivals().is_err());
    assert_eq!(
        backend
            .read_attributed(&id, &sample_attribution(4, 0x55, "pod-gw-01"))
            .await,
        Err(BackendError::Unavailable)
    );
    assert_eq!(fs::read(&log).unwrap(), original);
}

#[tokio::test]
async fn replacing_a_private_directory_cannot_redirect_the_first_arrival() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("store");
    let held = dir.path().join("held");
    let owner = PeerCredPolicy::current_process().unwrap().uid;
    let backend = MemoryBackend::open_durable(
        &path,
        owner,
        Some(vec![sample_record()]),
        Arc::new(SystemClock),
    )
    .unwrap();
    fs::rename(&path, &held).unwrap();
    fs::create_dir(&path).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
    assert!(backend.arrivals().is_err());
    assert_eq!(
        backend
            .read_attributed(
                &RecordId::parse("inv-101").unwrap(),
                &sample_attribution(1, 0x55, "pod-gw-01"),
            )
            .await,
        Err(BackendError::Unavailable)
    );
    assert!(!path.join(ARRIVAL_LOG_FILE).exists());
    assert!(!held.join(ARRIVAL_LOG_FILE).exists());
    drop(backend);
    let alias = dir.path().join("alias");
    std::os::unix::fs::symlink(&held, &alias).unwrap();
    assert!(verify_arrival_log(&alias.join("."), owner, DEFAULT_MAX_ARRIVAL_BYTES).is_err());
    assert!(
        MemoryBackend::open_durable(&alias.join("."), owner, None, Arc::new(SystemClock)).is_err()
    );
}

#[tokio::test]
async fn tampered_symlinked_or_world_readable_arrival_log_fails_closed() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("store");
    let owner = PeerCredPolicy::current_process().unwrap().uid;
    let rec_id = RecordId::parse("inv-101").unwrap();

    let backend = MemoryBackend::open_durable(
        &state_dir,
        owner,
        Some(vec![sample_record()]),
        Arc::new(SystemClock),
    )
    .unwrap();
    backend
        .read_attributed(&rec_id, &sample_attribution(5, 0x55, "pod-gw-01"))
        .await
        .unwrap();
    drop(backend);

    let log_path = state_dir.join(ARRIVAL_LOG_FILE);
    let original = fs::read(&log_path).unwrap();

    // 1. Loose file mode (0644) must fail closed.
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(verify_arrival_log(&state_dir, owner, DEFAULT_MAX_ARRIVAL_BYTES).is_err());
    assert!(MemoryBackend::open_durable(&state_dir, owner, None, Arc::new(SystemClock)).is_err());
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600)).unwrap();

    // 2. Single-byte tamper in persisted entry must fail hash-chain check.
    let mut tampered = original.clone();
    let pos = tampered
        .windows(9)
        .position(|w| w == b"pod-gw-01")
        .expect("pod uid present");
    tampered[pos + 8] = b'2';
    fs::write(&log_path, &tampered).unwrap();
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(verify_arrival_log(&state_dir, owner, DEFAULT_MAX_ARRIVAL_BYTES).is_err());
    assert!(MemoryBackend::open_durable(&state_dir, owner, None, Arc::new(SystemClock)).is_err());

    // 3. Truncated trailing bytes must fail closed.
    let mut truncated = original.clone();
    truncated.extend_from_slice(b"{\"partial\":true");
    fs::write(&log_path, &truncated).unwrap();
    assert!(verify_arrival_log(&state_dir, owner, DEFAULT_MAX_ARRIVAL_BYTES).is_err());

    // 4. Symlink substitution must fail closed.
    let target = dir.path().join("decoy.jsonl");
    fs::write(&target, &original).unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
    fs::remove_file(&log_path).unwrap();
    std::os::unix::fs::symlink(&target, &log_path).unwrap();
    assert!(verify_arrival_log(&state_dir, owner, DEFAULT_MAX_ARRIVAL_BYTES).is_err());
    assert!(MemoryBackend::open_durable(&state_dir, owner, None, Arc::new(SystemClock)).is_err());

    // 5. Restore arrival log, verify loose live directory mode fails closed on live reads.
    fs::remove_file(&log_path).unwrap();
    fs::write(&log_path, &original).unwrap();
    fs::set_permissions(&log_path, fs::Permissions::from_mode(0o600)).unwrap();
    let live = MemoryBackend::open_durable(&state_dir, owner, None, Arc::new(SystemClock)).unwrap();
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(live.arrivals().is_err());
    assert_eq!(
        live.read_attributed(&rec_id, &sample_attribution(8, 0x88, "pod-gw-01"))
            .await,
        Err(BackendError::Unavailable)
    );
    fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
    drop(live);

    // 6. Symlink substitution of records.v1 fails closed on reopen.
    let records_path = state_dir.join("records.v1");
    let records_decoy = dir.path().join("decoy-records.v1");
    fs::rename(&records_path, &records_decoy).unwrap();
    std::os::unix::fs::symlink(&records_decoy, &records_path).unwrap();
    assert!(MemoryBackend::open_durable(&state_dir, owner, None, Arc::new(SystemClock)).is_err());
}

#[tokio::test]
async fn arrival_log_capacity_cap_refuses_pre_write_and_preserves_existing_log() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("store");
    let owner = PeerCredPolicy::current_process().unwrap().uid;
    let rec_id = RecordId::parse("inv-101").unwrap();

    // Small bound: fits 1 entry (~720 bytes), refuses 2nd.
    let backend = MemoryBackend::open_durable_with_max_arrival_bytes(
        &state_dir,
        owner,
        Some(vec![sample_record()]),
        Arc::new(SystemClock),
        1200,
    )
    .unwrap();
    backend
        .read_attributed(&rec_id, &sample_attribution(6, 0x66, "pod-gw-01"))
        .await
        .unwrap();
    let err = backend
        .read_attributed(&rec_id, &sample_attribution(7, 0x77, "pod-gw-01"))
        .await
        .unwrap_err();
    assert_eq!(err, BackendError::Full);
    drop(backend);

    // Existing single entry remains intact and verified.
    let verified = verify_arrival_log(&state_dir, owner, 1200).unwrap();
    assert_eq!(verified.len(), 1);
}

#[test]
fn sanitized_connector_logger_escapes_control_and_terminal_injection() {
    use std::sync::Mutex;

    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl Write for Buf {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    let buf = Buf::default();
    let subscriber = tatarus_connector::log::Log::new(buf.clone());
    tracing::subscriber::with_default(subscriber, || {
        tracing::info!(
            gateway = "spiffe://ok\nfake=1\x1b[31m\"quoted\"",
            "arrival logged"
        );
    });
    let output = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    assert_eq!(output.lines().count(), 1);
    assert!(!output.contains('\x1b'));
    assert!(output.contains("\\u{a}"));
    assert!(output.contains("\\u{1b}"));
    assert!(output.contains("\\\"quoted\\\""));
}

/// One store process: its durable state, its socket and a client of it.
struct Served {
    client: UdsBackend,
    stop: oneshot::Sender<()>,
    server: tokio::task::JoinHandle<()>,
}

impl Served {
    fn start(dir: &std::path::Path, seed: Option<Vec<Record>>) -> Self {
        let socket = dir.join("backend.sock");
        let policy = PeerCredPolicy::current_process().unwrap();
        let store = Arc::new(
            MemoryBackend::open_durable(
                &dir.join("store"),
                policy.uid,
                seed,
                Arc::new(SystemClock),
            )
            .unwrap(),
        );
        let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
        let (stop, stopped) = oneshot::channel();
        let serving = serve_backend_with_options(
            listener,
            policy,
            ServerLimits::default(),
            store,
            Arc::new(credential()),
            BackendServerOptions {
                require_attribution: true,
            },
            async {
                drop(stopped.await);
            },
        );
        Self {
            client: UdsBackend::new(&socket, policy, credential()),
            stop,
            server: tokio::spawn(async {
                serving.await.unwrap();
            }),
        }
    }

    async fn stop(self) {
        self.stop.send(()).ok();
        self.server.await.unwrap();
    }
}

#[tokio::test]
async fn the_store_takes_a_read_operation_once_also_after_its_own_restart() {
    let dir = tempfile::tempdir().unwrap();
    let record = sample_record();
    let missing = RecordId::parse("inv-404").unwrap();
    let found = sample_attribution(1, 0x11, "pod-gw-01");
    let not_found = sample_attribution(2, 0x22, "pod-gw-01");

    let store = Served::start(dir.path(), Some(vec![record.clone()]));
    store
        .client
        .read_attributed(&record.id, &found)
        .await
        .unwrap();
    assert_eq!(
        store.client.read_attributed(&missing, &not_found).await,
        Err(BackendError::NotFound)
    );
    let again = store.client.read_attributed(&record.id, &found).await;
    assert_eq!(again, Err(BackendError::Spent));
    store.stop().await;

    // The same two calls once more. No record is added to a store after it
    // is made, so the missing one is still missing and needs no memory.
    let store = Served::start(dir.path(), None);
    let again = store.client.read_attributed(&record.id, &found).await;
    assert_eq!(again, Err(BackendError::Spent));
    assert_eq!(
        store.client.read_attributed(&missing, &not_found).await,
        Err(BackendError::NotFound)
    );
    let next = sample_attribution(3, 0x33, "pod-gw-01");
    store
        .client
        .read_attributed(&record.id, &next)
        .await
        .unwrap();
    store.stop().await;

    // Neither a refused second call nor a missing record leaves a line.
    let owner = PeerCredPolicy::current_process().unwrap().uid;
    let entries =
        verify_arrival_log(&dir.path().join("store"), owner, DEFAULT_MAX_ARRIVAL_BYTES).unwrap();
    let operations: Vec<_> = entries
        .iter()
        .map(|entry| entry.record.attribution.operation.clone())
        .collect();
    assert_eq!(operations, [found.operation, next.operation]);
}
