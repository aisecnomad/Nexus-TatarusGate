//! The authenticated local delivery hop. Only the peer running as the configured
//! UID may attest that the Audit Ledger has durably accepted a batch. A lost or
//! inconsistent reply leaves the batch on disk for position-based recovery.

use std::os::unix::fs::MetadataExt as _;
use std::path::{Component, Path, PathBuf};
use std::sync::mpsc;
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Request, StatusCode};
use http_body_util::Full;
use serde::{Deserialize, Serialize};
use tatarus_audit_ledger::{
    CheckpointPayload, NodeInstanceId, ReceiptEnvelopePayload, SignedCheckpoint, SignedReceipt,
};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::Sha256Digest;
use tatarus_crypto::{random::random_array, sha256};
use tatarus_net::{PeerCredPolicy, UdsClient, read_limited_within};
use tatarus_receipt_spool::{LedgerLink, LinkError, Position, Spooled};
use tokio::time::Instant;

use super::SecurityAdapterError;

const PATH: &str = "/v1/receipt-ledger";
const TIMEOUT: Duration = Duration::from_secs(2);
const REPLY: Limits = Limits::new(8192, 8, 64);
const PAYLOAD: Limits = Limits::new(128 * 1024, 16, 4096);
const MAX_REQUEST: usize = 3 * 1024 * 1024;
// The spool ships up to 512 entries, each bounded by a 128 KiB sealed frame.
// Send smaller batches without extending the deadline for each one.
const CHUNK: usize = 16;
const NOBODY_UID: u32 = 65_534;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    receipts: u64,
    checkpoints: u64,
}

impl Head {
    // Require actual contiguous entries, not just a matching number of items.
    fn advance(&mut self, stream: &NodeInstanceId, entry: &Spooled) -> Result<(), LinkError> {
        let (id, seq, counter) = match entry {
            Spooled::Receipt(receipt) => {
                let payload: ReceiptEnvelopePayload =
                    parse_as(&receipt.envelope.payload, &PAYLOAD).map_err(|_| refused())?;
                (
                    payload.body.instance_id(),
                    payload.body.seq,
                    &mut self.receipts,
                )
            }
            Spooled::Checkpoint(checkpoint) => {
                let payload: CheckpointPayload =
                    parse_as(&checkpoint.envelope.payload, &PAYLOAD).map_err(|_| refused())?;
                (
                    payload.instance_id(),
                    payload.checkpoint_seq,
                    &mut self.checkpoints,
                )
            }
        };
        if &id != stream || counter.checked_add(1) != Some(seq) {
            return Err(refused());
        }
        *counter = seq;
        Ok(())
    }
}

#[derive(Serialize)]
#[serde(rename_all = "snake_case")]
enum Entry<'a> {
    Receipt(&'a SignedReceipt),
    Checkpoint(&'a SignedCheckpoint),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Position,
    Deliver,
    CloseFlushed,
}

#[derive(Serialize)]
struct Message<'a> {
    version: u8,
    operation: Operation,
    nonce: String,
    stream: &'a NodeInstanceId,
    #[serde(skip_serializing_if = "Option::is_none")]
    previous: Option<Head>,
    entries: Vec<Entry<'a>>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    version: u8,
    operation: Operation,
    stream: NodeInstanceId,
    request_sha256: Sha256Digest,
    durable: bool,
    position: Head,
}

fn refused() -> LinkError {
    LinkError::Refused("receipt ledger request or acknowledgement refused".to_owned())
}

fn deadline() -> Result<Instant, LinkError> {
    Instant::now()
        .checked_add(TIMEOUT)
        .ok_or(LinkError::Unavailable)
}

struct Job {
    bytes: Bytes,
    deadline: Instant,
    reply: mpsc::SyncSender<Result<Bytes, LinkError>>,
}

struct PathCheck {
    path: PathBuf,
    uid: u32,
    caller_uid: u32,
}

async fn send(
    client: &UdsClient,
    path_check: Option<&PathCheck>,
    bytes: Bytes,
    deadline: Instant,
) -> Result<Bytes, LinkError> {
    if let Some(check) = path_check
        && check_socket_path(&check.path, check.uid, check.caller_uid).is_err()
    {
        return Err(refused());
    }
    if deadline <= Instant::now() {
        return Err(LinkError::Unavailable);
    }
    let request = Request::post(PATH)
        .header(CONTENT_TYPE, "application/json")
        .body(Full::new(bytes))
        .map_err(|_| refused())?;
    let response = client
        .send_until(request, deadline)
        .await
        .map_err(|_| LinkError::Unavailable)?;
    if response.status().is_server_error() {
        return Err(LinkError::Unavailable);
    }
    if response.status() != StatusCode::OK
        || response.headers().contains_key(CONTENT_ENCODING)
        || response
            .headers()
            .get(CONTENT_TYPE)
            .is_none_or(|value| value != "application/json")
    {
        return Err(refused());
    }
    read_limited_within(response.into_body(), REPLY.max_bytes, deadline)
        .await
        .map_err(|_| LinkError::Unavailable)
}

fn check_socket_path(path: &Path, uid: u32, caller_uid: u32) -> Result<(), SecurityAdapterError> {
    if uid == 0 {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger peer UID must not be root (0)".into(),
        ));
    }
    if uid == NOBODY_UID {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger peer UID must not be nobody (65534)".into(),
        ));
    }
    if uid == caller_uid {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger peer UID must differ from the processing server UID".into(),
        ));
    }
    if !path.is_absolute()
        || path.file_name().is_none()
        || path.components().any(|part| part == Component::ParentDir)
        || path.as_os_str().as_encoded_bytes().contains(&0)
    {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger requires an absolute socket path".into(),
        ));
    }
    let Some(parent) = path.parent() else {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger socket path has no parent directory".into(),
        ));
    };
    let metadata = std::fs::symlink_metadata(parent).map_err(|error| {
        SecurityAdapterError::Refused(format!(
            "receipt ledger socket parent directory {}: {error}",
            parent.display()
        ))
    })?;
    if !metadata.file_type().is_dir() {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger socket parent must be a real directory, not a symlink".into(),
        ));
    }
    if metadata.uid() != uid && metadata.uid() != 0 {
        return Err(SecurityAdapterError::Refused(format!(
            "receipt ledger socket parent directory must be owned by UID {uid} or root (0), found {}",
            metadata.uid()
        )));
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(SecurityAdapterError::Refused(
            "receipt ledger socket parent directory must not be group- or world-writable".into(),
        ));
    }
    Ok(())
}

pub(super) struct SocketLedger {
    stream: NodeInstanceId,
    sender: mpsc::SyncSender<Job>,
    held: Option<Head>,
}

impl SocketLedger {
    pub(super) fn new(
        path: PathBuf,
        uid: u32,
        node: NodeInstanceId,
    ) -> Result<Self, SecurityAdapterError> {
        let caller_uid = rustix::process::geteuid().as_raw();
        Self::new_checked(path, uid, caller_uid, node)
    }

    fn new_checked(
        path: PathBuf,
        uid: u32,
        caller_uid: u32,
        node: NodeInstanceId,
    ) -> Result<Self, SecurityAdapterError> {
        check_socket_path(&path, uid, caller_uid)?;
        let check = PathCheck {
            path: path.clone(),
            uid,
            caller_uid,
        };
        Self::spawn_client(
            UdsClient::new(path, PeerCredPolicy { uid, gid: None }),
            Some(check),
            node,
        )
    }

    fn spawn_client(
        client: UdsClient,
        path_check: Option<PathCheck>,
        node: NodeInstanceId,
    ) -> Result<Self, SecurityAdapterError> {
        let (sender, jobs) = mpsc::sync_channel::<Job>(1);
        let (ready, started) = mpsc::sync_channel(1);
        let unavailable =
            || SecurityAdapterError::Refused("receipt ledger worker unavailable".into());
        // Opening the spool during key rotation may synchronously query the
        // ledger from inside Tokio. Never nest block_on in that caller.
        std::thread::Builder::new()
            .name("receipt-ledger".into())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                if ready.send(()).is_err() {
                    return;
                }
                while let Ok(job) = jobs.recv() {
                    let result = runtime.block_on(send(
                        &client,
                        path_check.as_ref(),
                        job.bytes,
                        job.deadline,
                    ));
                    let _sent = job.reply.try_send(result);
                }
            })
            .map_err(|_| unavailable())?;
        started.recv_timeout(TIMEOUT).map_err(|_| unavailable())?;
        Ok(Self {
            stream: node,
            sender,
            held: None,
        })
    }

    fn exchange(
        &self,
        operation: Operation,
        previous: Option<Head>,
        entries: &[Spooled],
        deadline: Instant,
    ) -> Result<Head, LinkError> {
        let mut expected = previous;
        if let Some(head) = expected.as_mut() {
            for entry in entries {
                head.advance(&self.stream, entry)?;
            }
        }
        let message = Message {
            version: 1,
            operation,
            nonce: Sha256Digest::from_bytes(random_array().map_err(|_| LinkError::Unavailable)?)
                .to_hex(),
            stream: &self.stream,
            previous,
            entries: entries
                .iter()
                .map(|entry| match entry {
                    Spooled::Receipt(value) => Entry::Receipt(value),
                    Spooled::Checkpoint(value) => Entry::Checkpoint(value),
                })
                .collect(),
        };
        let bytes = canonical_bytes_of(&message).map_err(|_| refused())?;
        if bytes.len() > MAX_REQUEST {
            return Err(refused());
        }
        let digest = sha256(&bytes);
        let (reply, answer) = mpsc::sync_channel(1);
        self.sender
            .try_send(Job {
                bytes: bytes.into(),
                deadline,
                reply,
            })
            .map_err(|_| LinkError::Unavailable)?;
        let body = answer
            .recv_timeout(deadline.saturating_duration_since(Instant::now()))
            .map_err(|_| LinkError::Unavailable)??;
        let ack: Ack = parse_as(&body, &REPLY).map_err(|_| refused())?;
        if ack.version != 1
            || ack.operation != operation
            || ack.stream != self.stream
            || ack.request_sha256 != digest
            || !ack.durable
            || expected.is_some_and(|position| position != ack.position)
            || canonical_bytes_of(&ack).map_err(|_| refused())?.as_slice() != body.as_ref()
        {
            return Err(refused());
        }
        if Instant::now() >= deadline {
            return Err(LinkError::Unavailable);
        }
        Ok(ack.position)
    }
}

impl LedgerLink for SocketLedger {
    fn position(&mut self) -> Result<Position, LinkError> {
        self.held = None;
        let held = self.exchange(Operation::Position, None, &[], deadline()?)?;
        self.held = Some(held);
        Ok(Position {
            receipts: held.receipts,
            checkpoints: held.checkpoints,
        })
    }

    fn deliver(&mut self, entries: &[Spooled]) -> Result<(), LinkError> {
        let end = deadline()?;
        let mut held = self.held.take().ok_or(LinkError::Unavailable)?;
        if entries.is_empty() {
            return Err(refused());
        }
        for batch in entries.chunks(CHUNK) {
            held = self.exchange(Operation::Deliver, Some(held), batch, end)?;
        }
        self.held = Some(held);
        Ok(())
    }

    fn close_flushed(&mut self) -> Result<(), LinkError> {
        let held = self.held.ok_or(LinkError::Unavailable)?;
        self.exchange(Operation::CloseFlushed, Some(held), &[], deadline()?)?;
        self.held = None;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hyper::body::Incoming;
    use std::os::unix::fs::PermissionsExt as _;
    use tatarus_audit_ledger::CHECKPOINT_SCHEMA;
    use tatarus_core::{PodUid, SpiffeId, UnixMillis};
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};
    use tatarus_net::{
        ServerLimits, SocketMode, UdsListener, json_response, read_limited, serve_uds,
    };

    fn stream() -> NodeInstanceId {
        NodeInstanceId::new(
            SpiffeId::parse("spiffe://example.org/ns/gate/sa/processor").unwrap(),
            None,
        )
    }

    fn checkpoint(seq: u64) -> Spooled {
        checkpoint_for(stream(), seq, sha256(&[]))
    }

    fn checkpoint_for(instance: NodeInstanceId, seq: u64, merkle_root: Sha256Digest) -> Spooled {
        let data = CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: instance.node_id,
            pod_uid: instance.pod_uid,
            checkpoint_seq: seq,
            tree_size: 0,
            merkle_root,
            last_receipt_link_hash: None,
            signed_at: UnixMillis(1_800_000_000_000),
        };
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        Spooled::Checkpoint(SignedCheckpoint::sign(data, &key).unwrap())
    }

    /// The account a fixture's listener answers as: this process's own, when it
    /// is one the ledger takes as a peer.
    ///
    /// The ledger refuses a root or `nobody` peer (Finding 4 / N5), so a test
    /// process running as either cannot stand up the peer it talks to. This
    /// then checks that the refusal is what stops it, says that the exchange
    /// was skipped, and returns `None`. An ordinary account runs every test.
    ///
    /// A build server never skips: under `CI` the same condition fails the
    /// test, so a lane that starts running as root cannot go green with these
    /// tests not run.
    fn ordinary_peer() -> Option<PeerCredPolicy> {
        // The effective account, read without a socket so that a test with no
        // runtime can ask as well.
        let policy = PeerCredPolicy {
            uid: rustix::process::geteuid().as_raw(),
            gid: None,
        };
        if policy.uid != 0 && policy.uid != NOBODY_UID {
            return Some(policy);
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            SocketLedger::new_checked(
                dir.path().join("ledger.sock"),
                policy.uid,
                policy.uid ^ 1,
                stream()
            ),
            Err(SecurityAdapterError::Refused(_))
        ));
        // The account is named by what it is and not by its number: the
        // number of an account does not belong in a log. Each message is a
        // fixed literal, so nothing read from the process reaches the output.
        let (failure, skipped) = if policy.uid == 0 {
            (
                "the receipt ledger tests need an ordinary account: root is refused as a peer",
                "skipped: the receipt ledger refuses root as a peer, so the exchange needs an ordinary account",
            )
        } else {
            (
                "the receipt ledger tests need an ordinary account: nobody is refused as a peer",
                "skipped: the receipt ledger refuses nobody as a peer, so the exchange needs an ordinary account",
            )
        };
        assert!(std::env::var_os("CI").is_none(), "{failure}");
        eprintln!("{skipped}");
        None
    }

    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Query {
        version: u8,
        operation: Operation,
        nonce: String,
        stream: NodeInstanceId,
        previous: Option<Head>,
        entries: Vec<serde_json::Value>,
    }

    // A protocol peer for exercising the real transport. It cannot act as
    // an audit ledger, and never receives anything except the test checkpoint.
    async fn fixture_body(encode: fn(&Ack) -> Vec<u8>, accepted: bool) {
        let Some(policy) = ordinary_peer() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sock");
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let handler = move |request: Request<Incoming>, _| async move {
            assert_eq!(request.method(), http::Method::POST);
            assert_eq!(request.uri().path(), PATH);
            let body = read_limited(request.into_body(), MAX_REQUEST)
                .await
                .unwrap();
            let query: Query = serde_json::from_slice(&body).unwrap();
            assert_eq!(query.version, 1);
            assert_eq!(query.stream, stream());
            assert_eq!(query.nonce.len(), 64);
            let mut ack = Ack {
                version: 1,
                operation: query.operation,
                request_sha256: sha256(&body),
                stream: query.stream,
                position: Head {
                    receipts: 0,
                    checkpoints: 0,
                },
                durable: true,
            };
            match query.operation {
                Operation::Position => {
                    assert!(query.previous.is_none());
                    assert!(query.entries.is_empty());
                }
                Operation::Deliver => {
                    assert_eq!(query.previous.unwrap().checkpoints, 0);
                    assert_eq!(query.entries.len(), 1);
                    assert!(query.entries.first().unwrap().get("checkpoint").is_some());
                    ack.position.checkpoints = 1;
                    let encoded = encode(&ack);
                    return json_response(StatusCode::OK, encoded);
                }
                Operation::CloseFlushed => {
                    assert_eq!(query.previous.unwrap().checkpoints, 1);
                    assert!(query.entries.is_empty());
                    ack.position.checkpoints = 1;
                }
            }
            json_response(StatusCode::OK, canonical_bytes_of(&ack).unwrap())
        };
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve_uds(
            listener,
            policy,
            ServerLimits::default(),
            handler,
            async move {
                let _stopped = done.await;
            },
        ));
        let mut ledger =
            SocketLedger::new_checked(path, policy.uid, policy.uid ^ 1, stream()).unwrap();
        assert_eq!(ledger.position().unwrap(), Position::default());
        let delivered = ledger.deliver(&[checkpoint(1)]);
        if accepted {
            delivered.unwrap();
            ledger.close_flushed().unwrap();
        } else {
            assert!(matches!(delivered, Err(LinkError::Refused(_))));
            assert_eq!(ledger.close_flushed(), Err(LinkError::Unavailable));
        }
        stop.send(()).unwrap();
        tokio::time::timeout(TIMEOUT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    async fn fixture(change: fn(&mut Ack), accepted: bool) {
        let Some(policy) = ordinary_peer() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sock");
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let handler = move |request: Request<Incoming>, _| async move {
            let body = read_limited(request.into_body(), MAX_REQUEST)
                .await
                .unwrap();
            let query: Query = serde_json::from_slice(&body).unwrap();
            let mut ack = Ack {
                version: 1,
                operation: query.operation,
                request_sha256: sha256(&body),
                stream: query.stream,
                position: Head {
                    receipts: 0,
                    checkpoints: 0,
                },
                durable: true,
            };
            match query.operation {
                Operation::Position => {}
                Operation::Deliver => {
                    ack.position.checkpoints = 1;
                    change(&mut ack);
                }
                Operation::CloseFlushed => {
                    ack.position.checkpoints = 1;
                }
            }
            json_response(StatusCode::OK, canonical_bytes_of(&ack).unwrap())
        };
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve_uds(
            listener,
            policy,
            ServerLimits::default(),
            handler,
            async move {
                let _stopped = done.await;
            },
        ));
        let mut ledger =
            SocketLedger::new_checked(path, policy.uid, policy.uid ^ 1, stream()).unwrap();
        assert_eq!(ledger.position().unwrap(), Position::default());
        let delivered = ledger.deliver(&[checkpoint(1)]);
        if accepted {
            delivered.unwrap();
            ledger.close_flushed().unwrap();
        } else {
            assert!(matches!(delivered, Err(LinkError::Refused(_))));
            assert_eq!(ledger.close_flushed(), Err(LinkError::Unavailable));
        }
        stop.send(()).unwrap();
        tokio::time::timeout(TIMEOUT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_matching_durable_delivery_can_be_closed_from_inside_tokio() {
        fixture(|_| {}, true).await;
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn no_acknowledgement_for_a_different_version_request_stream_head_or_non_canonical_body()
    {
        fixture(|a| a.version = 2, false).await;
        fixture(|a| a.durable = false, false).await;
        fixture(|a| a.position.checkpoints = 0, false).await;
        fixture(|a| a.position.receipts = 1, false).await;
        fixture(|a| a.operation = Operation::CloseFlushed, false).await;
        fixture(|a| a.request_sha256 = sha256(b"stale"), false).await;
        fixture(
            |a| {
                a.stream.node_id = SpiffeId::parse("spiffe://example.org/ns/gate/sa/other").unwrap()
            },
            false,
        )
        .await;
        // Pretty-printed JSON with identical semantic fields is not RFC 8785 JCS
        // and must be refused even when its fields otherwise match.
        fixture_body(|ack| serde_json::to_vec_pretty(ack).unwrap(), false).await;
    }

    #[test]
    fn socket_path_refuses_root_nobody_same_uid_missing_or_symlink_or_writable_or_unowned_parent() {
        let dir = tempfile::tempdir().unwrap();
        let real_dir = dir.path().join("receiver");
        std::fs::create_dir(&real_dir).unwrap();
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let sock = real_dir.join("ledger.sock");
        let me = rustix::process::geteuid().as_raw();

        // UID 0 (root) and UID 65534 (nobody) are always refused (Finding 4 / N5).
        assert!(check_socket_path(&sock, 0, 1000).is_err());
        assert!(check_socket_path(&sock, NOBODY_UID, 1000).is_err());

        // Production `SocketLedger::new` rejects same-UID peer self-attestation.
        assert!(SocketLedger::new(sock.clone(), me, stream()).is_err());

        // Relative or parent-traversal path is refused.
        assert!(check_socket_path(Path::new("relative.sock"), me, me ^ 1).is_err());
        assert!(check_socket_path(&real_dir.join("../ledger.sock"), me, me ^ 1).is_err());

        // Missing parent directory is refused.
        assert!(check_socket_path(&dir.path().join("missing/ledger.sock"), me, me ^ 1).is_err());

        // Symlink parent directory is refused.
        let link_dir = dir.path().join("symlink-dir");
        std::os::unix::fs::symlink(&real_dir, &link_dir).unwrap();
        assert!(check_socket_path(&link_dir.join("ledger.sock"), me, me ^ 1).is_err());

        // Group-writable and world-writable parent directories are refused.
        for bad_mode in [0o770, 0o752, 0o777] {
            std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(bad_mode)).unwrap();
            assert!(
                check_socket_path(&sock, me, me ^ 1).is_err(),
                "mode {bad_mode:o} must be refused"
            );
        }
        std::fs::set_permissions(&real_dir, std::fs::Permissions::from_mode(0o750)).unwrap();

        // Parent directory owned by neither `uid` nor `root` (when `me != 0`) is refused.
        if me != 0 && me != NOBODY_UID {
            let third_uid = if me == 1 { 2 } else { 1 };
            assert!(check_socket_path(&sock, third_uid, me).is_err());
        }

        // Valid distinct caller UID with 0750 directory owned by `me` passes.
        if me != 0 && me != NOBODY_UID {
            assert!(check_socket_path(&sock, me, me ^ 1).is_ok());
        }
    }

    /// Finding 4 / N5 regression test: if the socket's parent directory is
    /// replaced with a symlink or made group/world-writable AFTER startup,
    /// the next UDS request must fail closed before connecting.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parent_directory_tampered_after_startup_is_refused_before_connect() {
        let Some(policy) = ordinary_peer() else {
            return;
        };
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("receiver");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o750)).unwrap();
        let path = sock_dir.join("ledger.sock");
        let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served_clone = std::sync::Arc::clone(&served);
        let handler = move |request: Request<Incoming>, _| {
            let served_clone = std::sync::Arc::clone(&served_clone);
            async move {
                served_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = read_limited(request.into_body(), MAX_REQUEST)
                    .await
                    .unwrap();
                let query: Query = serde_json::from_slice(&body).unwrap();
                let ack = Ack {
                    version: 1,
                    operation: query.operation,
                    request_sha256: sha256(&body),
                    stream: query.stream,
                    position: Head {
                        receipts: 0,
                        checkpoints: 0,
                    },
                    durable: true,
                };
                json_response(StatusCode::OK, canonical_bytes_of(&ack).unwrap())
            }
        };
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve_uds(
            listener,
            policy,
            ServerLimits::default(),
            handler,
            async move {
                let _stopped = done.await;
            },
        ));
        let mut ledger =
            SocketLedger::new_checked(path, policy.uid, policy.uid ^ 1, stream()).unwrap();
        assert_eq!(ledger.position().unwrap(), Position::default());
        assert_eq!(served.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Tamper with the parent directory permissions after startup.
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(matches!(ledger.position(), Err(LinkError::Refused(_))));
        assert_eq!(
            served.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "worker must re-check parent directory and refuse before connecting"
        );

        stop.send(()).unwrap();
        tokio::time::timeout(TIMEOUT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    /// Finding 6 mutation guard: pin HTTP reply-validation guards (5xx ->
    /// Unavailable, non-200 4xx -> Refused, Content-Encoding -> Refused, wrong
    /// Content-Type -> Refused, empty deliver -> Refused, and expired deadline
    /// -> Unavailable).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn reply_validation_guards_pin_status_headers_empty_deliver_and_deadline() {
        async fn run_reply_case(
            policy: PeerCredPolicy,
            status: StatusCode,
            content_type: &'static str,
            content_encoding: Option<&'static str>,
        ) -> Result<Position, LinkError> {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("ledger.sock");
            let listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
            let handler = move |request: Request<Incoming>, _| async move {
                let body = read_limited(request.into_body(), MAX_REQUEST)
                    .await
                    .unwrap();
                let query: Query = serde_json::from_slice(&body).unwrap();
                let ack = Ack {
                    version: 1,
                    operation: query.operation,
                    request_sha256: sha256(&body),
                    stream: query.stream,
                    position: Head {
                        receipts: 0,
                        checkpoints: 0,
                    },
                    durable: true,
                };
                let mut builder = http::Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, content_type);
                if let Some(enc) = content_encoding {
                    builder = builder.header(CONTENT_ENCODING, enc);
                }
                builder
                    .body(Full::new(Bytes::from(canonical_bytes_of(&ack).unwrap())))
                    .unwrap()
            };
            let (stop, done) = tokio::sync::oneshot::channel();
            let task = tokio::spawn(serve_uds(
                listener,
                policy,
                ServerLimits::default(),
                handler,
                async move {
                    let _stopped = done.await;
                },
            ));
            let mut ledger =
                SocketLedger::new_checked(path, policy.uid, policy.uid ^ 1, stream()).unwrap();
            let outcome = ledger.position();
            stop.send(()).unwrap();
            tokio::time::timeout(TIMEOUT, task)
                .await
                .unwrap()
                .unwrap()
                .unwrap();
            outcome
        }

        let Some(policy) = ordinary_peer() else {
            return;
        };

        // 5xx -> Unavailable (retryable).
        assert_eq!(
            run_reply_case(
                policy,
                StatusCode::SERVICE_UNAVAILABLE,
                "application/json",
                None
            )
            .await,
            Err(LinkError::Unavailable)
        );
        // Non-200 non-5xx -> Refused.
        assert!(matches!(
            run_reply_case(policy, StatusCode::BAD_REQUEST, "application/json", None).await,
            Err(LinkError::Refused(_))
        ));
        assert!(matches!(
            run_reply_case(policy, StatusCode::ACCEPTED, "application/json", None).await,
            Err(LinkError::Refused(_))
        ));
        // Content-Encoding present -> Refused.
        assert!(matches!(
            run_reply_case(policy, StatusCode::OK, "application/json", Some("gzip")).await,
            Err(LinkError::Refused(_))
        ));
        // Wrong Content-Type -> Refused.
        assert!(matches!(
            run_reply_case(policy, StatusCode::OK, "text/plain", None).await,
            Err(LinkError::Refused(_))
        ));

        // Empty deliver slice is refused, and already-elapsed deadline returns Unavailable.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("empty.sock");
        let mut ledger =
            SocketLedger::new_checked(path, policy.uid, policy.uid ^ 1, stream()).unwrap();
        ledger.held = Some(Head {
            receipts: 0,
            checkpoints: 0,
        });
        assert!(matches!(ledger.deliver(&[]), Err(LinkError::Refused(_))));
        assert_eq!(
            ledger.exchange(Operation::Position, None, &[], Instant::now()),
            Err(LinkError::Unavailable)
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn an_answering_wrong_uid_peer_and_silent_or_missing_receivers_never_confirm_entries() {
        let Some(policy) = ordinary_peer() else {
            return;
        };
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("unresponsive.sock");
        let uid = policy.uid;
        let mut ledger = SocketLedger::new_checked(path.clone(), uid, uid ^ 1, stream()).unwrap();
        assert_eq!(ledger.position(), Err(LinkError::Unavailable));

        // Silent listener times out as Unavailable.
        let silent = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let limit = Instant::now()
            .checked_add(Duration::from_millis(100))
            .unwrap();
        assert!(matches!(
            ledger.exchange(Operation::Position, None, &[], limit),
            Err(LinkError::Unavailable)
        ));
        drop(silent);

        // Live answering listener running under `uid` must be rejected by SO_PEERCRED
        // when the client pins `uid ^ 1`, even though the listener would answer 200 OK.
        let live_path = directory.path().join("wrong-uid.sock");
        let listener = UdsListener::bind(&live_path, SocketMode::OwnerOnly).unwrap();
        let served = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let served_clone = std::sync::Arc::clone(&served);
        let handler = move |request: Request<Incoming>, _| {
            let served_clone = std::sync::Arc::clone(&served_clone);
            async move {
                served_clone.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let body = read_limited(request.into_body(), MAX_REQUEST)
                    .await
                    .unwrap();
                let ack = Ack {
                    version: 1,
                    operation: Operation::Position,
                    request_sha256: sha256(&body),
                    stream: stream(),
                    position: Head {
                        receipts: 0,
                        checkpoints: 0,
                    },
                    durable: true,
                };
                json_response(StatusCode::OK, canonical_bytes_of(&ack).unwrap())
            }
        };
        let (stop, done) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(serve_uds(
            listener,
            policy,
            ServerLimits::default(),
            handler,
            async move {
                let _stopped = done.await;
            },
        ));
        let mut wrong_peer = SocketLedger::spawn_client(
            UdsClient::new(
                live_path,
                PeerCredPolicy {
                    uid: uid ^ 1,
                    gid: None,
                },
            ),
            None,
            stream(),
        )
        .unwrap();
        assert_eq!(wrong_peer.position(), Err(LinkError::Unavailable));
        assert_eq!(
            served.load(std::sync::atomic::Ordering::SeqCst),
            0,
            "UdsClient must drop a wrong-UID peer before sending HTTP request bytes"
        );
        stop.send(()).unwrap();
        tokio::time::timeout(TIMEOUT, task)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
    }

    #[test]
    fn skipped_sequence_wrong_stream_or_oversized_batch_is_refused() {
        let mut held = Head {
            receipts: 0,
            checkpoints: 0,
        };
        // Skipped sequence number is refused without advancing `held`.
        assert!(held.advance(&stream(), &checkpoint(2)).is_err());
        assert_eq!(held.checkpoints, 0);

        // Wrong stream `node_id` is refused.
        let other_node = NodeInstanceId::new(
            SpiffeId::parse("spiffe://example.org/ns/gate/sa/other").unwrap(),
            None,
        );
        assert!(
            held.advance(&stream(), &checkpoint_for(other_node, 1, sha256(&[])))
                .is_err()
        );
        assert_eq!(held.checkpoints, 0);

        // Wrong stream `pod_uid` is refused.
        let other_pod = NodeInstanceId::new(
            stream().node_id,
            Some(PodUid::parse("00000000-0000-4000-8000-000000000099").unwrap()),
        );
        assert!(
            held.advance(&stream(), &checkpoint_for(other_pod, 1, sha256(&[])))
                .is_err()
        );
        assert_eq!(held.checkpoints, 0);

        // Request exceeding MAX_REQUEST (3 MiB) is refused locally before network I/O.
        // The checks above need no peer and run under every account.
        let Some(policy) = ordinary_peer() else {
            return;
        };
        let uid = policy.uid;
        let dir = tempfile::tempdir().unwrap();
        let ledger =
            SocketLedger::new_checked(dir.path().join("oversized.sock"), uid, uid ^ 1, stream())
                .unwrap();
        let oversized: Vec<Spooled> = (1..=8_500).map(checkpoint).collect();
        let limit = Instant::now().checked_add(TIMEOUT).unwrap();
        assert!(matches!(
            ledger.exchange(Operation::Deliver, Some(held), &oversized, limit),
            Err(LinkError::Refused(_))
        ));
    }
}
