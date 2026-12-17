//! The authenticated local delivery hop. Only the peer running as the configured
//! UID may attest that the Audit Ledger has durably accepted a batch. A lost or
//! inconsistent reply leaves the batch on disk for position-based recovery.

use std::path::{Component, PathBuf};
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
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

async fn send(client: &UdsClient, bytes: Bytes, deadline: Instant) -> Result<Bytes, LinkError> {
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
        if !path.is_absolute()
            || path.file_name().is_none()
            || path.components().any(|part| part == Component::ParentDir)
            || path.as_os_str().as_encoded_bytes().contains(&0)
        {
            return Err(SecurityAdapterError::Refused(
                "receipt ledger requires an absolute socket path".into(),
            ));
        }
        let client = UdsClient::new(path, PeerCredPolicy { uid, gid: None });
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
                    let result = runtime.block_on(send(&client, job.bytes, job.deadline));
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
    use tatarus_audit_ledger::CHECKPOINT_SCHEMA;
    use tatarus_core::{SpiffeId, UnixMillis};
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
        let data = CheckpointPayload {
            schema: CHECKPOINT_SCHEMA.to_owned(),
            node_id: stream().node_id,
            pod_uid: None,
            checkpoint_seq: seq,
            tree_size: 0,
            merkle_root: sha256(&[]),
            last_receipt_link_hash: None,
            signed_at: UnixMillis(1_800_000_000_000),
        };
        let key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        Spooled::Checkpoint(SignedCheckpoint::sign(data, &key).unwrap())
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
    async fn fixture(change: fn(&mut Ack), accepted: bool) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("ledger.sock");
        let policy = PeerCredPolicy::current_process().unwrap();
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
                    change(&mut ack);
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
        let mut ledger = SocketLedger::new(path, policy.uid, stream()).unwrap();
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
    async fn no_acknowledgement_for_a_different_request_stream_or_head() {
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
    }

    #[tokio::test]
    async fn a_missing_or_silent_receiver_never_confirms_any_entries() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("unresponsive.sock");
        let uid = PeerCredPolicy::current_process().unwrap().uid;
        assert!(SocketLedger::new(PathBuf::from("relative"), uid, stream()).is_err());
        let mut ledger = SocketLedger::new(path.clone(), uid, stream()).unwrap();
        assert_eq!(ledger.position(), Err(LinkError::Unavailable));
        let _listener = UdsListener::bind(&path, SocketMode::OwnerOnly).unwrap();
        let limit = Instant::now()
            .checked_add(Duration::from_millis(100))
            .unwrap();
        assert!(matches!(
            ledger.exchange(Operation::Position, None, &[], limit),
            Err(LinkError::Unavailable)
        ));
        let mut other = SocketLedger::new(path, uid ^ 1, stream()).unwrap();
        assert_eq!(other.position(), Err(LinkError::Unavailable));
    }

    #[test]
    fn a_skipped_checkpoint_never_advances_the_reported_position() {
        let mut held = Head {
            receipts: 0,
            checkpoints: 0,
        };
        assert!(held.advance(&stream(), &checkpoint(2)).is_err());
        assert_eq!(held.checkpoints, 0);
    }
}
