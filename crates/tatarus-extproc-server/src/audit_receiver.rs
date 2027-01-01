//! Durable, peer-authenticated receipt delivery for the standalone processor.
//!
//! This is a separate process mode of the shipped server, not an in-process
//! acknowledgement stub. The encrypted audit journal and its independently
//! protected head commit every accepted entry before an acknowledgement is sent.
//! A lost acknowledgement is recovered through the existing position protocol.
//! The only listener is a Unix socket restricted to one configured processor UID.

mod config;
mod directories;

use std::collections::BTreeSet;
use std::io::Write as _;
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use clap::Subcommand;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use serde::{Deserialize, Serialize};
use tatarus_audit_ledger::chain::journal::{AuditStorageError, DurableAuditLedger};
use tatarus_audit_ledger::{
    CheckpointPayload, CheckpointStatus, NodeInstanceId, NodeStreamState, ReceiptEnvelopePayload,
    SignedCheckpoint, SignedReceipt,
};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, Sha256Digest, SystemClock};
use tatarus_crypto::{KeyManager, sha256};
use tatarus_net::{
    PeerCredPolicy, ServerLimits, SocketMode, UdsListener, empty_response, read_limited_within,
    serve_uds,
};
use tokio::sync::oneshot;
use tokio::time::Instant;

use config::Loaded;

const PATH: &str = "/v1/receipt-ledger";
const TIMEOUT: Duration = Duration::from_secs(2);
const MAX_REQUEST: usize = 3 * 1024 * 1024;
const MESSAGE: Limits = Limits::new(MAX_REQUEST, 24, 65_536);
const PAYLOAD: Limits = Limits::new(128 * 1024, 16, 4096);
const MAX_BATCH: usize = 16;
const MAX_JOURNAL_FRAME_BYTES: u64 = 8 * 1024 * 1024 + 4;

fn pending_checkpoint_count(
    journal: &DurableAuditLedger<'_>,
    members: &BTreeSet<NodeInstanceId>,
) -> Result<usize, AuditStorageError> {
    let ledger = journal.ledger()?;
    members.iter().try_fold(0_usize, |total, stream| {
        let pending = ledger
            .checkpoints_for_instance(stream)
            .iter()
            .filter(|checkpoint| {
                !matches!(checkpoint.status, CheckpointStatus::Countersigned { .. })
            })
            .count();
        total.checked_add(pending).ok_or(AuditStorageError::Limit)
    })
}

fn ensure_journal_frame_capacity(
    journal: &DurableAuditLedger<'_>,
    maximum: u64,
    frames: usize,
) -> Result<(), AuditStorageError> {
    let reserve = u64::try_from(frames)
        .ok()
        .and_then(|count| count.checked_mul(MAX_JOURNAL_FRAME_BYTES))
        .ok_or(AuditStorageError::Limit)?;
    if journal
        .head()?
        .bytes
        .checked_add(reserve)
        .is_none_or(|size| size > maximum)
    {
        return Err(AuditStorageError::Limit);
    }
    Ok(())
}

/// Command-line arguments for the separate receipt-ledger process mode.
#[derive(clap::Args)]
pub struct Args {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Explicit first boot. Refuses existing state and prints the minimum head to retain independently.
    Initialize {
        /// Owner-private configuration. No listener is opened.
        #[arg(long)]
        config: std::path::PathBuf,
    },
    /// Resume verified durable state and accept receipts over the configured Unix socket.
    Serve {
        /// Owner-private configuration with an independently retained minimum head.
        #[arg(long)]
        config: std::path::PathBuf,
    },
    /// Validate configuration, enrolments and hardware custody without creating state.
    CheckConfig {
        /// Owner-private configuration.
        #[arg(long)]
        config: std::path::PathBuf,
    },
    /// Export original signed receipts for independent WAL reconciliation (opens journal read-only).
    Export {
        /// Owner-private configuration with the independently retained minimum head.
        #[arg(long)]
        config: std::path::PathBuf,
        /// New file in an existing owner-private directory. Existing files are preserved.
        #[arg(long)]
        output: std::path::PathBuf,
        /// Maximum number of enrolment and receipt events emitted in one export (`1..=1_000_000`).
        #[arg(long, default_value_t = 100_000)]
        max_events: usize,
        /// Maximum encoded byte length of the exported JSON array (`3..=536_870_912`).
        #[arg(long, default_value_t = 256 * 1024 * 1024)]
        max_export_bytes: usize,
    },
    /// Verify the prior minimum and print the current committed head (opens journal read-only).
    InspectHead {
        /// Owner-private configuration with an independently retained minimum head.
        #[arg(long)]
        config: std::path::PathBuf,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    receipts: u64,
    checkpoints: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Position,
    Deliver,
    CloseFlushed,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Entry {
    Receipt(SignedReceipt),
    Checkpoint(SignedCheckpoint),
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Message {
    version: u8,
    operation: Operation,
    nonce: String,
    stream: NodeInstanceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<Head>,
    entries: Vec<Entry>,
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

#[derive(Debug, thiserror::Error)]
enum Refusal {
    #[error("receipt delivery refused")]
    Invalid,
    #[error("receipt delivery unavailable")]
    Unavailable,
}

impl From<AuditStorageError> for Refusal {
    fn from(error: AuditStorageError) -> Self {
        match error {
            AuditStorageError::Rejected(_) | AuditStorageError::Unenrolled => Self::Invalid,
            AuditStorageError::Guard(_)
            | AuditStorageError::Io(_)
            | AuditStorageError::Authentication
            | AuditStorageError::Encoding
            | AuditStorageError::Limit
            | AuditStorageError::Mismatch
            | AuditStorageError::ReplicaRegression
            | AuditStorageError::Tail
            | AuditStorageError::Unavailable => Self::Unavailable,
        }
    }
}

struct Receiver<'a> {
    journal: DurableAuditLedger<'a>,
    members: &'a BTreeSet<NodeInstanceId>,
    manager: &'a dyn KeyManager,
    clock: &'a dyn Clock,
    max_journal_bytes: u64,
    identity_valid: &'a dyn Fn(tatarus_core::UnixMillis) -> bool,
}

impl Receiver<'_> {
    fn pending(&self) -> Result<usize, Refusal> {
        pending_checkpoint_count(&self.journal, self.members).map_err(Refusal::from)
    }

    fn retry_pending(&mut self) -> Result<(), Refusal> {
        if !(self.identity_valid)(self.clock.now()) {
            return Err(Refusal::Unavailable);
        }
        let pending = self.pending()?;
        if pending == 0 {
            return Ok(());
        }
        // Live admission holds this queue to one batch. A retry never expands
        // the journal beyond its declared capacity or launches unlimited HSM work.
        if pending > MAX_BATCH {
            return Err(Refusal::Unavailable);
        }
        ensure_journal_frame_capacity(&self.journal, self.max_journal_bytes, pending)?;
        self.journal
            .countersign_pending_checkpoints(self.manager, self.clock.now())?;
        if !(self.identity_valid)(self.clock.now()) {
            return Err(Refusal::Unavailable);
        }
        Ok(())
    }

    fn position(&self, stream: &NodeInstanceId) -> Result<Head, Refusal> {
        if !self.members.contains(stream) {
            return Err(Refusal::Invalid);
        }
        let ledger = self.journal.ledger()?;
        Ok(Head {
            receipts: ledger.chain_len_for_instance(stream),
            checkpoints: u64::try_from(
                ledger
                    .checkpoints_for_instance(stream)
                    .len()
                    .checked_add(ledger.quarantined_checkpoints_for_instance(stream).len())
                    .ok_or(Refusal::Unavailable)?,
            )
            .map_err(|_| Refusal::Unavailable)?,
        })
    }

    fn advance(stream: &NodeInstanceId, head: &mut Head, entry: &Entry) -> Result<(), Refusal> {
        let (instance, sequence, counter) = match entry {
            Entry::Receipt(receipt) => {
                let payload: ReceiptEnvelopePayload =
                    parse_as(&receipt.envelope.payload, &PAYLOAD).map_err(|_| Refusal::Invalid)?;
                (
                    payload.body.instance_id(),
                    payload.body.seq,
                    &mut head.receipts,
                )
            }
            Entry::Checkpoint(checkpoint) => {
                let payload: CheckpointPayload = parse_as(&checkpoint.envelope.payload, &PAYLOAD)
                    .map_err(|_| Refusal::Invalid)?;
                // The spool sends covered receipts before their checkpoint. Do
                // not acknowledge merely queued, unverified Merkle coverage.
                if payload.tree_size > head.receipts {
                    return Err(Refusal::Invalid);
                }
                (
                    payload.instance_id(),
                    payload.checkpoint_seq,
                    &mut head.checkpoints,
                )
            }
        };
        if &instance != stream || counter.checked_add(1) != Some(sequence) {
            return Err(Refusal::Invalid);
        }
        *counter = sequence;
        Ok(())
    }

    fn apply(&mut self, bytes: &[u8], deadline: Instant) -> Result<Vec<u8>, Refusal> {
        if Instant::now() >= deadline || !(self.identity_valid)(self.clock.now()) {
            return Err(Refusal::Unavailable);
        }
        let message: Message = parse_as(bytes, &MESSAGE).map_err(|_| Refusal::Invalid)?;
        let nonce = Sha256Digest::from_hex(&message.nonce).map_err(|_| Refusal::Invalid)?;
        if message.version != 1
            || nonce.to_hex() != message.nonce
            || canonical_bytes_of(&message).map_err(|_| Refusal::Invalid)? != bytes
            || message.entries.len() > MAX_BATCH
        {
            return Err(Refusal::Invalid);
        }
        let held = self.position(&message.stream)?;
        let mut expected = held;
        match message.operation {
            Operation::Position => {
                if message.previous.is_some() || !message.entries.is_empty() {
                    return Err(Refusal::Invalid);
                }
            }
            Operation::Deliver => {
                if message.previous != Some(held) || message.entries.is_empty() {
                    return Err(Refusal::Invalid);
                }
                // Validate the whole batch's framing and stream confinement before
                // admitting any entry. Signature or storage refusal later can leave
                // a durable prefix; position recovery reports that exact prefix.
                for entry in &message.entries {
                    Self::advance(&message.stream, &mut expected, entry)?;
                }
            }
            Operation::CloseFlushed => {
                if message.previous != Some(held) || !message.entries.is_empty() {
                    return Err(Refusal::Invalid);
                }
            }
        }
        let mut resume = self
            .journal
            .ledger()?
            .stream_state_for_instance(&message.stream)
            == Some(NodeStreamState::FlushedClosed);
        // A retried close consumes no extra frame, including at full capacity.
        let close = message.operation == Operation::CloseFlushed && !resume;
        if message.operation == Operation::Deliver || close {
            // Each transition is bounded by the journal's 8 MiB sealed frame
            // ceiling. Keep retry space for existing pending checkpoints and
            // every new checkpoint in case hardware becomes unavailable. A
            // receipt or flush must not spend that future countersigning space.
            let events = message.entries.len().max(1);
            let possible_pending = message
                .entries
                .iter()
                .filter(|entry| matches!(entry, Entry::Checkpoint(_)))
                .count();
            let frames = self
                .pending()?
                .checked_add(possible_pending)
                .and_then(|pending| pending.checked_add(events))
                .ok_or(Refusal::Unavailable)?;
            ensure_journal_frame_capacity(&self.journal, self.max_journal_bytes, frames)?;
        }
        for entry in message.entries {
            if Instant::now() >= deadline || !(self.identity_valid)(self.clock.now()) {
                return Err(Refusal::Unavailable);
            }
            match entry {
                Entry::Receipt(receipt) => {
                    if resume {
                        self.journal
                            .resume_with_receipt(receipt, self.clock.now())?;
                    } else {
                        self.journal.append_receipt(receipt, self.clock.now())?;
                    }
                }
                Entry::Checkpoint(checkpoint) => {
                    if self.pending()? >= MAX_BATCH {
                        return Err(Refusal::Unavailable);
                    }
                    if resume {
                        self.journal.resume_with_checkpoint(
                            checkpoint,
                            self.manager,
                            self.clock.now(),
                        )?;
                    } else {
                        self.journal.submit_checkpoint(
                            checkpoint,
                            self.manager,
                            self.clock.now(),
                        )?;
                    }
                }
            }
            resume = false;
        }
        if close {
            if !(self.identity_valid)(self.clock.now()) {
                return Err(Refusal::Unavailable);
            }
            self.journal.close_stream_flushed(&message.stream)?;
        }
        // Reading head also refuses after an ambiguous persistence failure.
        self.journal.head()?;
        if self.position(&message.stream)? != expected
            || Instant::now() >= deadline
            || !(self.identity_valid)(self.clock.now())
        {
            return Err(Refusal::Unavailable);
        }
        canonical_bytes_of(&Ack {
            version: 1,
            operation: message.operation,
            stream: message.stream,
            request_sha256: sha256(bytes),
            durable: true,
            position: expected,
        })
        .map_err(|_| Refusal::Unavailable)
    }
}

enum Control {
    Request(Job),
    Wake,
}

/// Lock-free coalescing signal for `SIGHUP` enrolment reloads.
///
/// `pending` latches across a full request queue so a reload is never dropped
/// under backpressure, while `wake_queued` bounds unread `Control::Wake` items
/// in `jobs` to at most one so wakeups never displace admitted requests.
#[derive(Default)]
struct ReloadSignal {
    pending: AtomicBool,
    wake_queued: AtomicBool,
}

impl ReloadSignal {
    fn request(&self, jobs: &mpsc::SyncSender<Control>) {
        self.pending.store(true, Ordering::Release);
        if !self.wake_queued.swap(true, Ordering::AcqRel) && jobs.try_send(Control::Wake).is_err() {
            self.wake_queued.store(false, Ordering::Release);
        }
    }

    fn clear_wake(&self) {
        self.wake_queued.store(false, Ordering::Release);
    }

    fn take_pending(&self) -> bool {
        self.pending.swap(false, Ordering::AcqRel)
    }
}

struct Job {
    bytes: Bytes,
    deadline: Instant,
    reply: oneshot::Sender<Result<Vec<u8>, Refusal>>,
}

#[derive(Clone)]
struct Worker {
    jobs: mpsc::SyncSender<Control>,
    admission: Arc<tokio::sync::Semaphore>,
}

impl Worker {
    async fn request(&self, request: Request<Incoming>) -> Response<Full<Bytes>> {
        if request.method() != Method::POST
            || request
                .uri()
                .path_and_query()
                .is_none_or(|p| p.as_str() != PATH)
            || request.headers().get_all(CONTENT_TYPE).iter().count() != 1
            || request
                .headers()
                .get(CONTENT_TYPE)
                .is_none_or(|v| v != "application/json")
            || request.headers().contains_key(CONTENT_ENCODING)
        {
            return empty_response(StatusCode::BAD_REQUEST);
        }
        let Ok(_permit) = self.admission.clone().try_acquire_owned() else {
            return empty_response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Some(deadline) = Instant::now().checked_add(TIMEOUT) else {
            return empty_response(StatusCode::SERVICE_UNAVAILABLE);
        };
        let Ok(bytes) = read_limited_within(request.into_body(), MAX_REQUEST, deadline).await
        else {
            return empty_response(StatusCode::BAD_REQUEST);
        };
        let (reply, answer) = oneshot::channel();
        if self
            .jobs
            .try_send(Control::Request(Job {
                bytes,
                deadline,
                reply,
            }))
            .is_err()
        {
            return empty_response(StatusCode::SERVICE_UNAVAILABLE);
        }
        match tokio::time::timeout_at(deadline, answer).await {
            Ok(Ok(Ok(bytes))) => {
                let mut response = Response::new(Full::new(Bytes::from(bytes)));
                response.headers_mut().insert(
                    CONTENT_TYPE,
                    http::HeaderValue::from_static("application/json"),
                );
                response
            }
            Ok(Ok(Err(Refusal::Invalid))) => empty_response(StatusCode::FORBIDDEN),
            Err(_) | Ok(Err(_)) | Ok(Ok(Err(Refusal::Unavailable))) => {
                empty_response(StatusCode::SERVICE_UNAVAILABLE)
            }
        }
    }
}

const MAX_EXPORT_EVENTS_CEILING: usize = 1_000_000;
const MAX_EXPORT_BYTES_CEILING: usize = 512 * 1024 * 1024;

/// Run explicit initialization, validation, or the separate durable receiver process.
///
/// # Errors
/// Refuses unsafe files, missing custody, unenrolled streams, state rollback,
/// ambiguous tails, unsafe sockets and every failure to persist accepted data.
pub async fn run(args: Args) -> Result<()> {
    match args.command {
        Command::CheckConfig { config } => {
            Loaded::load(&config, true)?;
            Ok(())
        }
        Command::Initialize { config } => {
            let loaded = Loaded::load(&config, true)?;
            ensure!(
                loaded.file.minimum_head.is_none(),
                "initialization must not replace an existing minimum head"
            );
            loaded.directories.check()?;
            let mut journal = DurableAuditLedger::create(loaded.journal_config())?;
            loaded.register(&mut journal, &SystemClock)?;
            loaded.directories.check()?;
            let mut bytes = canonical_bytes_of(&journal.head()?)?;
            bytes.push(b'\n');
            std::io::stdout().lock().write_all(&bytes)?;
            Ok(())
        }
        Command::Serve { config } => serve(config).await,
        Command::Export {
            config,
            output,
            max_events,
            max_export_bytes,
        } => export_bounded(&config, &output, max_events, max_export_bytes),
        Command::InspectHead { config } => {
            let loaded = Loaded::load(&config, false)?;
            let minimum = loaded
                .file
                .minimum_head
                .context("head inspection requires an independently retained minimum_head")?;
            loaded.directories.check()?;
            let journal = DurableAuditLedger::open_read_only(loaded.journal_config(), minimum)?;
            let mut bytes = canonical_bytes_of(&journal.head()?)?;
            loaded.directories.check()?;
            bytes.push(b'\n');
            std::io::stdout().lock().write_all(&bytes)?;
            Ok(())
        }
    }
}

#[cfg(test)]
fn export(config: &std::path::Path, output: &std::path::Path) -> Result<()> {
    export_bounded(config, output, 100_000, 256 * 1024 * 1024)
}

fn export_bounded(
    config: &std::path::Path,
    output: &std::path::Path,
    max_events: usize,
    max_export_bytes: usize,
) -> Result<()> {
    ensure!(
        (1..=MAX_EXPORT_EVENTS_CEILING).contains(&max_events),
        "audit export --max-events must be between 1 and {MAX_EXPORT_EVENTS_CEILING}"
    );
    ensure!(
        (3..=MAX_EXPORT_BYTES_CEILING).contains(&max_export_bytes),
        "audit export --max-export-bytes must be between 3 and {MAX_EXPORT_BYTES_CEILING}"
    );
    let loaded = Loaded::load(config, false)?;
    let minimum = loaded
        .file
        .minimum_head
        .context("export requires an independently retained minimum_head")?;
    let parent = output.parent().context("export has no parent directory")?;
    ensure!(
        output.is_absolute()
            && output.file_name().is_some()
            && !output
                .components()
                .any(|p| matches!(p, std::path::Component::ParentDir)),
        "export requires an absolute new file path without traversal"
    );
    let directory = directories::Directory::open(parent, directories::Access::Private)?;
    loaded.directories.check()?;
    let journal = DurableAuditLedger::open_read_only(loaded.journal_config(), minimum)?;
    directory.publish(
        output.file_name().context("export has no filename")?,
        |file| {
            loaded.directories.check()?;
            journal.write_receipt_stream_bounded(file, max_events, max_export_bytes)?;
            loaded.directories.check()?;
            Ok(())
        },
    )
}

async fn serve(path: std::path::PathBuf) -> Result<()> {
    // Install SIGHUP before starting the writer thread so an early reload signal
    // cannot terminate the process via the kernel default action.
    let mut hangup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())?;
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let mut interrupt = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt())?;
    let loaded = Loaded::load(&path, true)?;
    let identity = loaded
        .identity
        .as_ref()
        .context("live audit identity unavailable")?
        .clone();
    let actor_identity = Arc::clone(&identity);
    let directories = Arc::clone(&loaded.directories);
    let minimum = loaded
        .file
        .minimum_head
        .context("serve requires an independently retained minimum_head")?;
    let policy = PeerCredPolicy {
        uid: loaded.file.processor_uid,
        gid: None,
    };
    let socket = loaded.file.socket.clone();
    let config_path = path;
    // Two slots cover the Semaphore(2)-admitted requests; the third holds the
    // single coalesced Control::Wake token bounded by ReloadSignal::wake_queued.
    let (jobs, inbox) = mpsc::sync_channel::<Control>(3);
    let reload_jobs = jobs.clone();
    let reload_signal = Arc::new(ReloadSignal::default());
    let writer_reload_signal = Arc::clone(&reload_signal);
    let (ready, started) = oneshot::channel::<Result<()>>();
    let thread = std::thread::Builder::new()
        .name("durable-audit-ledger".into())
        .spawn(move || {
            let Some(manager) = loaded.manager.as_ref() else {
                let _sent = ready.send(Err(anyhow::anyhow!("live audit custody is unavailable")));
                return;
            };
            if let Err(error) = loaded.directories.check() {
                let _sent = ready.send(Err(error));
                return;
            }
            let opened = DurableAuditLedger::open(loaded.journal_config(), minimum);
            let journal = match opened {
                Ok(mut journal) => match loaded.register(&mut journal, &SystemClock) {
                    Ok(()) => journal,
                    Err(error) => {
                        let _sent = ready.send(Err(error));
                        return;
                    }
                },
                Err(error) => {
                    let _sent = ready.send(Err(error.into()));
                    return;
                }
            };
            if ready.send(Ok(())).is_err() {
                return;
            }
            let mut receiver = Receiver {
                journal,
                members: &loaded.members,
                manager,
                clock: &SystemClock,
                max_journal_bytes: loaded.file.max_journal_bytes,
                identity_valid: &|now| {
                    loaded.directories.check().is_ok() && actor_identity.valid_at(now)
                },
            };
            let Some(mut next_retry) = Instant::now().checked_add(Duration::from_secs(10)) else {
                tracing::error!("audit retry clock is unavailable");
                return;
            };
            loop {
                if writer_reload_signal.take_pending() {
                    let now = SystemClock.now();
                    let reload = loaded
                        .reload_enrolments(&config_path, now)
                        .and_then(|chains| {
                            loaded.register_chains(&mut receiver.journal, &chains, now)
                        });
                    if let Err(error) = reload {
                        tracing::warn!(error = %error, "audit enrolment SIGHUP reload refused");
                    }
                }
                match inbox.recv_timeout(next_retry.saturating_duration_since(Instant::now())) {
                    Ok(Control::Request(job)) => {
                        let result = receiver.apply(&job.bytes, job.deadline);
                        let _sent = job.reply.send(result);
                    }
                    Ok(Control::Wake) => {
                        writer_reload_signal.clear_wake();
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
                if Instant::now() >= next_retry {
                    if receiver.retry_pending().is_err() {
                        tracing::warn!(
                            "audit checkpoint retry unavailable; pending evidence retained"
                        );
                    }
                    let Some(next) = Instant::now().checked_add(Duration::from_secs(10)) else {
                        tracing::error!("audit retry clock is unavailable");
                        break;
                    };
                    next_retry = next;
                }
            }
        })
        .context("start durable audit writer")?;
    started
        .await
        .context("audit writer stopped during startup")??;
    directories.check()?;
    let listener = UdsListener::bind(&socket, SocketMode::OwnerAndGroup)?;
    directories.check()?;
    let reloader = identity.source().spawn_reloader(Duration::from_secs(1));
    let sighup_task = tokio::spawn(async move {
        while hangup.recv().await.is_some() {
            reload_signal.request(&reload_jobs);
        }
    });
    let worker = Worker {
        jobs,
        admission: Arc::new(tokio::sync::Semaphore::new(2)),
    };
    let limits = ServerLimits {
        max_connections: 4,
        max_connections_per_peer: 4,
        request_timeout: TIMEOUT,
        ..ServerLimits::default()
    };
    let serving = worker.clone();
    let served = serve_uds(
        listener,
        policy,
        limits,
        move |request, _| {
            let worker = serving.clone();
            async move { worker.request(request).await }
        },
        async move {
            tokio::select! { _ = term.recv() => {}, _ = interrupt.recv() => {} }
        },
    )
    .await;
    reloader.abort();
    sighup_task.abort();
    served?;
    drop(worker);
    // In-flight requests are drained by serve_uds. Do not hang the async
    // runtime indefinitely if a filesystem or hardware call never returns.
    if !thread.is_finished() {
        let end = Instant::now()
            .checked_add(TIMEOUT)
            .context("audit shutdown clock is unavailable")?;
        while !thread.is_finished() && Instant::now() < end {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    if thread.is_finished() {
        if thread.join().is_err() {
            bail!("audit writer stopped unexpectedly");
        }
    } else {
        bail!("audit writer did not stop; do not replace it without fencing");
    }
    Ok(())
}

// Reuse the audit ledger's adversarial test authority, rather than introducing
// another test signer or weakening the production-only hardware loader.
#[cfg(test)]
#[path = "../../tatarus-audit-ledger/tests/common/mod.rs"]
mod test_world;

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::indexing_slicing)]

    use std::fs;
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};

    use tatarus_audit_ledger::chain::journal::{JournalConfig, JournalHead};
    use tatarus_audit_ledger::{CHECKPOINT_SCHEMA, CheckpointPayload, MerkleTree, ReplicaLimits};
    use tatarus_core::{ManualClock, Namespace};
    use tatarus_crypto::Secret;
    use tempfile::TempDir;

    use super::test_world::{AuditTestWorld, T0, default_pod_uid, sample_receipt_body, spiffe};
    use super::*;

    struct Fixture {
        world: AuditTestWorld,
        data: TempDir,
        head: TempDir,
        key: Secret<32>,
        members: BTreeSet<NodeInstanceId>,
        clock: ManualClock,
    }

    impl Fixture {
        fn new() -> Self {
            let data = TempDir::new().unwrap();
            let head = TempDir::new().unwrap();
            for dir in [&data, &head] {
                fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            }
            Self {
                world: AuditTestWorld::new(),
                data,
                head,
                key: Secret::random().unwrap(),
                members: BTreeSet::from([Self::stream()]),
                clock: ManualClock::new(T0),
            }
        }
        fn stream() -> NodeInstanceId {
            NodeInstanceId::new(spiffe("processor"), Some(default_pod_uid()))
        }
        fn config(&self) -> JournalConfig<'_> {
            JournalConfig {
                data_dir: self.data.path(),
                head_dir: self.head.path(),
                identity: self.world.ledger_id.clone(),
                partition: Namespace::parse("receipts").unwrap(),
                key: &self.key,
                roots: &self.world.roots,
                members: &self.members,
                limits: ReplicaLimits::DEFAULT,
            }
        }
        fn receiver<'a>(&'a self, journal: DurableAuditLedger<'a>) -> Receiver<'a> {
            Receiver {
                journal,
                members: &self.members,
                manager: &self.world.km,
                clock: &self.clock,
                max_journal_bytes: 1024 * 1024 * 1024,
                identity_valid: &|_| true,
            }
        }
    }

    fn message(operation: Operation, previous: Option<Head>, entries: Vec<Entry>) -> Vec<u8> {
        canonical_bytes_of(&Message {
            version: 1,
            operation,
            nonce: "ab".repeat(32),
            stream: Fixture::stream(),
            previous,
            entries,
        })
        .unwrap()
    }

    fn apply(receiver: &mut Receiver<'_>, bytes: &[u8]) -> Result<Ack, Refusal> {
        let deadline = Instant::now().checked_add(Duration::from_secs(30)).unwrap();
        let bytes = receiver.apply(bytes, deadline)?;
        Ok(parse_as(&bytes, &Limits::new(8192, 8, 64)).unwrap())
    }

    fn initial_evidence(signer: &dyn tatarus_crypto::Signer) -> (SignedReceipt, SignedCheckpoint) {
        let receipt = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            signer,
        )
        .unwrap()
        .0;
        let mut tree = MerkleTree::new();
        tree.push_leaf(&receipt.envelope.payload);
        let checkpoint = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.into(),
                node_id: spiffe("processor"),
                pod_uid: Some(default_pod_uid()),
                checkpoint_seq: 1,
                tree_size: 1,
                merkle_root: tree.root(),
                last_receipt_link_hash: Some(sha256(&receipt.envelope.payload)),
                signed_at: T0,
            },
            signer,
        )
        .unwrap();
        (receipt, checkpoint)
    }

    struct PendingEvidence<'a> {
        receiver: Receiver<'a>,
        minimum: JournalHead,
        first: SignedReceipt,
        signer: tatarus_crypto::SigningKey,
    }

    fn pending_evidence(fixture: &Fixture) -> PendingEvidence<'_> {
        let (_, signer, enrolled) = fixture.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(fixture.config()).unwrap();
        let minimum = journal.head().unwrap();
        journal.register_node_chain(enrolled.chain, T0).unwrap();
        let mut receiver = fixture.receiver(journal);
        let (first, checkpoint) = initial_evidence(&signer);
        fixture.world.km.set_unavailable(true);
        apply(
            &mut receiver,
            &message(
                Operation::Deliver,
                Some(Head {
                    receipts: 0,
                    checkpoints: 0,
                }),
                vec![Entry::Receipt(first.clone()), Entry::Checkpoint(checkpoint)],
            ),
        )
        .unwrap();
        assert_eq!(receiver.pending().unwrap(), 1);
        PendingEvidence {
            receiver,
            minimum,
            first,
            signer,
        }
    }

    #[test]
    fn a_receipt_cannot_spend_pending_retry_headroom_and_hardware_recovery_still_commits() {
        let fixture = Fixture::new();
        let PendingEvidence {
            mut receiver,
            minimum,
            first,
            signer,
        } = pending_evidence(&fixture);
        let before = receiver.journal.head().unwrap();
        // Model the exact admission boundary without filling a test journal
        // with hundreds of MiB: one existing retry fits, an extra append does not.
        receiver.max_journal_bytes = before
            .bytes
            .checked_add(MAX_JOURNAL_FRAME_BYTES)
            .and_then(|bytes| bytes.checked_add(1))
            .unwrap();
        let position = receiver.position(&Fixture::stream()).unwrap();
        let second = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 2, T0, None, None),
            Some(sha256(&first.envelope.payload)),
            &signer,
        )
        .unwrap()
        .0;
        assert!(matches!(
            apply(
                &mut receiver,
                &message(
                    Operation::Deliver,
                    Some(position),
                    vec![Entry::Receipt(second)]
                )
            ),
            Err(Refusal::Unavailable)
        ));
        assert_eq!(receiver.journal.head().unwrap(), before);
        assert_eq!(receiver.position(&Fixture::stream()).unwrap(), position);
        // Capacity pressure does not make the unchanged position unreadable.
        assert_eq!(
            apply(&mut receiver, &message(Operation::Position, None, vec![]))
                .unwrap()
                .position,
            position
        );
        fixture.world.km.set_unavailable(false);
        receiver.retry_pending().unwrap();
        assert_eq!(receiver.pending().unwrap(), 0);
        let countersigned = receiver
            .journal
            .ledger()
            .unwrap()
            .checkpoints_for_instance(&Fixture::stream())[0]
            .clone();
        assert!(matches!(
            countersigned.status,
            CheckpointStatus::Countersigned { .. }
        ));
        assert!(receiver.journal.head().unwrap().bytes <= receiver.max_journal_bytes);
        drop(receiver);
        let reopened = DurableAuditLedger::open(fixture.config(), minimum).unwrap();
        assert_eq!(
            reopened
                .ledger()
                .unwrap()
                .checkpoints_for_instance(&Fixture::stream())[0],
            countersigned
        );
    }

    #[test]
    fn a_checkpoint_cannot_create_pending_evidence_without_its_own_retry_headroom() {
        let fixture = Fixture::new();
        let (_, signer, enrolled) = fixture.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(fixture.config()).unwrap();
        journal.register_node_chain(enrolled.chain, T0).unwrap();
        let mut receiver = fixture.receiver(journal);
        let (receipt, checkpoint) = initial_evidence(&signer);
        apply(
            &mut receiver,
            &message(
                Operation::Deliver,
                Some(Head {
                    receipts: 0,
                    checkpoints: 0,
                }),
                vec![Entry::Receipt(receipt)],
            ),
        )
        .unwrap();
        let before = receiver.journal.head().unwrap();
        let position = receiver.position(&Fixture::stream()).unwrap();
        receiver.max_journal_bytes = before
            .bytes
            .checked_add(MAX_JOURNAL_FRAME_BYTES)
            .and_then(|bytes| bytes.checked_add(1))
            .unwrap();
        fixture.world.km.set_unavailable(true);
        assert!(matches!(
            apply(
                &mut receiver,
                &message(
                    Operation::Deliver,
                    Some(position),
                    vec![Entry::Checkpoint(checkpoint)]
                )
            ),
            Err(Refusal::Unavailable)
        ));
        assert_eq!(receiver.journal.head().unwrap(), before);
        assert_eq!(receiver.position(&Fixture::stream()).unwrap(), position);
        assert_eq!(receiver.pending().unwrap(), 0);
    }

    #[test]
    fn enrolment_rotation_preflight_keeps_existing_checkpoint_retry_headroom() {
        let fixture = Fixture::new();
        let PendingEvidence {
            mut receiver,
            minimum,
            ..
        } = pending_evidence(&fixture);
        let before = receiver.journal.head().unwrap();
        let tight = before
            .bytes
            .checked_add(MAX_JOURNAL_FRAME_BYTES)
            .and_then(|bytes| bytes.checked_add(1))
            .unwrap();
        let issued = T0.plus(Duration::from_secs(1));
        let (_, _, rotation) = fixture.world.enrol_node("processor", issued);
        assert!(
            tatarus_trust::verify_node_chain(&rotation.chain, &fixture.world.roots, issued).is_ok()
        );
        let write = |path: &std::path::Path, bytes: &[u8]| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        };
        let roots = tatarus_trust::TrustRootsDocument::new(
            fixture.world.roots.trust_domain().clone(),
            fixture.world.roots.version(),
            fixture.world.roots.custody(),
            fixture.world.roots.roots().to_vec(),
            fixture.world.roots.signers().to_vec(),
        )
        .to_canonical_bytes()
        .unwrap();
        let roots_file = fixture.data.path().join("rotation-roots.json");
        let key_file = fixture.data.path().join("rotation-sealing.key");
        write(&roots_file, &roots);
        write(&key_file, fixture.key.expose_secret());
        let configuration = serde_json::json!({
            "schema":"tatarusgate/audit-receiver/v1", "socket":fixture.data.path().join("receiver.sock"),
            "processor_uid":rustix::process::geteuid().as_raw().saturating_add(1),
            "identity":fixture.world.ledger_id, "partition":"receipts", "data_dir":fixture.data.path(),
            "head_dir":fixture.head.path(), "sealing_key":key_file, "trust_roots":roots_file,
            "trust_roots_sha256":sha256(&roots), "minimum_head":minimum,
            "max_journal_bytes":256 * 1024 * 1024_u64, "memory_budget_bytes":3 * 1024 * 1024 * 1024_u64,
            "max_receipts":1000, "max_checkpoints":1000, "members":[Fixture::stream()],
            "enrolments":[{"stream":Fixture::stream(),"chain":rotation.chain}]
        });
        let path = fixture.data.path().join("rotation-receiver.json");
        write(&path, &canonical_bytes_of(&configuration).unwrap());
        // The private registration path must reject capacity before it can
        // verify a new current certificate, invoke hardware or mutate state.
        // Archive loading reuses the real protected-file/configuration parser.
        let mut loaded = config::Loaded::load_at(&path, false, T0).unwrap();
        loaded.file.max_journal_bytes = tight;
        let error = loaded
            .register(&mut receiver.journal, &fixture.clock)
            .err()
            .unwrap()
            .to_string();
        assert!(error.contains("pending retry headroom"));
        assert_eq!(receiver.journal.head().unwrap(), before);
        assert_eq!(receiver.pending().unwrap(), 1);
        receiver.max_journal_bytes = tight;
        fixture.world.km.set_unavailable(false);
        receiver.retry_pending().unwrap();
        assert_eq!(receiver.pending().unwrap(), 0);
    }

    #[test]
    fn unchanged_startup_enrolment_keeps_pending_checkpoint_retry_headroom() {
        let fixture = Fixture::new();
        let (_, signer, enrolled) = fixture.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(fixture.config()).unwrap();
        let minimum = journal.head().unwrap();
        journal
            .register_node_chain(enrolled.chain.clone(), T0)
            .unwrap();
        let mut receiver = fixture.receiver(journal);
        let (first, checkpoint) = initial_evidence(&signer);
        fixture.world.km.set_unavailable(true);
        apply(
            &mut receiver,
            &message(
                Operation::Deliver,
                Some(Head {
                    receipts: 0,
                    checkpoints: 0,
                }),
                vec![Entry::Receipt(first), Entry::Checkpoint(checkpoint)],
            ),
        )
        .unwrap();
        assert_eq!(receiver.pending().unwrap(), 1);
        let before = receiver.journal.head().unwrap();
        let tight = before
            .bytes
            .checked_add(MAX_JOURNAL_FRAME_BYTES)
            .and_then(|bytes| bytes.checked_add(1))
            .unwrap();
        let write = |path: &std::path::Path, bytes: &[u8]| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        };
        let roots = tatarus_trust::TrustRootsDocument::new(
            fixture.world.roots.trust_domain().clone(),
            fixture.world.roots.version(),
            fixture.world.roots.custody(),
            fixture.world.roots.roots().to_vec(),
            fixture.world.roots.signers().to_vec(),
        )
        .to_canonical_bytes()
        .unwrap();
        let roots_file = fixture.data.path().join("restart-roots.json");
        let key_file = fixture.data.path().join("restart-sealing.key");
        write(&roots_file, &roots);
        write(&key_file, fixture.key.expose_secret());
        let configuration = serde_json::json!({
            "schema":"tatarusgate/audit-receiver/v1", "socket":fixture.data.path().join("receiver.sock"),
            "processor_uid":rustix::process::geteuid().as_raw().saturating_add(1),
            "identity":fixture.world.ledger_id, "partition":"receipts", "data_dir":fixture.data.path(),
            "head_dir":fixture.head.path(), "sealing_key":key_file, "trust_roots":roots_file,
            "trust_roots_sha256":sha256(&roots), "minimum_head":minimum,
            "max_journal_bytes":256 * 1024 * 1024_u64, "memory_budget_bytes":3 * 1024 * 1024 * 1024_u64,
            "max_receipts":1000, "max_checkpoints":1000, "members":[Fixture::stream()],
            "enrolments":[{"stream":Fixture::stream(),"chain":enrolled.chain}]
        });
        let path = fixture.data.path().join("restart-receiver.json");
        write(&path, &canonical_bytes_of(&configuration).unwrap());
        assert!(
            receiver
                .journal
                .records_active_chain(&enrolled.chain)
                .unwrap()
        );
        ensure_journal_frame_capacity(&receiver.journal, tight, 1).unwrap();
        assert!(ensure_journal_frame_capacity(&receiver.journal, tight, 2).is_err());
        let mut loaded = config::Loaded::load_at(&path, false, T0).unwrap();
        loaded.file.max_journal_bytes = tight;
        loaded
            .register(&mut receiver.journal, &fixture.clock)
            .unwrap();
        assert_eq!(receiver.journal.head().unwrap(), before);
        assert_eq!(receiver.pending().unwrap(), 1);
        receiver.max_journal_bytes = tight;
        fixture.world.km.set_unavailable(false);
        receiver.retry_pending().unwrap();
        assert_eq!(receiver.pending().unwrap(), 0);
    }

    #[test]
    fn durable_delivery_restart_and_original_signed_export_agree() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(f.config()).unwrap();
        let minimum = journal.head().unwrap();
        journal
            .register_node_chain(enrolled.chain.clone(), T0)
            .unwrap();
        let mut receiver = f.receiver(journal);
        let zero = Head {
            receipts: 0,
            checkpoints: 0,
        };
        assert_eq!(
            apply(&mut receiver, &message(Operation::Position, None, vec![]))
                .unwrap()
                .position,
            zero
        );
        let (receipt, _) = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap();
        let mut tree = MerkleTree::new();
        tree.push_leaf(&receipt.envelope.payload);
        let checkpoint = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.into(),
                node_id: spiffe("processor"),
                pod_uid: Some(default_pod_uid()),
                checkpoint_seq: 1,
                tree_size: 1,
                merkle_root: tree.root(),
                last_receipt_link_hash: Some(sha256(&receipt.envelope.payload)),
                signed_at: T0,
            },
            &signer,
        )
        .unwrap();
        let request = message(
            Operation::Deliver,
            Some(zero),
            vec![
                Entry::Receipt(receipt.clone()),
                Entry::Checkpoint(checkpoint),
            ],
        );
        let ack = apply(&mut receiver, &request).unwrap();
        assert!(ack.durable);
        assert_eq!(ack.request_sha256, sha256(&request));
        assert_eq!(
            ack.position,
            Head {
                receipts: 1,
                checkpoints: 1
            }
        );
        // The caller can lose the acknowledgement. A fresh process recovers the
        // exact durable prefix and refuses the old request's stale previous head.
        drop(receiver);
        let journal = DurableAuditLedger::open(f.config(), minimum).unwrap();
        let mut receiver = f.receiver(journal);
        assert_eq!(
            apply(&mut receiver, &message(Operation::Position, None, vec![]))
                .unwrap()
                .position,
            ack.position
        );
        assert!(matches!(
            apply(&mut receiver, &request),
            Err(Refusal::Invalid)
        ));
        let mut exported = Vec::new();
        receiver
            .journal
            .write_receipt_stream(&mut exported)
            .unwrap();
        let events: Vec<serde_json::Value> = serde_json::from_slice(&exported).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0]["kind"], "register");
        assert_eq!(events[1]["kind"], "receipt");
        assert_eq!(events[1]["value"], serde_json::to_value(&receipt).unwrap());
        apply(
            &mut receiver,
            &message(Operation::CloseFlushed, Some(ack.position), vec![]),
        )
        .unwrap();
        // A lost close acknowledgement is safe to retry.
        apply(
            &mut receiver,
            &message(Operation::CloseFlushed, Some(ack.position), vec![]),
        )
        .unwrap();
    }

    #[test]
    fn flushed_stream_resumes_only_with_valid_contiguous_evidence_and_replays() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(f.config()).unwrap();
        let minimum = journal.head().unwrap();
        journal.register_node_chain(enrolled.chain, T0).unwrap();
        let mut receiver = f.receiver(journal);
        let (first, checkpoint) = initial_evidence(&signer);
        let zero = Head {
            receipts: 0,
            checkpoints: 0,
        };
        let one = Head {
            receipts: 1,
            checkpoints: 0,
        };
        let close = message(Operation::CloseFlushed, Some(zero), vec![]);
        apply(&mut receiver, &close).unwrap();
        let closed = receiver.journal.head().unwrap();
        receiver.max_journal_bytes = closed.bytes;
        apply(&mut receiver, &close).unwrap();
        assert_eq!(receiver.journal.head().unwrap(), closed);
        receiver.max_journal_bytes = 1024 * 1024 * 1024;
        let mut invalid = first.clone();
        invalid.envelope.signatures.clear();
        let bad = message(
            Operation::Deliver,
            Some(zero),
            vec![Entry::Receipt(invalid)],
        );
        assert!(matches!(apply(&mut receiver, &bad), Err(Refusal::Invalid)));
        assert_eq!(receiver.journal.head().unwrap(), closed);
        assert_eq!(
            receiver
                .journal
                .ledger()
                .unwrap()
                .stream_state_for_instance(&Fixture::stream()),
            Some(NodeStreamState::FlushedClosed)
        );
        let delivery = message(Operation::Deliver, Some(zero), vec![Entry::Receipt(first)]);
        assert_eq!(apply(&mut receiver, &delivery).unwrap().position, one);
        apply(
            &mut receiver,
            &message(Operation::CloseFlushed, Some(one), vec![]),
        )
        .unwrap();
        drop(receiver);

        let mut receiver = f.receiver(DurableAuditLedger::open(f.config(), minimum).unwrap());
        let mut invalid = checkpoint.clone();
        invalid.envelope.signatures.clear();
        let bad = message(
            Operation::Deliver,
            Some(one),
            vec![Entry::Checkpoint(invalid)],
        );
        assert!(matches!(apply(&mut receiver, &bad), Err(Refusal::Invalid)));
        assert_eq!(
            receiver
                .journal
                .ledger()
                .unwrap()
                .stream_state_for_instance(&Fixture::stream()),
            Some(NodeStreamState::FlushedClosed)
        );
        let delivery = message(
            Operation::Deliver,
            Some(one),
            vec![Entry::Checkpoint(checkpoint)],
        );
        let position = apply(&mut receiver, &delivery).unwrap().position;
        assert_eq!(
            position,
            Head {
                receipts: 1,
                checkpoints: 1
            }
        );
        drop(receiver);
        let receiver = f.receiver(DurableAuditLedger::open(f.config(), minimum).unwrap());
        assert_eq!(receiver.position(&Fixture::stream()).unwrap(), position);
        let mut exported = Vec::new();
        receiver
            .journal
            .write_receipt_stream(&mut exported)
            .unwrap();
        let events: Vec<serde_json::Value> = serde_json::from_slice(&exported).unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[1]["kind"], "receipt");
    }

    #[test]
    fn malformed_or_cross_stream_batch_never_advances_the_head() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(f.config()).unwrap();
        journal.register_node_chain(enrolled.chain, T0).unwrap();
        let mut receiver = f.receiver(journal);
        let before = receiver.journal.head().unwrap();
        let zero = Head {
            receipts: 0,
            checkpoints: 0,
        };
        let receipt = SignedReceipt::sign(
            sample_receipt_body(&spiffe("foreign"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap()
        .0;
        let bad = message(
            Operation::Deliver,
            Some(zero),
            vec![Entry::Receipt(receipt)],
        );
        assert!(matches!(apply(&mut receiver, &bad), Err(Refusal::Invalid)));
        let ahead = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.into(),
                node_id: spiffe("processor"),
                pod_uid: Some(default_pod_uid()),
                checkpoint_seq: 1,
                tree_size: 1,
                merkle_root: sha256(b"unseen receipt"),
                last_receipt_link_hash: Some(sha256(b"unseen receipt")),
                signed_at: T0,
            },
            &signer,
        )
        .unwrap();
        assert!(matches!(
            apply(
                &mut receiver,
                &message(
                    Operation::Deliver,
                    Some(zero),
                    vec![Entry::Checkpoint(ahead)]
                )
            ),
            Err(Refusal::Invalid)
        ));
        let mut noncanonical = message(Operation::Position, None, vec![]);
        noncanonical.push(b' ');
        assert!(matches!(
            apply(&mut receiver, &noncanonical),
            Err(Refusal::Invalid)
        ));
        let mut unknown: serde_json::Value =
            serde_json::from_slice(&message(Operation::Position, None, vec![])).unwrap();
        unknown["admin"] = true.into();
        assert!(matches!(
            apply(&mut receiver, &canonical_bytes_of(&unknown).unwrap()),
            Err(Refusal::Invalid)
        ));
        assert_eq!(receiver.journal.head().unwrap(), before);
    }

    #[test]
    fn partial_signature_refusal_is_recoverable_but_ambiguous_storage_is_latched() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(f.config()).unwrap();
        journal.register_node_chain(enrolled.chain, T0).unwrap();
        let mut receiver = f.receiver(journal);
        let first = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap()
        .0;
        let mut second = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 2, T0, None, None),
            Some(sha256(&first.envelope.payload)),
            &signer,
        )
        .unwrap()
        .0;
        second.envelope.payload.push(b' ');
        assert!(matches!(
            apply(
                &mut receiver,
                &message(
                    Operation::Deliver,
                    Some(Head {
                        receipts: 0,
                        checkpoints: 0
                    }),
                    vec![Entry::Receipt(first), Entry::Receipt(second)]
                )
            ),
            Err(Refusal::Invalid)
        ));
        assert_eq!(
            apply(&mut receiver, &message(Operation::Position, None, vec![]))
                .unwrap()
                .position
                .receipts,
            1
        );
        // Break storage independently of the in-memory state. No positive durable
        // acknowledgement may follow an uncertain append, including position reads.
        fs::OpenOptions::new()
            .append(true)
            .open(f.data.path().join("audit.log"))
            .unwrap()
            .write_all(b"x")
            .unwrap();
        let (_, _, replacement) = f
            .world
            .enrol_node("processor", T0.plus(Duration::from_secs(1)));
        assert!(
            receiver
                .journal
                .register_node_chain(replacement.chain, T0.plus(Duration::from_secs(1)))
                .is_err()
        );
        assert!(matches!(
            apply(&mut receiver, &message(Operation::Position, None, vec![])),
            Err(Refusal::Unavailable)
        ));
    }

    #[test]
    fn deadline_capacity_and_unenrolled_stream_refuse_without_writing() {
        let f = Fixture::new();
        let journal = DurableAuditLedger::create(f.config()).unwrap();
        let mut receiver = f.receiver(journal);
        let before: JournalHead = receiver.journal.head().unwrap();
        let request = message(Operation::Position, None, vec![]);
        assert!(matches!(
            receiver.apply(&request, Instant::now()),
            Err(Refusal::Unavailable)
        ));
        let mut foreign: serde_json::Value = serde_json::from_slice(&request).unwrap();
        foreign["stream"]["node_id"] = spiffe("foreign").as_str().into();
        assert!(matches!(
            apply(&mut receiver, &canonical_bytes_of(&foreign).unwrap()),
            Err(Refusal::Invalid)
        ));
        receiver.max_journal_bytes = 0;
        assert!(matches!(
            apply(
                &mut receiver,
                &message(
                    Operation::CloseFlushed,
                    Some(Head {
                        receipts: 0,
                        checkpoints: 0
                    }),
                    vec![]
                )
            ),
            Err(Refusal::Unavailable)
        ));
        assert_eq!(receiver.journal.head().unwrap(), before);
    }

    #[test]
    fn live_identity_expiry_withholds_acknowledgements_and_checkpoint_work() {
        let f = Fixture::new();
        let journal = DurableAuditLedger::create(f.config()).unwrap();
        let mut receiver = f.receiver(journal);
        let before = receiver.journal.head().unwrap();
        let until = std::cell::Cell::new(T0.plus(Duration::from_secs(1)));
        let valid = |now| T0 <= now && now < until.get();
        receiver.identity_valid = &valid;
        let request = message(Operation::Position, None, vec![]);
        assert!(apply(&mut receiver, &request).is_ok());
        f.clock.set(until.get());
        assert!(matches!(
            apply(&mut receiver, &request),
            Err(Refusal::Unavailable)
        ));
        assert!(matches!(
            receiver.retry_pending(),
            Err(Refusal::Unavailable)
        ));
        assert_eq!(receiver.journal.head().unwrap(), before);
        // The production source pins the SPIFFE ID across a renewed certificate.
        until.set(T0.plus(Duration::from_secs(2)));
        assert!(apply(&mut receiver, &request).is_ok());
    }

    #[test]
    fn replacing_a_held_state_directory_withholds_acknowledgements_and_retries() {
        let f = Fixture::new();
        let directory =
            directories::Directory::open(f.data.path(), directories::Access::Private).unwrap();
        let journal = DurableAuditLedger::create(f.config()).unwrap();
        let mut receiver = f.receiver(journal);
        let valid = |_| directory.check().is_ok();
        receiver.identity_valid = &valid;
        let request = message(Operation::Position, None, vec![]);
        assert!(apply(&mut receiver, &request).is_ok());
        let before = receiver.journal.head().unwrap();
        fs::rename(f.data.path(), f.head.path().join("detached-data")).unwrap();
        fs::create_dir(f.data.path()).unwrap();
        fs::set_permissions(f.data.path(), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(
            apply(&mut receiver, &request),
            Err(Refusal::Unavailable)
        ));
        assert!(matches!(
            receiver.retry_pending(),
            Err(Refusal::Unavailable)
        ));
        assert_eq!(receiver.journal.head().unwrap(), before);
    }

    #[test]
    fn hardware_recovery_countersigns_already_acknowledged_pending_evidence() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(f.config()).unwrap();
        let minimum = journal.head().unwrap();
        journal.register_node_chain(enrolled.chain, T0).unwrap();
        let mut receiver = f.receiver(journal);
        let receipt = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap()
        .0;
        let mut tree = MerkleTree::new();
        tree.push_leaf(&receipt.envelope.payload);
        let checkpoint = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.into(),
                node_id: spiffe("processor"),
                pod_uid: Some(default_pod_uid()),
                checkpoint_seq: 1,
                tree_size: 1,
                merkle_root: tree.root(),
                last_receipt_link_hash: Some(sha256(&receipt.envelope.payload)),
                signed_at: T0,
            },
            &signer,
        )
        .unwrap();
        f.world.km.set_unavailable(true);
        let ack = apply(
            &mut receiver,
            &message(
                Operation::Deliver,
                Some(Head {
                    receipts: 0,
                    checkpoints: 0,
                }),
                vec![Entry::Receipt(receipt), Entry::Checkpoint(checkpoint)],
            ),
        )
        .unwrap();
        assert!(ack.durable);
        assert_eq!(receiver.pending().unwrap(), 1);
        f.world.km.set_unavailable(false);
        receiver.retry_pending().unwrap();
        assert_eq!(receiver.pending().unwrap(), 0);
        let countersigned = receiver
            .journal
            .ledger()
            .unwrap()
            .checkpoints_for_instance(&Fixture::stream())[0]
            .clone();
        assert!(matches!(
            countersigned.status,
            CheckpointStatus::Countersigned { .. }
        ));
        drop(receiver);
        let restored = DurableAuditLedger::open(f.config(), minimum).unwrap();
        assert_eq!(
            restored
                .ledger()
                .unwrap()
                .checkpoints_for_instance(&Fixture::stream())[0],
            countersigned
        );
    }

    #[test]
    fn archived_streams_export_without_live_certificates_or_hardware_and_never_overwrite() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut journal = DurableAuditLedger::create(f.config()).unwrap();
        let minimum = journal.head().unwrap();
        journal
            .register_node_chain(enrolled.chain.clone(), T0)
            .unwrap();
        let receipt = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap()
        .0;
        journal.append_receipt(receipt, T0).unwrap();
        drop(journal);
        let late = T0.plus(Duration::from_secs(365 * 24 * 60 * 60));
        assert!(tatarus_trust::verify_node_chain(&enrolled.chain, &f.world.roots, late).is_err());
        let write = |path: &std::path::Path, bytes: &[u8]| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        };
        let roots_file = f.data.path().join("roots.json");
        let roots = tatarus_trust::TrustRootsDocument::new(
            f.world.roots.trust_domain().clone(),
            f.world.roots.version(),
            f.world.roots.custody(),
            f.world.roots.roots().to_vec(),
            f.world.roots.signers().to_vec(),
        )
        .to_canonical_bytes()
        .unwrap();
        write(&roots_file, &roots);
        let key_file = f.data.path().join("sealing.key");
        write(&key_file, f.key.expose_secret());
        let configuration = serde_json::json!({
            "schema":"tatarusgate/audit-receiver/v1",
            "socket": f.data.path().join("ledger.sock"),
            "processor_uid": rustix::process::geteuid().as_raw().saturating_add(1),
            "identity": f.world.ledger_id,
            "partition":"receipts",
            "data_dir":f.data.path(), "head_dir":f.head.path(),
            "sealing_key":key_file, "trust_roots":roots_file, "trust_roots_sha256":sha256(&roots),
            "minimum_head": minimum, "max_journal_bytes":256 * 1024 * 1024_u64,
            "memory_budget_bytes":3 * 1024 * 1024 * 1024_u64,
            "max_receipts":1000, "max_checkpoints":1000,
            "members":[Fixture::stream()],
            "enrolments":[{"stream":Fixture::stream(),"chain":enrolled.chain}],
            "checkpoint_key":{"module":"/missing/hardware.so", "token_label":"retired", "pin_file":"/missing/pin"}
        });
        let path = f.data.path().join("receiver.json");
        write(&path, &canonical_bytes_of(&configuration).unwrap());
        let archive = config::Loaded::load_at(&path, false, late).unwrap();
        assert!(archive.manager.is_none());
        f.world.km.set_unavailable(true);
        let output = f.head.path().join("receipts.json");
        export(&path, &output).unwrap();
        let original = fs::read(&output).unwrap();
        let events: Vec<serde_json::Value> = serde_json::from_slice(&original).unwrap();
        assert_eq!(events.len(), 2);
        assert!(export(&path, &output).is_err());
        assert_eq!(fs::read(&output).unwrap(), original);
        let exposed = f.head.path().join("exposed");
        let private = exposed.join("private");
        fs::create_dir(&exposed).unwrap();
        fs::create_dir(&private).unwrap();
        fs::set_permissions(&exposed, fs::Permissions::from_mode(0o777)).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let refused = private.join("receipts.json");
        assert!(export(&path, &refused).is_err());
        assert!(!refused.exists());
        fs::set_permissions(&exposed, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = f.head.path().join("alias");
        std::os::unix::fs::symlink(&private, &alias).unwrap();
        assert!(export(&path, &alias.join("receipts.json")).is_err());
        assert!(!refused.exists());
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn unix_delivery_uses_real_peer_checks_and_commits_before_acknowledgement() {
        use tatarus_net::{UdsClient, read_limited};

        let f = Fixture::new();
        let socket = f.data.path().join("http.sock");
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let first = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap()
        .0;
        let second = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 2, T0, None, None),
            Some(sha256(&first.envelope.payload)),
            &signer,
        )
        .unwrap()
        .0;
        let (jobs, inbox) = mpsc::sync_channel::<Control>(1);
        let (ready, started) = oneshot::channel();
        // Only the custody provider and clock are fixtures. The HTTP handler,
        // Unix peer checks, bounded queues and encrypted journal are production code.
        let actor = std::thread::spawn(move || {
            let mut journal = DurableAuditLedger::create(f.config()).unwrap();
            journal.register_node_chain(enrolled.chain, T0).unwrap();
            let mut receiver = f.receiver(journal);
            ready.send(()).unwrap();
            while let Ok(Control::Request(job)) = inbox.recv() {
                let result = receiver.apply(&job.bytes, job.deadline);
                let _sent = job.reply.send(result);
            }
            drop(receiver);
            f
        });
        started.await.unwrap();
        let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
        let uid = rustix::process::geteuid().as_raw();
        let policy = PeerCredPolicy { uid, gid: None };
        let worker = Worker {
            jobs,
            admission: Arc::new(tokio::sync::Semaphore::new(2)),
        };
        let handler = worker.clone();
        let (stop, stopping) = oneshot::channel();
        let server = tokio::spawn(async move {
            serve_uds(
                listener,
                policy,
                ServerLimits::default(),
                move |request, _| {
                    let handler = handler.clone();
                    async move { handler.request(request).await }
                },
                async move {
                    let _stopped = stopping.await;
                },
            )
            .await
            .unwrap()
        });
        let client = UdsClient::new(&socket, policy);
        let zero = Head {
            receipts: 0,
            checkpoints: 0,
        };
        let delivery = message(Operation::Deliver, Some(zero), vec![Entry::Receipt(first)]);
        let request = |bytes: Vec<u8>, content_type| {
            Request::post(PATH)
                .header(CONTENT_TYPE, content_type)
                .body(Full::new(Bytes::from(bytes)))
                .unwrap()
        };
        let rejected = client
            .send(
                request(delivery.clone(), "text/plain"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(rejected.status(), StatusCode::BAD_REQUEST);
        read_limited(rejected.into_body(), 8192).await.unwrap();
        let response = client
            .send(
                request(delivery.clone(), "application/json"),
                Duration::from_secs(5),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let bytes = read_limited(response.into_body(), 8192).await.unwrap();
        let ack: Ack = parse_as(&bytes, &Limits::new(8192, 8, 64)).unwrap();
        assert!(ack.durable);
        assert_eq!(
            ack.position,
            Head {
                receipts: 1,
                checkpoints: 0
            }
        );
        assert_eq!(ack.request_sha256, sha256(&delivery));
        let wrong_peer = UdsClient::new(
            &socket,
            PeerCredPolicy {
                uid: uid ^ 1,
                gid: None,
            },
        );
        assert!(
            wrong_peer
                .send(
                    request(
                        message(
                            Operation::Deliver,
                            Some(ack.position),
                            vec![Entry::Receipt(second)]
                        ),
                        "application/json"
                    ),
                    Duration::from_secs(5)
                )
                .await
                .is_err()
        );
        stop.send(()).unwrap();
        server.await.unwrap();
        drop(worker);
        let f = actor.join().unwrap();
        // Reopen from a fresh process view: the positive ACK represented a
        // durable receipt, while the refused peer never delivered its mutation.
        let pin = tatarus_trust::VersionGuard::open(&f.head.path().join("audit-head"))
            .unwrap()
            .highest("audit-journal-v1", "tip")
            .unwrap()
            .unwrap();
        let journal = DurableAuditLedger::open(
            f.config(),
            JournalHead {
                bytes: pin.0,
                digest: pin.1,
            },
        )
        .unwrap();
        assert_eq!(
            journal
                .ledger()
                .unwrap()
                .chain_len_for_instance(&Fixture::stream()),
            1
        );
    }

    #[test]
    fn read_only_export_succeeds_alongside_live_writer_and_cleans_up_on_bound_overflow() {
        let f = Fixture::new();
        let (_, signer, enrolled) = f.world.enrol_node("processor", T0);
        let mut live_writer = DurableAuditLedger::create(f.config()).unwrap();
        let minimum = live_writer.head().unwrap();
        live_writer
            .register_node_chain(enrolled.chain.clone(), T0)
            .unwrap();
        let first = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 1, T0, None, None),
            None,
            &signer,
        )
        .unwrap()
        .0;
        let first_link = sha256(&first.envelope.payload);
        let second = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 2, T0, None, None),
            Some(first_link),
            &signer,
        )
        .unwrap()
        .0;
        let second_link = sha256(&second.envelope.payload);
        live_writer.append_receipt(first, T0).unwrap();
        live_writer.append_receipt(second, T0).unwrap();

        let write_private = |path: &std::path::Path, bytes: &[u8]| {
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .unwrap();
            file.write_all(bytes).unwrap();
        };
        let roots_file = f.data.path().join("roots.json");
        let roots = tatarus_trust::TrustRootsDocument::new(
            f.world.roots.trust_domain().clone(),
            f.world.roots.version(),
            f.world.roots.custody(),
            f.world.roots.roots().to_vec(),
            f.world.roots.signers().to_vec(),
        )
        .to_canonical_bytes()
        .unwrap();
        write_private(&roots_file, &roots);
        let key_file = f.data.path().join("sealing.key");
        write_private(&key_file, f.key.expose_secret());
        let configuration = serde_json::json!({
            "schema":"tatarusgate/audit-receiver/v1",
            "socket": f.data.path().join("ledger.sock"),
            "processor_uid": rustix::process::geteuid().as_raw().saturating_add(1),
            "identity": f.world.ledger_id,
            "partition":"receipts",
            "data_dir":f.data.path(),
            "head_dir":f.head.path(),
            "sealing_key":key_file,
            "trust_roots":roots_file,
            "trust_roots_sha256":sha256(&roots),
            "minimum_head": minimum,
            "max_journal_bytes":256 * 1024 * 1024_u64,
            "memory_budget_bytes":3 * 1024 * 1024 * 1024_u64,
            "max_receipts":1000,
            "max_checkpoints":1000,
            "members":[Fixture::stream()],
            "enrolments":[{"stream":Fixture::stream(),"chain":enrolled.chain}]
        });
        let cfg_path = f.data.path().join("receiver.json");
        write_private(&cfg_path, &canonical_bytes_of(&configuration).unwrap());

        let export_dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();

        // Overflowing --max-events or --max-export-bytes while live_writer holds
        // the exclusive writer lock must fail cleanly and leave zero tempfiles.
        let too_few_events = export_dir.path().join("too-few-events.json");
        assert!(export_bounded(&cfg_path, &too_few_events, 2, 1024 * 1024).is_err());
        assert!(fs::read_dir(export_dir.path()).unwrap().next().is_none());

        let too_few_bytes = export_dir.path().join("too-few-bytes.json");
        assert!(export_bounded(&cfg_path, &too_few_bytes, 100, 64).is_err());
        assert!(fs::read_dir(export_dir.path()).unwrap().next().is_none());

        // Within bounds, online read-only export succeeds while live_writer is still open!
        let online_out = export_dir.path().join("online.json");
        export_bounded(&cfg_path, &online_out, 10, 1024 * 1024).unwrap();
        let events: Vec<serde_json::Value> =
            serde_json::from_slice(&fs::read(&online_out).unwrap()).unwrap();
        // 1 node enrolment + 2 receipts = 3 exported stream events.
        assert_eq!(events.len(), 3);

        // Even if live_writer commits a third receipt AFTER open_read_only
        // captures its verified snapshot head, write_receipt_stream_bounded
        // authenticates the advancing head and exports the exact 3-event snapshot.
        let snapshot_reader = DurableAuditLedger::open_read_only(f.config(), minimum).unwrap();
        let third = SignedReceipt::sign(
            sample_receipt_body(&spiffe("processor"), 3, T0, None, None),
            Some(second_link),
            &signer,
        )
        .unwrap()
        .0;
        let mut prev_link = sha256(&third.envelope.payload);
        live_writer.append_receipt(third, T0).unwrap();
        let mut snapshot_bytes = Vec::new();
        snapshot_reader
            .write_receipt_stream_bounded(&mut snapshot_bytes, 10, 1024 * 1024)
            .unwrap();
        let snapshot_events: Vec<serde_json::Value> =
            serde_json::from_slice(&snapshot_bytes).unwrap();
        assert_eq!(snapshot_events.len(), 3);

        // Hammer concurrent live-writer appends while a reader repeatedly opens
        // read-only and streams verified snapshots to exercise head/length ordering.
        let mut more_receipts = Vec::new();
        for seq in 4..=28_u64 {
            let next = SignedReceipt::sign(
                sample_receipt_body(&spiffe("processor"), seq, T0, None, None),
                Some(prev_link),
                &signer,
            )
            .unwrap()
            .0;
            prev_link = sha256(&next.envelope.payload);
            more_receipts.push(next);
        }
        let f_ref = &f;
        let writer_done = AtomicBool::new(false);
        let done_ref = &writer_done;
        std::thread::scope(|scope| {
            let reader = scope.spawn(move || {
                let mut exports = 0_usize;
                while !done_ref.load(Ordering::Acquire) || exports < 8 {
                    let ro = DurableAuditLedger::open_read_only(f_ref.config(), minimum).unwrap();
                    let mut buf = Vec::new();
                    ro.write_receipt_stream_bounded(&mut buf, 100, 1024 * 1024)
                        .unwrap();
                    let decoded: Vec<serde_json::Value> = serde_json::from_slice(&buf).unwrap();
                    assert!(decoded.len() >= 4);
                    exports = exports.saturating_add(1);
                }
            });
            for receipt in more_receipts {
                live_writer.append_receipt(receipt, T0).unwrap();
            }
            writer_done.store(true, Ordering::Release);
            reader.join().unwrap();
        });
        drop(live_writer);
    }

    #[test]
    fn reload_signal_retains_and_coalesces_reloads_across_full_queue() {
        let (jobs, inbox) = mpsc::sync_channel::<Control>(2);
        let signal = ReloadSignal::default();
        let make_job = || {
            let (reply, _rx) = oneshot::channel();
            Control::Request(Job {
                bytes: Bytes::new(),
                deadline: Instant::now(),
                reply,
            })
        };

        // Fill both slots of a 2-slot queue so `try_send(Control::Wake)` hits `Full`.
        jobs.try_send(make_job()).unwrap();
        jobs.try_send(make_job()).unwrap();

        // Repeated SIGHUP notifications never block, roll back `wake_queued`, and
        // retain a single coalesced pending reload for the writer loop.
        signal.request(&jobs);
        signal.request(&jobs);
        signal.request(&jobs);
        assert!(!signal.wake_queued.load(Ordering::Acquire));
        assert!(signal.take_pending());
        assert!(!signal.take_pending());

        // With capacity available (matching the dedicated 3rd slot in `serve`),
        // repeated requests enqueue at most one `Control::Wake` token.
        let _first = inbox.recv().unwrap();
        let _second = inbox.recv().unwrap();
        signal.request(&jobs);
        signal.request(&jobs);
        assert!(matches!(inbox.try_recv(), Ok(Control::Wake)));
        assert!(matches!(inbox.try_recv(), Err(mpsc::TryRecvError::Empty)));
        signal.clear_wake();
        assert!(signal.take_pending());
        assert!(!signal.take_pending());
    }
}
