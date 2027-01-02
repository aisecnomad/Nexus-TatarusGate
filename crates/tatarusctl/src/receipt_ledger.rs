//! Authenticated local Unix-socket Audit Ledger receiver (`QL-8`, `QL-4`).
//!
//! Implements the v1 receipt-ledger delivery protocol (`POST /v1/receipt-ledger`,
//! documented in `docs/how-to/receipt-ledger-socket.md` and paired with
//! `tatarus-extproc-server`'s `SocketLedger`):
//!
//! - Authenticates the processor peer via kernel `SO_PEERCRED` (`--processor-uid`,
//!   refusing `0`, `65534`, or self-UID so the processor cannot self-attest).
//! - Verifies every delivered [`SignedReceipt`] and [`SignedCheckpoint`] against
//!   pinned [`TrustRoots`] and enrolled [`NodeChain`] certificates using
//!   [`AuditLedger`] (Ed25519 signature, canonical RFC 8785 payload, contiguous
//!   sequence, `prev_receipt_hash` chain, RFC 6962 Merkle root consistency, and
//!   split-view equivocation detection) without holding any `LedgerCheckpoint`
//!   root signing key inside the processor Pod.
//! - Persists every verified registration, receipt, checkpoint, and clean
//!   stream close into a hash-chained, mode `0600`, `O_NOFOLLOW`, `flock`-locked
//!   durable journal (`<state_dir>/ledger.v1.jsonl`) and calls `sync_data()`
//!   **before** returning `{"durable": true, ...}` in canonical RFC 8785 JSON.
//! - Provides `export` (producing verified `ReceiptEvent` JSON directly accepted
//!   by `tatarusctl reconcile-wal` for RC-9) and `verify` subcommands.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata};
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_TYPE};
use http::{Method, Request, Response, StatusCode};
use http_body_util::Full;
use hyper::body::Incoming;
use rustix::fs::{AtFlags, FileType, Mode, OFlags, fstat, open, openat, statat, unlinkat};
use serde::{Deserialize, Serialize};
use tatarus_audit_ledger::{
    AuditLedger, CheckpointPayload, NodeInstanceId, NodeRegistrationUndo, NodeStreamState,
    ReceiptEnvelopePayload, SignedCheckpoint, SignedReceipt,
};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Clock, KeyCustody, Sha256Digest, SpiffeId, SystemClock, UnixMillis};
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, Secret, sha256,
};
use tatarus_net::{
    PeerCredPolicy, ServerLimits, SocketMode, UdsListener, UdsPeer, empty_response, json_response,
    read_limited_within, serve_uds,
};
use tatarus_trust::{NodeChain, TrustRoots};
use tokio::signal::unix::{SignalKind, signal};
use tokio::time::Instant;

const PROTOCOL_PATH: &str = "/v1/receipt-ledger";
const MAX_REQUEST_BYTES: usize = 3 * 1024 * 1024;
const REQUEST_LIMITS: Limits = Limits::new(MAX_REQUEST_BYTES, 32, 8192);
const PAYLOAD_LIMITS: Limits = Limits::new(128 * 1024, 16, 4096);
const SMALL_FILE_LIMIT: usize = 1024 * 1024;
const MAX_BATCH_ENTRIES: usize = 16;
const NOBODY_UID: u32 = 65_534;

const JOURNAL_FILE: &str = "ledger.v1.jsonl";
const LOCK_FILE: &str = "ledger.lock";
const JOURNAL_HASH_DOMAIN: &[u8] = b"tatarusgate/receipt-ledger-journal/v1\0";
const DEFAULT_MAX_LEDGER_BYTES: u64 = 64 * 1024 * 1024;
const MAX_LEDGER_BYTES_CEILING: u64 = 256 * 1024 * 1024;
const MAX_JOURNAL_LINE_BYTES: usize = 256 * 1024;
const JOURNAL_LINE_LIMITS: Limits = Limits::new(MAX_JOURNAL_LINE_BYTES, 32, 4096);
const DEFAULT_MAX_EXPORT_EVENTS: u64 = 10_000;
const MAX_EXPORT_EVENTS_CEILING: u64 = 150_000;
const DEFAULT_MAX_EXPORT_BYTES: u64 = 16 * 1024 * 1024;
const MAX_EXPORT_BYTES_CEILING: u64 = 256 * 1024 * 1024;

#[derive(clap::Subcommand)]
pub(crate) enum Subcommand {
    /// Serve the v1 receipt-ledger Unix socket protocol with durable storage.
    Serve(ServeArgs),
    /// Verify the durable ledger and export a `ReceiptEvent` JSON array for `reconcile-wal`.
    Export(ExportArgs),
    /// Verify the durable ledger hash chain and signatures and print a summary.
    Verify(VerifyArgs),
}

#[derive(clap::Args)]
pub(crate) struct ServeArgs {
    /// Absolute path of the Unix domain socket to bind.
    #[arg(long)]
    socket: PathBuf,
    /// UID of the processor peer permitted to deliver receipts via `SO_PEERCRED`.
    /// Must not be root (0), nobody (65534), or this process's own UID.
    #[arg(long)]
    processor_uid: u32,
    /// Shared GID for cross-UID socket access (`0660`). Required because
    /// `--processor-uid` must differ from this process's UID.
    #[arg(long)]
    socket_group: Option<u32>,
    /// Private `0700` state directory holding `ledger.v1.jsonl` and `ledger.lock`.
    #[arg(long)]
    state_dir: PathBuf,
    /// Signed TrustRoots document path.
    #[arg(long)]
    trust_roots: PathBuf,
    /// Expected lowercase SHA-256 hex digest of `--trust-roots`.
    #[arg(long)]
    trust_roots_sha256: String,
    /// Enrolled processor `NodeChain` JSON file(s). May be passed more than once
    /// and reloaded live on `SIGHUP`.
    #[arg(long, required = true)]
    node_chain: Vec<PathBuf>,
    /// SPIFFE ID of this receipt-ledger receiver instance.
    #[arg(long)]
    ledger_identity: SpiffeId,
    /// Maximum size of `<state_dir>/ledger.v1.jsonl` in bytes (capped at 256 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_LEDGER_BYTES)]
    max_bytes: u64,
}

#[derive(clap::Args)]
pub(crate) struct ExportArgs {
    /// Private state directory holding `ledger.v1.jsonl`.
    #[arg(long)]
    state_dir: PathBuf,
    /// Signed TrustRoots document path.
    #[arg(long)]
    trust_roots: PathBuf,
    /// Expected lowercase SHA-256 hex digest of `--trust-roots`.
    #[arg(long)]
    trust_roots_sha256: String,
    /// SPIFFE ID used when instantiating `AuditLedger` for verification.
    #[arg(long)]
    ledger_identity: SpiffeId,
    /// New output file path for the verified `ReceiptEvent` JSON array (never overwritten).
    #[arg(long)]
    output: PathBuf,
    /// Maximum ledger size accepted during verification (capped at 256 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_LEDGER_BYTES)]
    max_bytes: u64,
    /// Maximum exported `ReceiptEvent` count (defaults to standard `reconcile-wal` 10,000; capped at 150,000).
    #[arg(long, default_value_t = DEFAULT_MAX_EXPORT_EVENTS)]
    max_events: u64,
    /// Maximum compact JSON export size in bytes (defaults to standard `reconcile-wal` 16 MiB; capped at 256 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_EXPORT_BYTES)]
    max_export_bytes: u64,
}

#[derive(clap::Args)]
pub(crate) struct VerifyArgs {
    /// Private state directory holding `ledger.v1.jsonl`.
    #[arg(long)]
    state_dir: PathBuf,
    /// Signed TrustRoots document path.
    #[arg(long)]
    trust_roots: PathBuf,
    /// Expected lowercase SHA-256 hex digest of `--trust-roots`.
    #[arg(long)]
    trust_roots_sha256: String,
    /// SPIFFE ID used when instantiating `AuditLedger` for verification.
    #[arg(long)]
    ledger_identity: SpiffeId,
    /// Maximum ledger size accepted during verification (capped at 256 MiB).
    #[arg(long, default_value_t = DEFAULT_MAX_LEDGER_BYTES)]
    max_bytes: u64,
}

/// Non-signing key manager: allows `AuditLedger::submit_checkpoint` to perform
/// full Ed25519 signature, Merkle root, equivocation, and pending-distance
/// verification while leaving checkpoints `PendingCountersignature` so no
/// `LedgerCheckpoint` root private key ever exists inside the processor Pod.
struct NoKeyManager;

impl KeyManager for NoKeyManager {
    fn custody(&self) -> KeyCustody {
        KeyCustody::Hardware
    }

    fn root_public_key(&self, _class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        Err(KeyManagerError::Unavailable)
    }

    fn sign_with_root(
        &self,
        _class: RootKeyClass,
        _caller: &SpiffeId,
        _message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        Err(KeyManagerError::Unavailable)
    }

    fn derive(
        &self,
        _master: DerivationMaster,
        _caller: &SpiffeId,
        _info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        Err(KeyManagerError::Unavailable)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Head {
    receipts: u64,
    checkpoints: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Operation {
    Position,
    Deliver,
    CloseFlushed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum WireEntry {
    Receipt(SignedReceipt),
    Checkpoint(SignedCheckpoint),
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireMessage {
    version: u8,
    operation: Operation,
    nonce: String,
    stream: NodeInstanceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous: Option<Head>,
    entries: Vec<WireEntry>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WireAck {
    version: u8,
    operation: Operation,
    stream: NodeInstanceId,
    request_sha256: Sha256Digest,
    durable: bool,
    position: Head,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "value",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum LedgerEvent {
    Register(NodeChain),
    Receipt(SignedReceipt),
    Checkpoint(SignedCheckpoint),
    CloseFlushed {
        stream: NodeInstanceId,
        position: Head,
    },
    Reopen {
        stream: NodeInstanceId,
        position: Head,
    },
}

/// Exact `ReceiptEvent` JSON schema consumed by `tatarusctl reconcile-wal`.
#[derive(Debug, Serialize)]
#[serde(tag = "kind", content = "value", rename_all = "snake_case")]
enum ExportReceiptEvent<'a> {
    Register(&'a NodeChain),
    Receipt(&'a SignedReceipt),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ChainedLedgerRecord {
    seq: u64,
    recorded_at: UnixMillis,
    event: LedgerEvent,
    prev_sha256: Sha256Digest,
    entry_sha256: Sha256Digest,
}

impl ChainedLedgerRecord {
    fn compute_hash(
        seq: u64,
        recorded_at: UnixMillis,
        event: &LedgerEvent,
        prev_sha256: &Sha256Digest,
    ) -> Result<Sha256Digest> {
        let canonical = canonical_bytes_of(&(seq, recorded_at, event))
            .map_err(|err| anyhow::anyhow!("canonicalize ledger record: {err}"))?;
        let mut preimage = Vec::with_capacity(
            JOURNAL_HASH_DOMAIN
                .len()
                .saturating_add(canonical.len())
                .saturating_add(32),
        );
        preimage.extend_from_slice(JOURNAL_HASH_DOMAIN);
        preimage.extend_from_slice(&canonical);
        preimage.extend_from_slice(prev_sha256.as_bytes());
        Ok(sha256(&preimage))
    }

    fn chain(
        seq: u64,
        recorded_at: UnixMillis,
        event: LedgerEvent,
        prev_sha256: Sha256Digest,
    ) -> Result<Self> {
        let entry_sha256 = Self::compute_hash(seq, recorded_at, &event, &prev_sha256)?;
        Ok(Self {
            seq,
            recorded_at,
            event,
            prev_sha256,
            entry_sha256,
        })
    }
}

#[derive(Debug)]
struct StoreState {
    ledger: AuditLedger,
    enrolled_streams: BTreeSet<NodeInstanceId>,
    registered_chains: Vec<NodeChain>,
    next_seq: u64,
    head_sha256: Sha256Digest,
    bytes: u64,
    max_bytes: u64,
    state_dir: File,
    owner: u32,
    journal_file: Option<File>,
    dir_synced: bool,
    poisoned: bool,
    _lock: File,
}

struct Receiver {
    roots: TrustRoots,
    clock: Arc<dyn Clock>,
    state: Mutex<StoreState>,
}

fn check_private_meta(meta: &Metadata, owner: u32, label: &str) -> Result<()> {
    ensure!(
        meta.uid() == owner && meta.mode() & 0o077 == 0,
        "{label} must be owned by UID {owner} and inaccessible to group/others"
    );
    Ok(())
}

fn read_nofollow_regular(path: &Path, limit: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).with_context(|| format!("inspect {}", path.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_file(),
        "{} must be a regular file, not a symlink",
        path.display()
    );
    let fd = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .with_context(|| format!("open {}", path.display()))?;
    let file = File::from(fd);
    let opened = file.metadata()?;
    ensure!(
        opened.dev() == meta.dev() && opened.ino() == meta.ino() && opened.is_file(),
        "{} changed while opening",
        path.display()
    );
    let mut bytes = Vec::new();
    let max_read = u64::try_from(limit).unwrap_or(u64::MAX).saturating_add(1);
    file.take(max_read).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= limit,
        "{} exceeds size limit",
        path.display()
    );
    Ok(bytes)
}

fn load_pinned_trust_roots(path: &Path, expected_hex: &str) -> Result<TrustRoots> {
    let expected = Sha256Digest::from_hex(expected_hex)
        .map_err(|_| anyhow::anyhow!("--trust-roots-sha256 must be 64 lowercase hex characters"))?;
    let raw = read_nofollow_regular(path, SMALL_FILE_LIMIT)?;
    TrustRoots::load(&raw, &expected)
        .with_context(|| format!("load pinned trust roots {}", path.display()))
}

fn load_node_chain(path: &Path) -> Result<NodeChain> {
    let raw = read_nofollow_regular(path, SMALL_FILE_LIMIT)?;
    let chain: NodeChain =
        parse_as(&raw, &Limits::new(SMALL_FILE_LIMIT, 16, 1024)).context("parse node chain")?;
    Ok(chain)
}

fn check_socket_parent(socket: &Path, own_uid: u32) -> Result<()> {
    ensure!(
        socket.is_absolute()
            && socket.file_name().is_some()
            && !socket.components().any(|c| c == Component::ParentDir)
            && !socket.as_os_str().as_encoded_bytes().contains(&0),
        "--socket must be a normalized absolute socket path"
    );
    let parent = socket
        .parent()
        .context("socket path must have a parent directory")?;
    let meta = fs::symlink_metadata(parent)
        .with_context(|| format!("inspect socket directory {}", parent.display()))?;
    ensure!(
        !meta.file_type().is_symlink() && meta.is_dir(),
        "socket parent {} must be a real directory, not a symlink",
        parent.display()
    );
    ensure!(
        meta.uid() == own_uid,
        "socket parent {} must be owned by UID {own_uid}",
        parent.display()
    );
    ensure!(
        meta.mode() & 0o022 == 0,
        "socket parent {} must not be group- or world-writable",
        parent.display()
    );
    Ok(())
}

struct LoadedJournal {
    ledger: AuditLedger,
    enrolled: BTreeSet<NodeInstanceId>,
    chains: Vec<NodeChain>,
    record_count: u64,
    next_seq: u64,
    head_sha256: Sha256Digest,
    bytes: u64,
    exists: bool,
    file_dev: u64,
    file_ino: u64,
}

// Keep the same directory open across validation, locking, journal replay,
// the first append and fsync. Reopening a path can cross a renamed parent.
fn open_directory(path: &Path) -> Result<File> {
    // Strip trailing slashes and "." that would otherwise defeat O_NOFOLLOW.
    let path: PathBuf = path.components().collect();
    open(
        &path,
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map(File::from)
    .with_context(|| format!("open directory {}", path.display()))
}

fn open_state_dir(path: &Path, owner: u32) -> Result<File> {
    let dir = open_directory(path)?;
    check_private_meta(&dir.metadata()?, owner, "state directory")?;
    Ok(dir)
}

fn open_and_fold_journal(
    state_dir: &File,
    owner: u32,
    max_bytes: u64,
    ledger_identity: SpiffeId,
    roots: &TrustRoots,
    now: UnixMillis,
    mut on_event: impl FnMut(&LedgerEvent) -> Result<()>,
) -> Result<LoadedJournal> {
    ensure!(
        max_bytes > 0 && max_bytes <= MAX_LEDGER_BYTES_CEILING,
        "--max-bytes must be between 1 and {MAX_LEDGER_BYTES_CEILING}"
    );
    let mut ledger = AuditLedger::new(ledger_identity);
    let mut enrolled = BTreeSet::new();
    let mut chains = Vec::new();
    let zero_hash = Sha256Digest::from_bytes([0u8; 32]);

    let meta = match statat(state_dir, JOURNAL_FILE, AtFlags::SYMLINK_NOFOLLOW) {
        Ok(meta) => meta,
        Err(rustix::io::Errno::NOENT) => {
            return Ok(LoadedJournal {
                ledger,
                enrolled,
                chains,
                record_count: 0,
                next_seq: 1,
                head_sha256: zero_hash,
                bytes: 0,
                exists: false,
                file_dev: 0,
                file_ino: 0,
            });
        }
        Err(err) => return Err(err).context("inspect ledger journal"),
    };
    ensure!(
        FileType::from_raw_mode(meta.st_mode) == FileType::RegularFile && meta.st_nlink == 1,
        "invalid ledger journal file"
    );
    let fd = openat(
        state_dir,
        JOURNAL_FILE,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .context("open ledger journal")?;
    let file = File::from(fd);
    let actual = fstat(&file)?;
    let opened = file.metadata()?;
    ensure!(
        actual.st_dev == meta.st_dev
            && actual.st_ino == meta.st_ino
            && opened.is_file()
            && opened.nlink() == 1
            && opened.len() <= max_bytes,
        "invalid ledger journal or file changed while opening"
    );
    check_private_meta(&opened, owner, "opened ledger journal")?;

    let mut reader = BufReader::new(file);
    let mut expected_seq: u64 = 1;
    let mut expected_prev = zero_hash;
    let mut total_bytes: u64 = 0;
    let mut record_count: u64 = 0;
    let mut line_buf = Vec::new();
    let max_line_read = u64::try_from(MAX_JOURNAL_LINE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(2);

    loop {
        line_buf.clear();
        let read = reader
            .by_ref()
            .take(max_line_read)
            .read_until(b'\n', &mut line_buf)?;
        if read == 0 {
            break;
        }
        total_bytes = total_bytes
            .checked_add(u64::try_from(read).unwrap_or(u64::MAX))
            .context("ledger byte count overflow")?;
        ensure!(total_bytes <= max_bytes, "ledger exceeds --max-bytes");
        ensure!(
            read <= MAX_JOURNAL_LINE_BYTES.saturating_add(1),
            "invalid ledger journal line length"
        );
        let Some(raw) = line_buf.strip_suffix(b"\n") else {
            bail!("truncated final line in ledger journal");
        };
        ensure!(
            !raw.is_empty() && raw.len() <= MAX_JOURNAL_LINE_BYTES,
            "invalid ledger journal line length"
        );
        let record: ChainedLedgerRecord = parse_as(raw, &JOURNAL_LINE_LIMITS)
            .map_err(|_| anyhow::anyhow!("corrupt canonical JSON in ledger journal"))?;
        let canonical = canonical_bytes_of(&record)
            .map_err(|_| anyhow::anyhow!("failed to canonicalize ledger journal record"))?;
        ensure!(
            canonical.as_slice() == raw,
            "non-canonical JSON in ledger journal"
        );
        ensure!(
            record.seq == expected_seq && record.prev_sha256 == expected_prev,
            "ledger journal sequence or prev_sha256 chain break at seq {}",
            record.seq
        );
        let expected_hash = ChainedLedgerRecord::compute_hash(
            record.seq,
            record.recorded_at,
            &record.event,
            &record.prev_sha256,
        )?;
        ensure!(
            record.entry_sha256 == expected_hash,
            "ledger journal entry checksum mismatch at seq {}",
            record.seq
        );

        match &record.event {
            LedgerEvent::Register(chain) => {
                let certified = ledger
                    .register_historical_node_chain(chain.clone(), roots, now)
                    .map_err(|err| anyhow::anyhow!("replay node chain failed: {err}"))?;
                enrolled.insert(NodeInstanceId::new(
                    certified.subject().clone(),
                    certified.pod_uid().cloned(),
                ));
                chains.push(chain.clone());
            }
            LedgerEvent::Receipt(receipt) => {
                ledger
                    .append_historical_receipt(receipt, roots, now)
                    .map_err(|err| anyhow::anyhow!("replay receipt failed: {err}"))?;
            }
            LedgerEvent::Checkpoint(checkpoint) => {
                ledger
                    .submit_checkpoint(checkpoint, roots, &NoKeyManager, record.recorded_at)
                    .map_err(|err| anyhow::anyhow!("replay checkpoint failed: {err}"))?;
            }
            LedgerEvent::CloseFlushed { stream, position } => {
                let actual = head_of(&ledger, stream)?;
                ensure!(
                    actual == *position,
                    "close_flushed position mismatch during replay"
                );
                ledger
                    .close_stream_flushed_instance(stream)
                    .map_err(|err| anyhow::anyhow!("replay close_flushed failed: {err}"))?;
            }
            LedgerEvent::Reopen { stream, position } => {
                let actual = head_of(&ledger, stream)?;
                ensure!(
                    actual == *position,
                    "reopen position mismatch during replay"
                );
                ledger
                    .reopen_stream_instance(stream)
                    .map_err(|err| anyhow::anyhow!("replay reopen failed: {err}"))?;
            }
        }
        on_event(&record.event)?;

        expected_prev = record.entry_sha256;
        expected_seq = expected_seq
            .checked_add(1)
            .context("ledger sequence overflow")?;
        record_count = record_count
            .checked_add(1)
            .context("ledger record count overflow")?;
    }

    ensure!(
        total_bytes == opened.len(),
        "ledger journal length mismatch"
    );
    Ok(LoadedJournal {
        ledger,
        enrolled,
        chains,
        record_count,
        next_seq: expected_seq,
        head_sha256: expected_prev,
        bytes: total_bytes,
        exists: true,
        file_dev: opened.dev(),
        file_ino: opened.ino(),
    })
}

fn head_of(ledger: &AuditLedger, stream: &NodeInstanceId) -> Result<Head> {
    let receipts = ledger.chain_len_for_instance(stream);
    let checkpoints = u64::try_from(ledger.checkpoints_for_instance(stream).len())
        .context("checkpoint count overflow")?;
    Ok(Head {
        receipts,
        checkpoints,
    })
}

impl StoreState {
    fn open(
        dir_path: &Path,
        owner: u32,
        max_bytes: u64,
        ledger_identity: SpiffeId,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<Self> {
        let state_dir = open_state_dir(dir_path, owner)?;
        let lock_fd = openat(
            &state_dir,
            LOCK_FILE,
            OFlags::RDWR | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .context("open ledger lock")?;
        let lock_file = File::from(lock_fd);
        let lock_meta = lock_file.metadata()?;
        check_private_meta(&lock_meta, owner, "ledger lock")?;
        ensure!(
            lock_meta.is_file() && lock_meta.nlink() == 1,
            "invalid ledger lock file"
        );
        lock_file
            .try_lock()
            .map_err(|_| anyhow::anyhow!("ledger state directory is already locked"))?;

        let LoadedJournal {
            ledger,
            enrolled: enrolled_streams,
            chains: registered_chains,
            record_count: _,
            next_seq,
            head_sha256,
            bytes,
            exists,
            file_dev,
            file_ino,
        } = open_and_fold_journal(
            &state_dir,
            owner,
            max_bytes,
            ledger_identity,
            roots,
            now,
            |_| Ok(()),
        )?;
        let (journal_file, dir_synced) = if exists {
            let fd = openat(
                &state_dir,
                JOURNAL_FILE,
                OFlags::WRONLY
                    | OFlags::APPEND
                    | OFlags::NOFOLLOW
                    | OFlags::NONBLOCK
                    | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .context("open journal writer")?;
            let file = File::from(fd);
            let meta = file.metadata()?;
            check_private_meta(&meta, owner, "ledger journal writer")?;
            ensure!(
                meta.dev() == file_dev
                    && meta.ino() == file_ino
                    && meta.is_file()
                    && meta.nlink() == 1
                    && meta.len() == bytes,
                "ledger journal changed while opening writer"
            );
            (Some(file), true)
        } else {
            (None, false)
        };

        Ok(Self {
            ledger,
            enrolled_streams,
            registered_chains,
            next_seq,
            head_sha256,
            bytes,
            max_bytes,
            state_dir,
            owner,
            journal_file,
            dir_synced,
            poisoned: false,
            _lock: lock_file,
        })
    }

    fn persist_events(
        &mut self,
        events: Vec<LedgerEvent>,
        now: UnixMillis,
        newly_enrolled: Vec<NodeInstanceId>,
        newly_registered_chains: Vec<NodeChain>,
    ) -> Result<(), StatusCode> {
        if self.poisoned {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        let mut buf = Vec::new();
        let mut seq = self.next_seq;
        let mut prev = self.head_sha256;

        for event in events {
            let record = ChainedLedgerRecord::chain(seq, now, event, prev)
                .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            let canonical =
                canonical_bytes_of(&record).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            if canonical.len() > MAX_JOURNAL_LINE_BYTES {
                return Err(StatusCode::BAD_REQUEST);
            }
            buf.extend_from_slice(&canonical);
            buf.push(b'\n');
            prev = record.entry_sha256;
            seq = seq.checked_add(1).ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        }

        let add_bytes = u64::try_from(buf.len()).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let new_total = self
            .bytes
            .checked_add(add_bytes)
            .ok_or(StatusCode::SERVICE_UNAVAILABLE)?;
        if new_total > self.max_bytes {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }

        // The pinned directory can be renamed without changing the locked
        // store, but loosening its permissions must stop new writes.
        if !self.state_dir.metadata().is_ok_and(|meta| {
            meta.is_dir() && check_private_meta(&meta, self.owner, "state directory").is_ok()
        }) {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if self.journal_file.is_none() {
            let fd = openat(
                &self.state_dir,
                JOURNAL_FILE,
                OFlags::WRONLY
                    | OFlags::CREATE
                    | OFlags::EXCL
                    | OFlags::APPEND
                    | OFlags::NOFOLLOW
                    | OFlags::CLOEXEC,
                Mode::RUSR | Mode::WUSR,
            )
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            let file = File::from(fd);
            if !file.metadata().is_ok_and(|meta| {
                check_private_meta(&meta, self.owner, "ledger journal").is_ok()
                    && meta.is_file()
                    && meta.nlink() == 1
            }) {
                drop(file);
                let _removed = unlinkat(&self.state_dir, JOURNAL_FILE, AtFlags::empty());
                self.poisoned = true;
                return Err(StatusCode::SERVICE_UNAVAILABLE);
            }
            self.dir_synced = false;
            self.journal_file = Some(file);
        }
        // Sync the directory entry before writing bytes so a directory fsync
        // failure can never leave seq 1 on disk while self.bytes remains 0.
        if !self.dir_synced {
            self.state_dir
                .sync_all()
                .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
            self.dir_synced = true;
        }
        let Some(file) = self.journal_file.as_mut() else {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        };
        let current = statat(&self.state_dir, JOURNAL_FILE, AtFlags::SYMLINK_NOFOLLOW)
            .map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        let opened = fstat(&*file).map_err(|_| StatusCode::SERVICE_UNAVAILABLE)?;
        if current.st_dev != opened.st_dev
            || current.st_ino != opened.st_ino
            || opened.st_nlink != 1
            || opened.st_uid != self.owner
            || opened.st_mode & 0o077 != 0
            || u64::try_from(opened.st_size).ok() != Some(self.bytes)
        {
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }
        if file.write_all(&buf).is_err() || file.sync_data().is_err() {
            if file
                .set_len(self.bytes)
                .and_then(|()| file.sync_data())
                .is_err()
            {
                self.poisoned = true;
                self.journal_file = None;
            }
            return Err(StatusCode::SERVICE_UNAVAILABLE);
        }

        // Durable write succeeded; publish in-memory metadata.
        self.enrolled_streams.extend(newly_enrolled);
        self.registered_chains.extend(newly_registered_chains);
        self.next_seq = seq;
        self.head_sha256 = prev;
        self.bytes = new_total;
        Ok(())
    }

    fn register_chains(
        &mut self,
        chains: Vec<NodeChain>,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<()> {
        let mut undos: Vec<NodeRegistrationUndo> = Vec::new();
        let mut newly_enrolled = Vec::new();
        let mut events = Vec::new();
        let mut added_chains = Vec::new();

        for chain in chains {
            let (certified, undo) =
                match self
                    .ledger
                    .register_node_chain_undoable(chain.clone(), roots, now)
                {
                    Ok(pair) => pair,
                    Err(err) => {
                        for u in undos.into_iter().rev() {
                            self.ledger.rollback_node_registration(u);
                        }
                        return Err(anyhow::anyhow!("register node chain failed: {err}"));
                    }
                };
            undos.push(undo);
            newly_enrolled.push(NodeInstanceId::new(
                certified.subject().clone(),
                certified.pod_uid().cloned(),
            ));
            if !self.registered_chains.contains(&chain) && !added_chains.contains(&chain) {
                events.push(LedgerEvent::Register(chain.clone()));
                added_chains.push(chain);
            }
        }
        if !events.is_empty()
            && let Err(code) = self.persist_events(events, now, newly_enrolled, added_chains)
        {
            for u in undos.into_iter().rev() {
                self.ledger.rollback_node_registration(u);
            }
            bail!("persist registered node chains failed ({code})");
        }
        Ok(())
    }
}

fn is_valid_nonce(nonce: &str) -> bool {
    nonce.len() == 64
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn handle_protocol(receiver: &Receiver, raw: &[u8]) -> Result<Vec<u8>, StatusCode> {
    let request_sha256 = sha256(raw);
    let msg: WireMessage = parse_as(raw, &REQUEST_LIMITS).map_err(|_| StatusCode::BAD_REQUEST)?;
    if msg.version != 1 || !is_valid_nonce(&msg.nonce) {
        return Err(StatusCode::BAD_REQUEST);
    }
    let canonical = canonical_bytes_of(&msg).map_err(|_| StatusCode::BAD_REQUEST)?;
    if canonical.as_slice() != raw {
        return Err(StatusCode::BAD_REQUEST);
    }

    let now = receiver.clock.now();
    let mut state = receiver
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !state.enrolled_streams.contains(&msg.stream) {
        return Err(StatusCode::FORBIDDEN);
    }
    let current =
        head_of(&state.ledger, &msg.stream).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let position = match msg.operation {
        Operation::Position => {
            if msg.previous.is_some() || !msg.entries.is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
            current
        }
        Operation::Deliver => {
            let Some(previous) = msg.previous else {
                return Err(StatusCode::BAD_REQUEST);
            };
            if previous != current {
                return Err(StatusCode::CONFLICT);
            }
            if msg.entries.is_empty() || msg.entries.len() > MAX_BATCH_ENTRIES {
                return Err(StatusCode::BAD_REQUEST);
            }
            let undo = state
                .ledger
                .stream_undo_point(&msg.stream)
                .ok_or(StatusCode::FORBIDDEN)?;
            let was_closed = state.ledger.stream_state_for_instance(&msg.stream)
                == Some(NodeStreamState::FlushedClosed);
            let applied: Result<(Head, Vec<LedgerEvent>), StatusCode> = (|| {
                let mut expected = current;
                let mut events =
                    Vec::with_capacity(msg.entries.len().saturating_add(usize::from(was_closed)));
                if was_closed {
                    state
                        .ledger
                        .reopen_stream_instance(&msg.stream)
                        .map_err(|_| StatusCode::CONFLICT)?;
                    events.push(LedgerEvent::Reopen {
                        stream: msg.stream.clone(),
                        position: current,
                    });
                }

                for entry in msg.entries {
                    match entry {
                        WireEntry::Receipt(receipt) => {
                            let payload: ReceiptEnvelopePayload =
                                parse_as(&receipt.envelope.payload, &PAYLOAD_LIMITS)
                                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                            if payload.body.instance_id() != msg.stream
                                || expected.receipts.checked_add(1) != Some(payload.body.seq)
                            {
                                return Err(StatusCode::CONFLICT);
                            }
                            state
                                .ledger
                                .append_receipt(&receipt, &receiver.roots, now)
                                .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
                            expected.receipts = payload.body.seq;
                            events.push(LedgerEvent::Receipt(receipt));
                        }
                        WireEntry::Checkpoint(checkpoint) => {
                            let payload: CheckpointPayload =
                                parse_as(&checkpoint.envelope.payload, &PAYLOAD_LIMITS)
                                    .map_err(|_| StatusCode::BAD_REQUEST)?;
                            if payload.instance_id() != msg.stream
                                || expected.checkpoints.checked_add(1)
                                    != Some(payload.checkpoint_seq)
                            {
                                return Err(StatusCode::CONFLICT);
                            }
                            state
                                .ledger
                                .submit_checkpoint(&checkpoint, &receiver.roots, &NoKeyManager, now)
                                .map_err(|_| StatusCode::UNPROCESSABLE_ENTITY)?;
                            expected.checkpoints = payload.checkpoint_seq;
                            events.push(LedgerEvent::Checkpoint(checkpoint));
                        }
                    }
                }
                let actual = head_of(&state.ledger, &msg.stream)
                    .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
                if actual != expected {
                    return Err(StatusCode::INTERNAL_SERVER_ERROR);
                }
                Ok((actual, events))
            })();
            let (actual, events) = match applied {
                Ok(pair) => pair,
                Err(status) => {
                    state.ledger.rollback_stream_to(&msg.stream, undo);
                    return Err(status);
                }
            };
            if let Err(status) = state.persist_events(events, now, Vec::new(), Vec::new()) {
                state.ledger.rollback_stream_to(&msg.stream, undo);
                return Err(status);
            }
            actual
        }
        Operation::CloseFlushed => {
            let Some(previous) = msg.previous else {
                return Err(StatusCode::BAD_REQUEST);
            };
            if previous != current || !msg.entries.is_empty() {
                return Err(StatusCode::BAD_REQUEST);
            }
            if state.ledger.stream_state_for_instance(&msg.stream)
                == Some(NodeStreamState::FlushedClosed)
            {
                current
            } else {
                if state.ledger.has_open_gap_for_instance(&msg.stream) {
                    return Err(StatusCode::CONFLICT);
                }
                state.persist_events(
                    vec![LedgerEvent::CloseFlushed {
                        stream: msg.stream.clone(),
                        position: current,
                    }],
                    now,
                    Vec::new(),
                    Vec::new(),
                )?;
                state
                    .ledger
                    .close_stream_flushed_instance(&msg.stream)
                    .map_err(|_| StatusCode::CONFLICT)?;
                current
            }
        }
    };

    let ack = WireAck {
        version: 1,
        operation: msg.operation,
        stream: msg.stream,
        request_sha256,
        durable: true,
        position,
    };
    canonical_bytes_of(&ack).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)
}

async fn handle_http(request: Request<Incoming>, receiver: Arc<Receiver>) -> Response<Full<Bytes>> {
    let (parts, body) = request.into_parts();
    if parts.method != Method::POST
        || parts.uri.path() != PROTOCOL_PATH
        || parts.uri.query().is_some()
    {
        return empty_response(StatusCode::NOT_FOUND);
    }
    if parts.headers.contains_key(CONTENT_ENCODING)
        || parts
            .headers
            .get(CONTENT_TYPE)
            .is_none_or(|value| value != "application/json")
    {
        return empty_response(StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
    let Some(deadline) = Instant::now().checked_add(Duration::from_secs(10)) else {
        return empty_response(StatusCode::SERVICE_UNAVAILABLE);
    };
    let Ok(bytes) = read_limited_within(body, MAX_REQUEST_BYTES, deadline).await else {
        return empty_response(StatusCode::PAYLOAD_TOO_LARGE);
    };
    tokio::task::spawn_blocking(move || match handle_protocol(&receiver, &bytes) {
        Ok(ack_bytes) => json_response(StatusCode::OK, ack_bytes),
        Err(status) => empty_response(status),
    })
    .await
    .unwrap_or_else(|_| empty_response(StatusCode::INTERNAL_SERVER_ERROR))
}

async fn terminate() {
    let mut term = signal(SignalKind::terminate()).ok();
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = async {
            if let Some(sig) = term.as_mut() {
                sig.recv().await;
            } else {
                std::future::pending::<()>().await;
            }
        } => {}
    }
}

pub(crate) async fn run(command: Subcommand) -> Result<()> {
    match command {
        Subcommand::Serve(args) => run_serve(args).await,
        Subcommand::Export(args) => run_export(args),
        Subcommand::Verify(args) => run_verify(args),
    }
}

async fn run_serve(args: ServeArgs) -> Result<()> {
    let own_uid = PeerCredPolicy::current_process()?.uid;
    ensure!(
        args.processor_uid != 0,
        "--processor-uid must not be root (0)"
    );
    ensure!(
        args.processor_uid != NOBODY_UID,
        "--processor-uid must not be nobody (65534)"
    );
    ensure!(
        args.processor_uid != own_uid,
        "--processor-uid must differ from the receipt-ledger receiver UID ({own_uid})"
    );
    ensure!(
        args.socket_group.is_some(),
        "--socket-group is required when --processor-uid differs from this process's UID"
    );
    ensure!(
        args.max_bytes > 0 && args.max_bytes <= MAX_LEDGER_BYTES_CEILING,
        "--max-bytes must be between 1 and {MAX_LEDGER_BYTES_CEILING}"
    );
    check_socket_parent(&args.socket, own_uid)?;

    let roots = load_pinned_trust_roots(&args.trust_roots, &args.trust_roots_sha256)?;
    let chains: Vec<NodeChain> = args
        .node_chain
        .iter()
        .map(|p| load_node_chain(p))
        .collect::<Result<Vec<_>>>()?;
    let clock: Arc<dyn Clock> = Arc::new(SystemClock);
    let now = clock.now();

    let mut state = StoreState::open(
        &args.state_dir,
        own_uid,
        args.max_bytes,
        args.ledger_identity,
        &roots,
        now,
    )?;
    state.register_chains(chains, &roots, now)?;

    let receiver = Arc::new(Receiver {
        roots,
        clock,
        state: Mutex::new(state),
    });

    // Live reload of enrolled node chains on SIGHUP so audit key rotation
    // succeeds without dropping the Unix socket.
    let reload_receiver = receiver.clone();
    let reload_paths = args.node_chain.clone();
    let mut sighup = signal(SignalKind::hangup()).context("install SIGHUP handler")?;
    let reload_task = tokio::spawn(async move {
        while sighup.recv().await.is_some() {
            let paths = reload_paths.clone();
            let target = reload_receiver.clone();
            let outcome = tokio::task::spawn_blocking(move || -> Result<()> {
                let loaded: Vec<NodeChain> = paths
                    .iter()
                    .map(|p| load_node_chain(p))
                    .collect::<Result<Vec<_>>>()?;
                let now = target.clock.now();
                let mut guard = target
                    .state
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                guard.register_chains(loaded, &target.roots, now)
            })
            .await;
            match outcome {
                Ok(Ok(())) => eprintln!("tatarusctl: reloaded receipt-ledger node chains"),
                Ok(Err(err)) => {
                    eprintln!("tatarusctl: refused receipt-ledger node chain reload: {err}");
                }
                Err(err) => {
                    eprintln!("tatarusctl: receipt-ledger reload task failed: {err}");
                }
            }
        }
    });

    let listener = UdsListener::bind(&args.socket, SocketMode::OwnerAndGroup)
        .with_context(|| format!("bind {}", args.socket.display()))?;
    if let Some(group) = args.socket_group {
        std::os::unix::fs::chown(&args.socket, None, Some(group))
            .with_context(|| format!("set group of {} to {group}", args.socket.display()))?;
    }
    eprintln!(
        "tatarusctl: receipt-ledger receiver listening on {}",
        args.socket.display()
    );
    let policy = PeerCredPolicy {
        uid: args.processor_uid,
        gid: None,
    };
    let handler = move |request: Request<Incoming>, _peer: UdsPeer| {
        let receiver = receiver.clone();
        async move { handle_http(request, receiver).await }
    };
    let report = serve_uds(
        listener,
        policy,
        ServerLimits::default(),
        handler,
        terminate(),
    )
    .await
    .context("receipt-ledger receiver")?;
    reload_task.abort();
    eprintln!(
        "tatarusctl: receipt-ledger receiver stopped, {} connections cut off",
        report.connections_cut_off
    );
    Ok(())
}

struct BoundedWriter<W> {
    inner: W,
    written: u64,
    limit: u64,
}

impl<W: Write> Write for BoundedWriter<W> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        let add = u64::try_from(buf.len())
            .map_err(|_| std::io::Error::other("export byte count overflow"))?;
        let next = self
            .written
            .checked_add(add)
            .ok_or_else(|| std::io::Error::other("export byte count overflow"))?;
        if next > self.limit {
            return Err(std::io::Error::other("export exceeds --max-export-bytes"));
        }
        let n = self.inner.write(buf)?;
        self.written = self
            .written
            .checked_add(u64::try_from(n).unwrap_or(u64::MAX))
            .ok_or_else(|| std::io::Error::other("export byte count overflow"))?;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn run_export(args: ExportArgs) -> Result<()> {
    ensure!(
        (1..=MAX_EXPORT_EVENTS_CEILING).contains(&args.max_events),
        "--max-events must be between 1 and {MAX_EXPORT_EVENTS_CEILING}"
    );
    ensure!(
        (1..=MAX_EXPORT_BYTES_CEILING).contains(&args.max_export_bytes),
        "--max-export-bytes must be between 1 and {MAX_EXPORT_BYTES_CEILING}"
    );
    let own_uid = PeerCredPolicy::current_process()?.uid;
    let roots = load_pinned_trust_roots(&args.trust_roots, &args.trust_roots_sha256)?;
    let now = SystemClock.now();
    let state_dir = open_state_dir(&args.state_dir, own_uid)?;
    let name = args
        .output
        .file_name()
        .context("export needs a file name")?;
    ensure!(
        args.output
            .as_os_str()
            .as_encoded_bytes()
            .ends_with(name.as_encoded_bytes()),
        "export destination must end with a file name"
    );
    let parent = args
        .output
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let parent = open_directory(parent)?;
    let fd = openat(
        &parent,
        name,
        OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .with_context(|| format!("create {}", args.output.display()))?;
    let file = File::from(fd);

    let outcome = (|| -> Result<u64> {
        let mut writer = BoundedWriter {
            inner: BufWriter::new(file),
            written: 0,
            limit: args.max_export_bytes,
        };
        writer.write_all(b"[")?;
        let mut exported: u64 = 0;
        open_and_fold_journal(
            &state_dir,
            own_uid,
            args.max_bytes,
            args.ledger_identity,
            &roots,
            now,
            |event| {
                let item = match event {
                    LedgerEvent::Register(chain) => ExportReceiptEvent::Register(chain),
                    LedgerEvent::Receipt(receipt) => ExportReceiptEvent::Receipt(receipt),
                    LedgerEvent::Checkpoint(_)
                    | LedgerEvent::CloseFlushed { .. }
                    | LedgerEvent::Reopen { .. } => return Ok(()),
                };
                exported = exported
                    .checked_add(1)
                    .context("export event count overflow")?;
                ensure!(
                    exported <= args.max_events,
                    "export exceeds --max-events ({})",
                    args.max_events
                );
                if exported > 1 {
                    writer.write_all(b",")?;
                }
                serde_json::to_writer(&mut writer, &item)?;
                Ok(())
            },
        )?;
        writer.write_all(b"]\n")?;
        writer.flush()?;
        let file = writer
            .inner
            .into_inner()
            .map_err(|err| anyhow::anyhow!("flush export writer: {}", err.error()))?;
        file.sync_all()?;
        parent.sync_all()?;
        Ok(exported)
    })();

    match outcome {
        Ok(exported) => {
            eprintln!(
                "tatarusctl: exported {exported} verified receipt stream events to {}",
                args.output.display()
            );
            Ok(())
        }
        Err(err) => {
            let _removed = unlinkat(&parent, name, AtFlags::empty());
            Err(err)
        }
    }
}

fn run_verify(args: VerifyArgs) -> Result<()> {
    let own_uid = PeerCredPolicy::current_process()?.uid;
    let roots = load_pinned_trust_roots(&args.trust_roots, &args.trust_roots_sha256)?;
    let now = SystemClock.now();
    let state_dir = open_state_dir(&args.state_dir, own_uid)?;
    let loaded = open_and_fold_journal(
        &state_dir,
        own_uid,
        args.max_bytes,
        args.ledger_identity,
        &roots,
        now,
        |_| Ok(()),
    )?;
    let mut streams = BTreeMap::new();
    let mut total_receipts: u64 = 0;
    let mut total_checkpoints: u64 = 0;
    for stream in &loaded.enrolled {
        let head = head_of(&loaded.ledger, stream)?;
        total_receipts = total_receipts.saturating_add(head.receipts);
        total_checkpoints = total_checkpoints.saturating_add(head.checkpoints);
        streams.insert(
            stream.to_string(),
            serde_json::json!({
                "receipts": head.receipts,
                "checkpoints": head.checkpoints,
            }),
        );
    }
    let head_sha256 = (loaded.record_count > 0).then(|| loaded.head_sha256.to_hex());
    let summary = serde_json::json!({
        "schema": "tatarusgate/receipt-ledger-summary/v1",
        "records": loaded.record_count,
        "receipts": total_receipts,
        "checkpoints": total_checkpoints,
        "operations": loaded.ledger.recorded_operation_ids().len(),
        "streams": streams,
        "head_sha256": head_sha256,
    });
    println!("{}", serde_json::to_string_pretty(&summary)?);
    Ok(())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use tatarus_audit_ledger::chain::RUNTIME_RECEIPT_SCHEMA;
    use tatarus_audit_ledger::{
        CHECKPOINT_SCHEMA, CheckpointPayload, ReceiptBody, ReceiptDecision,
    };
    use tatarus_core::{
        BackendName, EnforcementMode, OperationId, Outcome, PodUid, RuleId, Subject, ToolName,
        TraceId, TrustDomain, Txn,
    };
    use tatarus_crypto::{SignatureAlgorithm, SigningKey};
    use tatarus_net::UdsClient;
    use tatarus_trust::{
        CertificateRequest, NodeCertificateRequest, TrustRoot, TrustRootsDocument, WorkingKeyClass,
        issue_key_certificate, issue_node_certificate,
    };
    use tokio::sync::oneshot;

    struct EnrolmentKm {
        root: SigningKey,
        allowed: SpiffeId,
    }

    impl KeyManager for EnrolmentKm {
        fn custody(&self) -> KeyCustody {
            KeyCustody::Evaluation
        }

        fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
            if class == RootKeyClass::Enrolment {
                Ok(self.root.public_key())
            } else {
                Err(KeyManagerError::Unavailable)
            }
        }

        fn sign_with_root(
            &self,
            class: RootKeyClass,
            caller: &SpiffeId,
            message: &[u8],
        ) -> Result<Vec<u8>, KeyManagerError> {
            if class == RootKeyClass::Enrolment && caller == &self.allowed {
                self.root
                    .sign(message)
                    .map_err(|_| KeyManagerError::Unavailable)
            } else {
                Err(KeyManagerError::AccessDenied)
            }
        }

        fn derive(
            &self,
            _master: DerivationMaster,
            _caller: &SpiffeId,
            _info: &[&[u8]],
        ) -> Result<Secret<32>, KeyManagerError> {
            Err(KeyManagerError::Unavailable)
        }
    }

    pub(crate) struct Fixture {
        pub(crate) roots: TrustRoots,
        roots_bytes: Vec<u8>,
        pub(crate) node_chain: NodeChain,
        pub(crate) node_key: SigningKey,
        stream: NodeInstanceId,
        pub(crate) ledger_id: SpiffeId,
        pub(crate) now: UnixMillis,
    }

    pub(crate) fn fixture() -> Fixture {
        let now = SystemClock.now();
        let hour = Duration::from_secs(3600);
        let domain = TrustDomain::parse("tatarus.example").unwrap();
        let enrolment_id =
            SpiffeId::parse("spiffe://tatarus.example/ns/tatarus-system/sa/enrolment").unwrap();
        let node_id = SpiffeId::parse("spiffe://tatarus.example/ns/gateway/sa/processor").unwrap();
        let pod_uid = PodUid::parse("pod-proc-0").unwrap();
        let ledger_id =
            SpiffeId::parse("spiffe://tatarus.example/ns/audit/sa/receipt-ledger").unwrap();

        let enrolment_root = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_pub = enrolment_root.public_key();
        let km = EnrolmentKm {
            root: enrolment_root,
            allowed: enrolment_id.clone(),
        };
        let roots_doc = TrustRootsDocument::new(
            domain,
            1,
            KeyCustody::Evaluation,
            vec![TrustRoot {
                class: RootKeyClass::Enrolment,
                key: enrolment_pub,
                not_before: now.minus(hour.saturating_mul(2)),
                not_after: now.plus(hour.saturating_mul(12)),
            }],
            vec![],
        );
        let roots_bytes = roots_doc.to_canonical_bytes().unwrap();
        let roots = TrustRoots::load(&roots_bytes, &sha256(&roots_bytes)).unwrap();

        let enrolment_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let enrolment_cert = issue_key_certificate(
            &km,
            RootKeyClass::Enrolment,
            &enrolment_id,
            CertificateRequest {
                class: WorkingKeyClass::EnrolmentSigning,
                key: enrolment_key.public_key(),
                subject: enrolment_id.clone(),
                pod_uid: None,
                issued_at: now.minus(hour),
                not_before: now.minus(hour),
                not_after: now.plus(hour.saturating_mul(10)),
            },
        )
        .unwrap();

        let node_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let node_chain = issue_node_certificate(
            &enrolment_key,
            &enrolment_cert,
            NodeCertificateRequest {
                key: node_key.public_key(),
                subject: node_id.clone(),
                pod_uid: Some(pod_uid.clone()),
                issued_at: now.minus(Duration::from_secs(60)),
                not_before: now.minus(Duration::from_secs(60)),
                not_after: now.plus(hour.saturating_mul(8)),
            },
        )
        .unwrap();

        Fixture {
            roots,
            roots_bytes,
            node_chain,
            node_key,
            stream: NodeInstanceId::new(node_id, Some(pod_uid)),
            ledger_id,
            now,
        }
    }

    fn receipt_body(fix: &Fixture, seq: u64, op_byte: u8) -> ReceiptBody {
        let trace_hex = format!("{seq:032x}");
        ReceiptBody {
            schema: RUNTIME_RECEIPT_SCHEMA.to_owned(),
            node_id: fix.stream.node_id.clone(),
            pod_uid: fix.stream.pod_uid.clone(),
            seq,
            timestamp: fix.now,
            trace_id: TraceId::parse(&trace_hex).unwrap(),
            txn: Txn::from_random([0x11; 16]),
            sub: Subject::parse("usr_0123456789abcdef").unwrap(),
            actor: SpiffeId::parse("spiffe://tatarus.example/ns/agents/sa/agent").unwrap(),
            mode: EnforcementMode::Gateway,
            lower_assurance: false,
            backend: Some(BackendName::parse("records").unwrap()),
            tool: Some(ToolName::parse("get_record").unwrap()),
            tool_pin: Some(Sha256Digest::from_bytes([0x22; 32])),
            arguments_keyed_hash: Sha256Digest::from_bytes([0x33; 32]),
            policy_bundle_version: 1,
            deciding_rule: Some(RuleId::parse("default::permit-read").unwrap()),
            decision: ReceiptDecision::Allow,
            refusal_reason: None,
            operation_id: Some(OperationId::from_random([op_byte; 16])),
            dispatch_outcome: Some(Outcome::Committed),
            minted_jti: None,
            partition_mode: false,
        }
    }

    pub(crate) fn signed_receipt(
        fix: &Fixture,
        seq: u64,
        prev_hash: Option<Sha256Digest>,
        op_byte: u8,
    ) -> (SignedReceipt, Sha256Digest) {
        let body = receipt_body(fix, seq, op_byte);
        SignedReceipt::sign(body, prev_hash, &fix.node_key).unwrap()
    }

    #[tokio::test]
    async fn first_append_uses_the_locked_directory_even_if_its_path_changes() {
        let fix = fixture();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        let locked = dir.path().join("locked");
        let other = dir.path().join("other");
        for path in [&state, &other] {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
        }
        let owner = PeerCredPolicy::current_process().unwrap().uid;
        let mut store = StoreState::open(
            &state,
            owner,
            DEFAULT_MAX_LEDGER_BYTES,
            fix.ledger_id,
            &fix.roots,
            fix.now,
        )
        .unwrap();
        fs::rename(&state, &locked).unwrap();
        std::os::unix::fs::symlink(&other, &state).unwrap();
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            store
                .register_chains(vec![fix.node_chain.clone()], &fix.roots, fix.now)
                .is_err()
        );
        assert!(!locked.join(JOURNAL_FILE).exists());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        store
            .register_chains(vec![fix.node_chain], &fix.roots, fix.now)
            .unwrap();
        assert!(locked.join(JOURNAL_FILE).is_file());
        assert!(!other.join(JOURNAL_FILE).exists());
        assert!(open_state_dir(&state.join("."), owner).is_err());

        // A replaced journal name must never acknowledge a detached append.
        let original = locked.join("old-journal");
        fs::rename(locked.join(JOURNAL_FILE), &original).unwrap();
        fs::write(locked.join(JOURNAL_FILE), b"replacement").unwrap();
        let before = fs::read(&original).unwrap();
        assert_eq!(
            store.persist_events(
                vec![LedgerEvent::CloseFlushed {
                    stream: fix.stream,
                    position: Head {
                        receipts: 0,
                        checkpoints: 0
                    },
                }],
                fix.now,
                vec![],
                vec![],
            ),
            Err(StatusCode::SERVICE_UNAVAILABLE)
        );
        assert_eq!(fs::read(original).unwrap(), before);
    }

    #[tokio::test]
    async fn export_refuses_symlink_parents_and_never_replaces_existing_files() {
        let fix = fixture();
        let dir = tempfile::tempdir().unwrap();
        let state = dir.path().join("state");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let roots = dir.path().join("roots.json");
        fs::write(&roots, &fix.roots_bytes).unwrap();
        let export = |output| {
            run_export(ExportArgs {
                state_dir: state.clone(),
                trust_roots: roots.clone(),
                trust_roots_sha256: sha256(&fix.roots_bytes).to_hex(),
                ledger_identity: fix.ledger_id.clone(),
                output,
                max_bytes: DEFAULT_MAX_LEDGER_BYTES,
                max_events: DEFAULT_MAX_EXPORT_EVENTS,
                max_export_bytes: DEFAULT_MAX_EXPORT_BYTES,
            })
        };
        let alias = dir.path().join("alias");
        std::os::unix::fs::symlink(&state, &alias).unwrap();
        let existing = state.join("stream.json");
        assert!(export(alias.join("stream.json")).is_err());
        assert!(!existing.exists());
        assert!(export(state.join("stream.json/")).is_err());
        assert!(!existing.exists());
        assert!(export(state.join("nested/.")).is_err());
        assert!(export(state.join("nested/..")).is_err());
        assert!(!state.join("nested").exists());
        export(existing.clone()).unwrap();
        assert_eq!(fs::read(&existing).unwrap(), b"[]\n");
        fs::write(&existing, b"untouched").unwrap();
        assert!(export(existing.clone()).is_err());
        assert_eq!(fs::read(&existing).unwrap(), b"untouched");
    }

    #[tokio::test]
    async fn receipt_ledger_verifies_persists_resumes_and_exports_for_reconcile_wal() {
        let fix = fixture();
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state_dir)
            .unwrap();
        let owner = PeerCredPolicy::current_process().unwrap().uid;

        let mut store = StoreState::open(
            &state_dir,
            owner,
            DEFAULT_MAX_LEDGER_BYTES,
            fix.ledger_id.clone(),
            &fix.roots,
            fix.now,
        )
        .unwrap();
        store
            .register_chains(vec![fix.node_chain.clone()], &fix.roots, fix.now)
            .unwrap();
        let receiver = Arc::new(Receiver {
            roots: fix.roots.clone(),
            clock: Arc::new(SystemClock),
            state: Mutex::new(store),
        });

        let socket = dir.path().join("ledger.sock");
        let listener = UdsListener::bind(&socket, SocketMode::OwnerOnly).unwrap();
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let server = tokio::spawn(serve_uds(
            listener,
            PeerCredPolicy::current_process().unwrap(),
            ServerLimits::default(),
            {
                let receiver = receiver.clone();
                move |req, _peer| handle_http(req, receiver.clone())
            },
            async {
                drop(stop_rx.await);
            },
        ));

        let client = UdsClient::new(&socket, PeerCredPolicy::current_process().unwrap());
        let send_msg = |msg: &WireMessage| {
            let client = client.clone();
            let raw = canonical_bytes_of(msg).unwrap();
            let req_hash = sha256(&raw);
            async move {
                let req = Request::post(PROTOCOL_PATH)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Full::new(Bytes::from(raw)))
                    .unwrap();
                let resp = client.send(req, Duration::from_secs(5)).await.unwrap();
                let status = resp.status();
                let body = read_limited_within(
                    resp.into_body(),
                    8192,
                    Instant::now() + Duration::from_secs(5),
                )
                .await
                .unwrap();
                (status, body, req_hash)
            }
        };

        // 1. Query initial position -> (0, 0).
        let (status, body, req_hash) = send_msg(&WireMessage {
            version: 1,
            operation: Operation::Position,
            nonce: "a".repeat(64),
            stream: fix.stream.clone(),
            previous: None,
            entries: vec![],
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        let ack: WireAck = parse_as(&body, &Limits::new(8192, 8, 64)).unwrap();
        assert_eq!(canonical_bytes_of(&ack).unwrap().as_slice(), body.as_ref());
        assert!(ack.durable);
        assert_eq!(ack.request_sha256, req_hash);
        assert_eq!(
            ack.position,
            Head {
                receipts: 0,
                checkpoints: 0
            }
        );

        // 2. Deliver 2 receipts + 1 checkpoint verified over Merkle root.
        let (r1, h1) = signed_receipt(&fix, 1, None, 0x01);
        let (r2, h2) = signed_receipt(&fix, 2, Some(h1), 0x02);
        let mut ref_ledger = AuditLedger::new(fix.ledger_id.clone());
        ref_ledger
            .register_node_chain(fix.node_chain.clone(), &fix.roots, fix.now)
            .unwrap();
        ref_ledger.append_receipt(&r1, &fix.roots, fix.now).unwrap();
        ref_ledger.append_receipt(&r2, &fix.roots, fix.now).unwrap();
        let merkle_root = ref_ledger
            .current_merkle_root_for_instance(&fix.stream)
            .unwrap();
        let cp = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: fix.stream.node_id.clone(),
                pod_uid: fix.stream.pod_uid.clone(),
                checkpoint_seq: 1,
                tree_size: 2,
                merkle_root,
                last_receipt_link_hash: Some(h2),
                signed_at: fix.now,
            },
            &fix.node_key,
        )
        .unwrap();

        let (status, body, req_hash) = send_msg(&WireMessage {
            version: 1,
            operation: Operation::Deliver,
            nonce: "b".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 0,
                checkpoints: 0,
            }),
            entries: vec![
                WireEntry::Receipt(r1),
                WireEntry::Receipt(r2),
                WireEntry::Checkpoint(cp),
            ],
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        let ack: WireAck = parse_as(&body, &Limits::new(8192, 8, 64)).unwrap();
        assert_eq!(ack.request_sha256, req_hash);
        assert!(ack.durable);
        assert_eq!(
            ack.position,
            Head {
                receipts: 2,
                checkpoints: 1
            }
        );

        // 3. Adversarial: wrong `previous` head -> 409 Conflict.
        let (r3, _) = signed_receipt(&fix, 3, Some(h2), 0x03);
        let (status, _, _) = send_msg(&WireMessage {
            version: 1,
            operation: Operation::Deliver,
            nonce: "c".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 1,
                checkpoints: 1,
            }),
            entries: vec![WireEntry::Receipt(r3)],
        })
        .await;
        assert_eq!(status, StatusCode::CONFLICT);

        // 4. Adversarial: receipt signed by rogue unenrolled key -> 422 and zero mutation.
        let rogue_key = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        let (rogue_receipt, _) =
            SignedReceipt::sign(receipt_body(&fix, 3, 0x04), Some(h2), &rogue_key).unwrap();
        let (status, _, _) = send_msg(&WireMessage {
            version: 1,
            operation: Operation::Deliver,
            nonce: "d".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 2,
                checkpoints: 1,
            }),
            entries: vec![WireEntry::Receipt(rogue_receipt)],
        })
        .await;
        assert_eq!(status, StatusCode::UNPROCESSABLE_ENTITY);

        // 5. Adversarial: non-canonical JSON (extra whitespace) -> 400 Bad Request.
        let raw_non_canon = format!(
            " {} ",
            String::from_utf8(
                canonical_bytes_of(&WireMessage {
                    version: 1,
                    operation: Operation::Position,
                    nonce: "f".repeat(64),
                    stream: fix.stream.clone(),
                    previous: None,
                    entries: vec![],
                })
                .unwrap()
            )
            .unwrap()
        );
        let req = Request::post(PROTOCOL_PATH)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(raw_non_canon)))
            .unwrap();
        let resp = client.send(req, Duration::from_secs(5)).await.unwrap();
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // 6. Close flushed cleanly, and verify repeat CloseFlushed is idempotent (M3).
        let (status, body, _) = send_msg(&WireMessage {
            version: 1,
            operation: Operation::CloseFlushed,
            nonce: "e".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 2,
                checkpoints: 1,
            }),
            entries: vec![],
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        let ack: WireAck = parse_as(&body, &Limits::new(8192, 8, 64)).unwrap();
        assert!(ack.durable);
        assert_eq!(
            ack.position,
            Head {
                receipts: 2,
                checkpoints: 1
            }
        );
        let ledger_path = state_dir.join(JOURNAL_FILE);
        let size_after_close = fs::metadata(&ledger_path).unwrap().len();
        let (status, body, _) = send_msg(&WireMessage {
            version: 1,
            operation: Operation::CloseFlushed,
            nonce: "1".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 2,
                checkpoints: 1,
            }),
            entries: vec![],
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        let ack: WireAck = parse_as(&body, &Limits::new(8192, 8, 64)).unwrap();
        assert!(ack.durable);
        assert_eq!(fs::metadata(&ledger_path).unwrap().len(), size_after_close);

        stop_tx.send(()).ok();
        server.await.unwrap().unwrap();
        drop(receiver);

        // 7. H1: Restart receiver with same key; verify rejected bogus checkpoint leaves stream
        // FlushedClosed, then valid checkpoint + receipt reopen cleanly and replay durably.
        let mut restarted = StoreState::open(
            &state_dir,
            owner,
            DEFAULT_MAX_LEDGER_BYTES,
            fix.ledger_id.clone(),
            &fix.roots,
            fix.now,
        )
        .unwrap();
        assert_eq!(
            restarted.ledger.stream_state_for_instance(&fix.stream),
            Some(NodeStreamState::FlushedClosed)
        );
        restarted
            .register_chains(vec![fix.node_chain.clone()], &fix.roots, fix.now)
            .unwrap();
        assert_eq!(
            restarted.ledger.stream_state_for_instance(&fix.stream),
            Some(NodeStreamState::FlushedClosed)
        );
        let restarted_receiver = Arc::new(Receiver {
            roots: fix.roots.clone(),
            clock: Arc::new(SystemClock),
            state: Mutex::new(restarted),
        });
        let rogue_cp = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: fix.stream.node_id.clone(),
                pod_uid: fix.stream.pod_uid.clone(),
                checkpoint_seq: 2,
                tree_size: 2,
                merkle_root,
                last_receipt_link_hash: Some(h2),
                signed_at: fix.now,
            },
            &rogue_key,
        )
        .unwrap();
        let bad_cp_raw = canonical_bytes_of(&WireMessage {
            version: 1,
            operation: Operation::Deliver,
            nonce: "2".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 2,
                checkpoints: 1,
            }),
            entries: vec![WireEntry::Checkpoint(rogue_cp)],
        })
        .unwrap();
        assert_eq!(
            handle_protocol(&restarted_receiver, &bad_cp_raw),
            Err(StatusCode::UNPROCESSABLE_ENTITY)
        );
        assert_eq!(
            restarted_receiver
                .state
                .lock()
                .unwrap()
                .ledger
                .stream_state_for_instance(&fix.stream),
            Some(NodeStreamState::FlushedClosed)
        );

        let cp2 = SignedCheckpoint::sign(
            CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: fix.stream.node_id.clone(),
                pod_uid: fix.stream.pod_uid.clone(),
                checkpoint_seq: 2,
                tree_size: 2,
                merkle_root,
                last_receipt_link_hash: Some(h2),
                signed_at: fix.now,
            },
            &fix.node_key,
        )
        .unwrap();
        let cp2_raw = canonical_bytes_of(&WireMessage {
            version: 1,
            operation: Operation::Deliver,
            nonce: "3".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 2,
                checkpoints: 1,
            }),
            entries: vec![WireEntry::Checkpoint(cp2)],
        })
        .unwrap();
        assert!(handle_protocol(&restarted_receiver, &cp2_raw).is_ok());
        assert_eq!(
            restarted_receiver
                .state
                .lock()
                .unwrap()
                .ledger
                .stream_state_for_instance(&fix.stream),
            Some(NodeStreamState::Connected)
        );
        let (r3_ok, _) = signed_receipt(&fix, 3, Some(h2), 0x05);
        let r3_raw = canonical_bytes_of(&WireMessage {
            version: 1,
            operation: Operation::Deliver,
            nonce: "4".repeat(64),
            stream: fix.stream.clone(),
            previous: Some(Head {
                receipts: 2,
                checkpoints: 2,
            }),
            entries: vec![WireEntry::Receipt(r3_ok)],
        })
        .unwrap();
        assert!(handle_protocol(&restarted_receiver, &r3_raw).is_ok());
        drop(restarted_receiver);

        // 8. Reopen after restart, verify exact durable position, verify & export for reconcile-wal.
        let roots_path = dir.path().join("trust-roots.json");
        fs::write(&roots_path, &fix.roots_bytes).unwrap();
        let roots_sha = sha256(&fix.roots_bytes).to_hex();
        run_verify(VerifyArgs {
            state_dir: state_dir.clone(),
            trust_roots: roots_path.clone(),
            trust_roots_sha256: roots_sha.clone(),
            ledger_identity: fix.ledger_id.clone(),
            max_bytes: DEFAULT_MAX_LEDGER_BYTES,
        })
        .unwrap();

        let limited_events = dir.path().join("limited-events.json");
        assert!(
            run_export(ExportArgs {
                state_dir: state_dir.clone(),
                trust_roots: roots_path.clone(),
                trust_roots_sha256: roots_sha.clone(),
                ledger_identity: fix.ledger_id.clone(),
                output: limited_events.clone(),
                max_bytes: DEFAULT_MAX_LEDGER_BYTES,
                max_events: 2,
                max_export_bytes: DEFAULT_MAX_EXPORT_BYTES,
            })
            .is_err()
        );
        assert!(!limited_events.exists());

        let limited_bytes = dir.path().join("limited-bytes.json");
        assert!(
            run_export(ExportArgs {
                state_dir: state_dir.clone(),
                trust_roots: roots_path.clone(),
                trust_roots_sha256: roots_sha.clone(),
                ledger_identity: fix.ledger_id.clone(),
                output: limited_bytes.clone(),
                max_bytes: DEFAULT_MAX_LEDGER_BYTES,
                max_events: DEFAULT_MAX_EXPORT_EVENTS,
                max_export_bytes: 16,
            })
            .is_err()
        );
        assert!(!limited_bytes.exists());

        let export_path = dir.path().join("receipt-stream.json");
        run_export(ExportArgs {
            state_dir: state_dir.clone(),
            trust_roots: roots_path.clone(),
            trust_roots_sha256: roots_sha.clone(),
            ledger_identity: fix.ledger_id.clone(),
            output: export_path.clone(),
            max_bytes: DEFAULT_MAX_LEDGER_BYTES,
            max_events: DEFAULT_MAX_EXPORT_EVENTS,
            max_export_bytes: DEFAULT_MAX_EXPORT_BYTES,
        })
        .unwrap();
        let raw_export = fs::read(&export_path).unwrap();
        assert_eq!(raw_export.iter().filter(|b| **b == b'\n').count(), 1);
        let exported: serde_json::Value = serde_json::from_slice(&raw_export).unwrap();
        let arr = exported.as_array().unwrap();
        assert_eq!(arr.len(), 4); // 1 register + 3 receipts
        assert_eq!(arr[0]["kind"], "register");
        assert_eq!(arr[1]["kind"], "receipt");
        assert_eq!(arr[2]["kind"], "receipt");
        assert_eq!(arr[3]["kind"], "receipt");

        // 9. Adversarial: loose permissions (0644) on ledger.v1.jsonl fail closed.
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(
            StoreState::open(
                &state_dir,
                owner,
                DEFAULT_MAX_LEDGER_BYTES,
                fix.ledger_id.clone(),
                &fix.roots,
                fix.now,
            )
            .is_err()
        );
        fs::set_permissions(&ledger_path, fs::Permissions::from_mode(0o600)).unwrap();

        // 9. Adversarial: bit-flip tampering in ledger.v1.jsonl fails closed.
        let mut bytes = fs::read(&ledger_path).unwrap();
        let last_non_nl = bytes.len() - 2;
        bytes[last_non_nl] ^= 0x01;
        fs::write(&ledger_path, &bytes).unwrap();
        assert!(
            StoreState::open(
                &state_dir,
                owner,
                DEFAULT_MAX_LEDGER_BYTES,
                fix.ledger_id.clone(),
                &fix.roots,
                fix.now,
            )
            .is_err()
        );

        // 10. Adversarial: symlink at ledger.v1.jsonl fails closed.
        let decoy = dir.path().join("decoy.jsonl");
        fs::write(&decoy, b"").unwrap();
        fs::remove_file(&ledger_path).unwrap();
        std::os::unix::fs::symlink(&decoy, &ledger_path).unwrap();
        assert!(
            StoreState::open(
                &state_dir,
                owner,
                DEFAULT_MAX_LEDGER_BYTES,
                fix.ledger_id,
                &fix.roots,
                fix.now,
            )
            .is_err()
        );
    }
}
