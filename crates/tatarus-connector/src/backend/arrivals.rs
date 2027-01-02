//! Tamper-evident, append-only backend arrival attribution journal (`QL-15`).
//!
//! Records every accepted read and annotation handled by the backend store,
//! and each write it refused as full, stale or expired, independently of the
//! connector and gateway. The store also looks up here whether an operation
//! is used up:
//!
//! - The arrival timestamp (`arrived_at_unix_secs`, `arrived_at_subsec_ns`,
//!   `arrived_at_ms`) is stamped by the backend store's own clock, never copied
//!   from a caller header.
//! - Each record binds the verified operation, delegation transaction, canonical
//!   request digest, audience, forwarding gateway identity/pod/thumbprint,
//!   arrival kind (`read`, `annotation` or `refused`), and target record
//!   identifier.
//! - Entries are persisted in `<state_dir>/arrivals.v1.jsonl` (mode `0600`,
//!   `O_NOFOLLOW`, single hard link, owned by the backend UID) as canonical
//!   RFC 8785 JSON lines linked by a domain-separated SHA-256 hash chain.
//! - Stored separately from `records.v1` so high-volume reads never rewrite the
//!   record snapshot or expand its 16 MiB recovery bound.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::Path;
use std::sync::Arc;

use rustix::fs::{OFlags, fstat};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{OperationId, PodUid, ResourceUri, Sha256Digest, SpiffeId, Txn, UnixMillis};
use tatarus_crypto::sha256;

use super::BackendError;
use super::directory::StoreDir;
use crate::record::RecordId;

/// File name of the hash-chained arrival ledger inside `state_dir`.
pub const ARRIVAL_LOG_FILE: &str = "arrivals.v1.jsonl";

/// Default maximum serialized size of the arrival ledger (64 MiB).
pub const DEFAULT_MAX_ARRIVAL_BYTES: u64 = 64 * 1024 * 1024;

/// Hard upper bound for `--max-arrival-bytes` (256 MiB).
pub const MAX_ARRIVAL_BYTES_CEILING: u64 = 256 * 1024 * 1024;

const ARRIVAL_HASH_DOMAIN: &[u8] = b"tatarusgate/backend-arrival/v1\0";
const MAX_LINE_BYTES: usize = 4096;
const LINE_LIMITS: Limits = Limits::new(MAX_LINE_BYTES, 8, 64);

/// What the store did with an arrival.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArrivalKind {
    /// An admitted `get_record` read.
    Read,
    /// A newly committed `annotate_record` write.
    Annotation,
    /// A write the store refused as full, stale or expired. Nothing was
    /// committed, and its operation is used up all the same.
    Refused,
}

/// Verified attribution carried from the authenticated connector to the backend.
///
/// Every field is a strongly typed, canonically validated domain identifier or
/// digest. Raw credentials, bearer tokens, record bodies, and note text never
/// appear here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArrivalAttribution {
    /// Operation identifier bound to the access token and dispatch intent.
    pub operation: OperationId,
    /// Delegation transaction (`del-...`) of the authorized call.
    pub txn: Txn,
    /// SHA-256 digest of the canonical MCP request body (`body_sha256`).
    pub request_digest: Sha256Digest,
    /// Verified resource URI audience (`aud`) of the connector.
    pub audience: ResourceUri,
    /// Forwarding gateway SPIFFE ID authenticated on the connector mTLS peer.
    pub gateway: SpiffeId,
    /// Forwarding gateway Pod UID authenticated on the connector mTLS peer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub gateway_pod: Option<PodUid>,
    /// SHA-256 thumbprint of the forwarding gateway leaf certificate.
    pub gateway_thumbprint: Sha256Digest,
}

/// One admitted arrival stamped by the backend store's own clock.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArrivalRecord {
    /// Monotonic 1-based arrival sequence number in this backend store.
    pub seq: u64,
    /// Backend-observed Unix epoch seconds (I-JSON / RFC 8785 V9 safe).
    pub arrived_at_unix_secs: u64,
    /// Backend-observed nanosecond offset within `arrived_at_unix_secs` (`0..1_000_000_000`).
    pub arrived_at_subsec_ns: u32,
    /// Backend-observed Unix epoch timestamp in milliseconds (`Clock::now`).
    pub arrived_at_ms: UnixMillis,
    /// Whether this arrival was a read or a committed annotation.
    pub kind: ArrivalKind,
    /// Target record identifier.
    pub record: RecordId,
    /// Verified attribution from the authenticated connector.
    pub attribution: ArrivalAttribution,
}

impl ArrivalRecord {
    /// Exact backend-observed Unix epoch timestamp in nanoseconds.
    #[must_use]
    pub const fn arrived_at_ns(&self) -> u128 {
        (self.arrived_at_unix_secs as u128)
            .saturating_mul(1_000_000_000)
            .saturating_add(self.arrived_at_subsec_ns as u128)
    }
}

/// One hash-chained entry stored in `arrivals.v1.jsonl`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainedArrival {
    /// The backend-stamped arrival record.
    pub record: ArrivalRecord,
    /// `entry_sha256` of the preceding entry, or 32 zero bytes for `seq == 1`.
    pub prev_sha256: Sha256Digest,
    /// Domain-separated SHA-256 over canonical `record` bytes and `prev_sha256`.
    pub entry_sha256: Sha256Digest,
}

impl ChainedArrival {
    /// Compute the canonical domain-separated hash for an arrival entry.
    ///
    /// # Errors
    /// Returns an error if the record cannot be canonically serialized.
    pub fn compute_hash(
        record: &ArrivalRecord,
        prev_sha256: &Sha256Digest,
    ) -> Result<Sha256Digest, tatarus_canon::EncodeError> {
        let canonical = canonical_bytes_of(record)?;
        let mut preimage = Vec::with_capacity(
            ARRIVAL_HASH_DOMAIN
                .len()
                .saturating_add(canonical.len())
                .saturating_add(32),
        );
        preimage.extend_from_slice(ARRIVAL_HASH_DOMAIN);
        preimage.extend_from_slice(&canonical);
        preimage.extend_from_slice(prev_sha256.as_bytes());
        Ok(sha256(&preimage))
    }

    /// Build a newly chained entry for `record` following `prev_sha256`.
    ///
    /// # Errors
    /// Returns an error if canonical serialization fails.
    pub fn chain(
        record: ArrivalRecord,
        prev_sha256: Sha256Digest,
    ) -> Result<Self, tatarus_canon::EncodeError> {
        let entry_sha256 = Self::compute_hash(&record, &prev_sha256)?;
        Ok(Self {
            record,
            prev_sha256,
            entry_sha256,
        })
    }
}

fn parse_and_verify_stream(file: &File, max_bytes: u64) -> io::Result<(Vec<ChainedArrival>, u64)> {
    let mut reader = BufReader::new(file);
    let mut entries = Vec::new();
    let mut expected_seq: u64 = 1;
    let mut expected_prev = Sha256Digest::from_bytes([0u8; 32]);
    let mut total_bytes: u64 = 0;
    let mut line_buf = Vec::new();
    let max_line_read = u64::try_from(MAX_LINE_BYTES.saturating_add(2)).unwrap_or(u64::MAX);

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
            .ok_or_else(|| io::Error::other("arrival log byte count overflow"))?;
        if total_bytes > max_bytes {
            return Err(io::Error::other("arrival log exceeds configured limit"));
        }
        if read > MAX_LINE_BYTES.saturating_add(1) {
            return Err(io::Error::other("invalid arrival log line length"));
        }
        let Some(raw) = line_buf.strip_suffix(b"\n") else {
            return Err(io::Error::other(
                "truncated or oversized line in arrival log",
            ));
        };
        if raw.is_empty() || raw.len() > MAX_LINE_BYTES {
            return Err(io::Error::other("invalid arrival log line length"));
        }
        let entry: ChainedArrival = parse_as(raw, &LINE_LIMITS)
            .map_err(|_| io::Error::other("corrupt canonical JSON in arrival log"))?;
        let canonical = canonical_bytes_of(&entry)
            .map_err(|_| io::Error::other("failed to canonicalize arrival log entry"))?;
        if canonical.as_slice() != raw {
            return Err(io::Error::other("non-canonical arrival log entry"));
        }
        if entry.record.seq != expected_seq
            || entry.prev_sha256 != expected_prev
            || entry.record.arrived_at_subsec_ns >= 1_000_000_000
        {
            return Err(io::Error::other("arrival log chain sequence or link break"));
        }
        let expected_hash = ChainedArrival::compute_hash(&entry.record, &entry.prev_sha256)
            .map_err(|_| io::Error::other("failed to hash arrival log entry"))?;
        if entry.entry_sha256 != expected_hash {
            return Err(io::Error::other("arrival log entry checksum mismatch"));
        }
        expected_prev = entry.entry_sha256;
        expected_seq = expected_seq
            .checked_add(1)
            .ok_or_else(|| io::Error::other("arrival log sequence overflow"))?;
        entries.push(entry);
    }

    Ok((entries, total_bytes))
}

/// Verify an existing durable arrival log in `directory` offline without
/// modifying it. Returns an empty vector if `arrivals.v1.jsonl` has not been
/// created yet.
///
/// # Errors
/// Refuses symlinks, non-private permissions, wrong owner, truncated lines,
/// non-canonical JSON, broken sequence numbers, or tampered hash chains.
pub fn verify_arrival_log(
    directory: &Path,
    owner: u32,
    max_bytes: u64,
) -> io::Result<Vec<ChainedArrival>> {
    if max_bytes == 0 || max_bytes > MAX_ARRIVAL_BYTES_CEILING {
        return Err(io::Error::other("invalid max arrival log byte bound"));
    }
    let directory = StoreDir::open(directory, owner, false)?;
    read_log(&directory, max_bytes)
}

fn read_log(directory: &StoreDir, max_bytes: u64) -> io::Result<Vec<ChainedArrival>> {
    let Some((file, len)) = directory.read_file(ARRIVAL_LOG_FILE, max_bytes)? else {
        return Ok(Vec::new());
    };
    let (entries, verified_bytes) = parse_and_verify_stream(&file, max_bytes)?;
    if verified_bytes != len || directory.check_file(ARRIVAL_LOG_FILE, &file)? != len {
        return Err(io::Error::other("arrival log length mismatch"));
    }
    directory.check()?;
    Ok(entries)
}

fn size_after(used: u64, additional: usize, limit: u64) -> Result<u64, BackendError> {
    let additional = u64::try_from(additional).map_err(|_| BackendError::Full)?;
    used.checked_add(additional)
        .filter(|&size| size <= limit)
        .ok_or(BackendError::Full)
}

#[derive(Debug)]
struct DurableLog {
    directory: Arc<StoreDir>,
    file: Option<File>,
    dir_synced: bool,
    poisoned: bool,
    bytes: u64,
}

impl DurableLog {
    fn open(directory: Arc<StoreDir>, max_bytes: u64) -> io::Result<(Self, Vec<ChainedArrival>)> {
        let Some((read_file, len)) = directory.read_file(ARRIVAL_LOG_FILE, max_bytes)? else {
            return Ok((
                Self {
                    directory,
                    file: None,
                    dir_synced: false,
                    poisoned: false,
                    bytes: 0,
                },
                Vec::new(),
            ));
        };
        let (entries, verified_bytes) = parse_and_verify_stream(&read_file, max_bytes)?;
        if verified_bytes != len {
            return Err(io::Error::other("arrival log length mismatch"));
        }
        let append_file = directory.open_file(ARRIVAL_LOG_FILE, OFlags::WRONLY | OFlags::APPEND)?;
        // Hold the read descriptor until both opens can be compared. A
        // replaced file cannot reuse a still-open inode.
        let read_meta = fstat(&read_file)?;
        let opened = fstat(&append_file)?;
        if opened.st_dev != read_meta.st_dev
            || opened.st_ino != read_meta.st_ino
            || directory.check_file(ARRIVAL_LOG_FILE, &append_file)? != len
        {
            return Err(io::Error::other("arrival log changed while opening writer"));
        }
        Ok((
            Self {
                directory,
                file: Some(append_file),
                dir_synced: true,
                poisoned: false,
                bytes: len,
            },
            entries,
        ))
    }

    // An open descriptor alone cannot attest that the next append will
    // reach the file inspected by a reader or reopened after a restart.
    fn check_live(&self) -> io::Result<()> {
        if self.poisoned {
            return Err(io::Error::other("arrival log requires recovery"));
        }
        self.directory.check()?;
        match &self.file {
            Some(file) if self.directory.check_file(ARRIVAL_LOG_FILE, file)? == self.bytes => {
                Ok(())
            }
            None if self.directory.inspect(ARRIVAL_LOG_FILE)?.is_none() => Ok(()),
            _ => Err(io::Error::other("arrival log changed while open")),
        }
    }

    fn append(&mut self, line: &[u8], max_bytes: u64) -> Result<(), BackendError> {
        self.check_live().map_err(|_| BackendError::Unavailable)?;
        let new_bytes = size_after(self.bytes, line.len(), max_bytes)?;
        if self.file.is_none() {
            let file = self
                .directory
                .open_file(
                    ARRIVAL_LOG_FILE,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::APPEND,
                )
                .map_err(|_| BackendError::Unavailable)?;
            self.dir_synced = false;
            self.file = Some(file);
            self.check_live().map_err(|_| BackendError::Unavailable)?;
        }
        // Sync the directory entry before writing bytes so a directory fsync
        // failure can never leave seq 1 on disk while self.bytes remains 0.
        if !self.dir_synced {
            self.directory
                .file
                .sync_all()
                .map_err(|_| BackendError::Unavailable)?;
            self.dir_synced = true;
        }
        let Some(file) = self.file.as_mut() else {
            return Err(BackendError::Unavailable);
        };
        if file.write_all(line).is_err() || file.sync_data().is_err() {
            if file
                .set_len(self.bytes)
                .and_then(|()| file.sync_data())
                .is_err()
            {
                self.poisoned = true;
                self.file = None;
            }
            return Err(BackendError::Unavailable);
        }
        self.bytes = new_bytes;
        if self.check_live().is_err() {
            self.poisoned = true;
            return Err(BackendError::Unavailable);
        }
        Ok(())
    }
}

/// Un-flushed annotation arrival metadata persisted atomically in `records.v1`
/// so a crash or transient arrival-log failure never drops attribution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PendingArrival {
    pub(super) arrived_at_unix_secs: u64,
    pub(super) arrived_at_subsec_ns: u32,
    pub(super) arrived_at_ms: UnixMillis,
    pub(super) record: RecordId,
    pub(super) attribution: ArrivalAttribution,
}

fn continuation(entries: &[ChainedArrival]) -> (u64, Sha256Digest) {
    entries.last().map_or_else(
        || (1, Sha256Digest::from_bytes([0u8; 32])),
        |last| (last.record.seq.saturating_add(1), last.entry_sha256),
    )
}

/// In-memory and optional durable arrival book owned by `MemoryBackend`.
#[derive(Debug)]
pub(super) struct ArrivalBook {
    /// Populated only for non-durable in-memory stores; durable stores keep
    /// O(1) RAM and read directly from `arrivals.v1.jsonl` when inspected.
    entries: Vec<ChainedArrival>,
    memory_bytes: u64,
    next_seq: u64,
    head_sha256: Sha256Digest,
    max_bytes: u64,
    durable: Option<DurableLog>,
    /// The operations that are used up: those of every entry, and of the
    /// refused writes it could not write.
    operations: BTreeSet<OperationId>,
}

impl ArrivalBook {
    pub(super) fn memory(max_bytes: u64) -> Self {
        Self {
            entries: Vec::new(),
            memory_bytes: 0,
            next_seq: 1,
            head_sha256: Sha256Digest::from_bytes([0u8; 32]),
            max_bytes: max_bytes.min(MAX_ARRIVAL_BYTES_CEILING),
            durable: None,
            operations: BTreeSet::new(),
        }
    }

    /// Whether `operation` is used up.
    pub(super) fn spent(&self, operation: &OperationId) -> bool {
        self.operations.contains(operation)
    }

    /// Uses `operation` up until this process ends, whether or not an entry
    /// for it can be written.
    pub(super) fn spend(&mut self, operation: OperationId) {
        self.operations.insert(operation);
    }

    pub(super) fn open_durable(directory: Arc<StoreDir>, max_bytes: u64) -> io::Result<Self> {
        if max_bytes == 0 || max_bytes > MAX_ARRIVAL_BYTES_CEILING {
            return Err(io::Error::other("invalid max arrival log byte bound"));
        }
        let (durable, entries) = DurableLog::open(directory, max_bytes)?;
        let (next_seq, head_sha256) = continuation(&entries);
        let operations = entries
            .into_iter()
            .map(|entry| entry.record.attribution.operation)
            .collect();
        Ok(Self {
            entries: Vec::new(),
            memory_bytes: 0,
            next_seq,
            head_sha256,
            max_bytes,
            durable: Some(durable),
            operations,
        })
    }

    pub(super) fn check_capacity_for(&self, slots: usize) -> Result<(), BackendError> {
        let used = if let Some(log) = &self.durable {
            log.check_live().map_err(|_| BackendError::Unavailable)?;
            log.bytes
        } else {
            self.memory_bytes
        };
        let needed = slots
            .checked_mul(MAX_LINE_BYTES + 1)
            .ok_or(BackendError::Full)?;
        size_after(used, needed, self.max_bytes).map(|_| ())
    }

    pub(super) fn has_annotation(&self, pending: &PendingArrival) -> Result<bool, BackendError> {
        let entries = self.entries().map_err(|_| BackendError::Unavailable)?;
        let mut matches = entries
            .iter()
            .map(|entry| &entry.record)
            .filter(|row| row.attribution.operation == pending.attribution.operation);
        let Some(row) = matches.next() else {
            return Ok(false);
        };
        // Only one exact copy can settle a pending annotation after a crash.
        if row.kind != ArrivalKind::Annotation
            || row.record != pending.record
            || row.attribution != pending.attribution
            || row.arrived_at_unix_secs != pending.arrived_at_unix_secs
            || row.arrived_at_subsec_ns != pending.arrived_at_subsec_ns
            || row.arrived_at_ms != pending.arrived_at_ms
            || matches.next().is_some()
        {
            return Err(BackendError::Unavailable);
        }
        Ok(true)
    }

    pub(super) fn record(
        &mut self,
        arrived_at_unix_secs: u64,
        arrived_at_subsec_ns: u32,
        arrived_at_ms: UnixMillis,
        kind: ArrivalKind,
        record_id: RecordId,
        attribution: ArrivalAttribution,
    ) -> Result<ChainedArrival, BackendError> {
        if arrived_at_subsec_ns >= 1_000_000_000 {
            return Err(BackendError::Unavailable);
        }
        let next_seq = self.next_seq.checked_add(1).ok_or(BackendError::Full)?;
        let entry = ChainedArrival::chain(
            ArrivalRecord {
                seq: self.next_seq,
                arrived_at_unix_secs,
                arrived_at_subsec_ns,
                arrived_at_ms,
                kind,
                record: record_id,
                attribution,
            },
            self.head_sha256,
        )
        .map_err(|_| BackendError::Unavailable)?;
        let mut line = canonical_bytes_of(&entry).map_err(|_| BackendError::Unavailable)?;
        if line.len() > MAX_LINE_BYTES {
            return Err(BackendError::Unavailable);
        }
        line.push(b'\n');
        if let Some(durable) = self.durable.as_mut() {
            durable.append(&line, self.max_bytes)?;
        } else {
            self.memory_bytes = size_after(self.memory_bytes, line.len(), self.max_bytes)?;
            self.entries.push(entry.clone());
        }
        self.head_sha256 = entry.entry_sha256;
        self.next_seq = next_seq;
        self.spend(entry.record.attribution.operation.clone());
        Ok(entry)
    }

    pub(super) fn entries(&self) -> io::Result<Cow<'_, [ChainedArrival]>> {
        let Some(log) = &self.durable else {
            return Ok(Cow::Borrowed(&self.entries));
        };
        log.check_live()?;
        let entries = read_log(&log.directory, self.max_bytes)?;
        log.check_live()?;
        if continuation(&entries) != (self.next_seq, self.head_sha256) {
            return Err(io::Error::other("arrival log differs from the live head"));
        }
        Ok(Cow::Owned(entries))
    }

    #[cfg(test)]
    pub(super) fn poison_for_test(&mut self) {
        if let Some(durable) = self.durable.as_mut() {
            durable.poisoned = true;
        }
    }
}
