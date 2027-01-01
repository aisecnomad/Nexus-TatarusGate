//! The replica's store: verified records on a [`FramedLog`], with the indexes
//! that reconciliation and lookups need.
//!
//! The store takes only a [`VerifiedRecord`], so nothing is written that a
//! signature has not been checked for. Each entry on the log holds the
//! record's envelope together with the certificate chain of the node that
//! signed it, so that a reader can verify the record years later without
//! asking anyone.
//!
//! # Duplicates
//!
//! A record is identified by its digest. A second append of a record the
//! store holds writes nothing and returns the position of the first. That is
//! what makes a retried write safe: a writer that did not see an
//! acknowledgement sends the same bytes again, and the replica answers the
//! same position.
//!
//! # What the indexes are
//!
//! The indexes live in memory and are rebuilt by reading the log when the
//! store is opened. They are a convenience for reading: a lookup that
//! misses means "not on this replica", and the log is the truth.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Jti, OperationId, Reason, Sha256Digest};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::NodeChain;
use tokio::sync::OnceCell;

use crate::framed::{FramedLog, FramedLogOptions, LogError, OpenReport};
use crate::record::{VerifiedRecord, WalProfile, WalRecord, Writer};
use crate::statement::{Resolution, Statement, StatementKey, StatementKind};

/// The largest entry the store writes, in bytes: an envelope of at most
/// [`crate::record::MAX_ENVELOPE_BYTES`] and the node's chain.
pub const MAX_ENTRY_BYTES: usize = 64 * 1024;
/// The largest page of bytes [`WalStore::read_after`] returns.
pub const MAX_PAGE_BYTES: usize = 1024 * 1024;
/// The most records [`WalStore::read_after`] returns in one page.
pub const MAX_PAGE_RECORDS: usize = 500;

const ENTRY_LIMITS: Limits = Limits::new(MAX_ENTRY_BYTES, 8, 1024);

/// What the store writes for one record.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEntry {
    envelope: Envelope,
    node_chain: NodeChain,
}

/// Why the store did not do what was asked.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// The log refused or failed.
    #[error(transparent)]
    Log(#[from] LogError),
    /// The signed record and the selected log use different custody profiles.
    #[error("WAL custody profile mismatch")]
    ProfileMismatch,
    /// The record has no certificate chain, so a reader could not attribute
    /// it later.
    #[error("the record carries no certificate chain")]
    NoChain,
    /// The chain the record carries names another writer than the key the
    /// record was verified under. The chain is what goes to disk, and it is
    /// all a restart has to say who wrote the record, so it must name the
    /// writer the signature proved.
    #[error("the record's chain names another writer than the key it was verified under")]
    ChainOfAnotherWriter,
    /// The record and its chain are larger than an entry may be.
    #[error("the record and its chain are larger than an entry may be")]
    TooLarge,
    /// The entry could not be written as canonical JSON.
    #[error("the entry cannot be written as canonical JSON")]
    Encode,
    /// The store holds a different statement for the same subject: another
    /// intent for the operation, another mint for the token, and so on. The
    /// replica refuses the second (record 0010).
    #[error("the store holds a different {kind} for the same subject")]
    Conflict {
        /// The kind of statement that was refused.
        kind: StatementKind,
    },
    /// The store holds another statement of the operation that its
    /// dispatching instance writes, and another instance wrote it. The
    /// instance that wrote an operation's intent says how the dispatch
    /// ended and what a re-send or a status call found, and nobody else
    /// does. A person's decision on an `unknown` is not held to this: its
    /// writer is held to the resolver's grant.
    #[error("another instance wrote the operation's intent or an outcome of it than this {kind}")]
    OtherWriter {
        /// The kind of statement that was refused.
        kind: StatementKind,
    },
    /// An entry on the log cannot be read as a record. It passed its
    /// checksum, so this is not a torn write.
    #[error("the entry at position {position} cannot be read as a record")]
    Damaged {
        /// The position of the entry.
        position: u64,
    },
}

impl StoreError {
    /// The reason a caller is given.
    ///
    /// A full queue is [`Reason::Overloaded`]: the writer should go to
    /// another replica and come back. Everything else that stops a record
    /// being stored is [`Reason::RecordUnavailable`].
    #[must_use]
    pub fn reason(&self) -> Reason {
        match self {
            Self::ProfileMismatch => Reason::EvaluationKeyCustody,
            Self::Log(LogError::Busy) => Reason::Overloaded,
            Self::Log(LogError::RecordTooLarge { .. }) | Self::TooLarge => Reason::TooLarge,
            Self::NoChain | Self::ChainOfAnotherWriter => Reason::MalformedRequest,
            // The list of reasons has none for a contradiction. A rule of the
            // log forbids the statement, which is what `PolicyDenied` says.
            Self::Conflict { .. } | Self::OtherWriter { .. } => Reason::PolicyDenied,
            Self::Log(_) | Self::Encode | Self::Damaged { .. } => Reason::RecordUnavailable,
        }
    }
}

/// A record read back from the store.
///
/// It has been read and is intact as far as the checksum and the envelope
/// shape go. It has not been verified: call
/// [`WalRecord::verify_with_chain`] on `record`, with the roots pinned and
/// the time the reader decides to hold the chain to.
#[derive(Debug, Clone)]
pub struct StoredRecord {
    /// The position on the replica's log. Positions are not contiguous
    /// between replicas and mean nothing outside this replica.
    pub position: u64,
    /// The record, with the chain it was stored with.
    pub record: WalRecord,
}

/// What a store did when it was opened.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoreOpenReport {
    /// What the log found, including the bytes it cut from a torn tail.
    pub log: OpenReport,
    /// How many entries repeated a digest the log already held. A store
    /// never writes one; the count is nonzero only for a log that something
    /// else wrote to.
    pub repeated_entries: u64,
    /// How many entries contradicted an earlier entry: a different statement
    /// for the same subject, or an intent or an outcome of an operation that
    /// another instance than the one that dispatched it wrote. A store
    /// writes neither. The count is nonzero for a log that something else
    /// wrote to, and for one written before the store held an operation to
    /// one instance. Both entries are kept and both are indexed, so that
    /// reconciliation reports the contradiction.
    pub conflicting_entries: u64,
}

/// What an append did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Appended {
    /// The position of the record on this replica's log.
    pub position: u64,
    /// Whether the store already held the record, so that nothing was
    /// written.
    pub duplicate: bool,
}

/// A page of records.
#[derive(Debug, Clone)]
pub struct Page {
    /// The records, in position order.
    pub records: Vec<StoredRecord>,
    /// Where the next read starts: pass it as `after`.
    pub next_after: u64,
    /// The position of the last durable record on the replica when the page
    /// was read.
    pub last_position: u64,
}

impl Page {
    /// Whether the replica held more records than this page.
    #[must_use]
    pub fn has_more(&self) -> bool {
        self.next_after < self.last_position
    }
}

/// The first statement the store took for a subject, and who signed it.
struct Claim {
    digest: Sha256Digest,
    writer: Arc<Writer>,
}

#[derive(Default)]
struct Index {
    slots: HashMap<Sha256Digest, Arc<OnceCell<u64>>>,
    claims: HashMap<StatementKey, Claim>,
    /// Every writer a claim names, once. The index is never pruned and a
    /// replica has few writers and many statements, so a claim shares its
    /// writer and does not hold a copy.
    writers: HashSet<Arc<Writer>>,
    by_operation: HashMap<OperationId, Vec<u64>>,
    by_jti: HashMap<Jti, Vec<u64>>,
}

/// The operation `statement` is the dispatching instance's to write, if it
/// is one of those: an intent, and every outcome but a person's decision.
///
/// The instance that dispatched a call says how the dispatch ended, and it
/// alone makes the re-send or the status call that resolves an `unknown`
/// (Architecture specification, "Resolving an unknown outcome"). A person's
/// decision is recorded by another workload and is held to that workload's
/// grant instead ([`crate::WalAccess::allow_resolver`]).
fn dispatched_operation(statement: &Statement) -> Option<&OperationId> {
    match statement {
        Statement::TaskGrant(grant) => Some(&grant.operation_id),
        Statement::Intent(intent) => Some(&intent.operation_id),
        Statement::Outcome(outcome) if !outcome.is_persons_decision() => {
            Some(&outcome.operation_id)
        }
        Statement::Outcome(_)
        | Statement::Mint(_)
        | Statement::ApprovalUse(_)
        | Statement::RevocationAccepted(_) => None,
    }
}

/// The keys of the statements the instance that dispatched `operation_id`
/// writes.
fn dispatch_keys(operation_id: &OperationId) -> [StatementKey; 5] {
    let outcome = |resolved_by| StatementKey::Outcome {
        operation_id: operation_id.clone(),
        resolved_by,
    };
    [
        StatementKey::TaskGrant(operation_id.clone()),
        StatementKey::Intent(operation_id.clone()),
        outcome(None),
        outcome(Some(Resolution::Resend)),
        outcome(Some(Resolution::StatusLookup)),
    ]
}

impl Index {
    /// Whether the store holds a statement of the operation `statement`
    /// belongs to that its dispatching instance writes, written by another
    /// instance than `writer`.
    fn another_instance_dispatched(&self, statement: &Statement, writer: &Writer) -> bool {
        dispatched_operation(statement).is_some_and(|operation_id| {
            dispatch_keys(operation_id)
                .iter()
                .filter_map(|key| self.claims.get(key))
                .any(|held| *held.writer != *writer)
        })
    }

    /// The one shared value of `writer`.
    fn shared(&mut self, writer: &Writer) -> Arc<Writer> {
        if let Some(held) = self.writers.get(writer) {
            return Arc::clone(held);
        }
        let held = Arc::new(writer.clone());
        self.writers.insert(Arc::clone(&held));
        held
    }

    fn note(&mut self, position: u64, statement: &Statement) {
        if let Some(operation_id) = statement.operation_id() {
            self.by_operation
                .entry(operation_id.clone())
                .or_default()
                .push(position);
        }
        if let Some(jti) = statement.jti() {
            self.by_jti.entry(jti.clone()).or_default().push(position);
        }
    }
}

/// The store of one replica. Cheap to clone: clones share the log and the
/// indexes.
#[derive(Clone)]
pub struct WalStore {
    pub(crate) profile: WalProfile,
    log: FramedLog,
    index: Arc<Mutex<Index>>,
    conflicts_refused: Arc<AtomicU64>,
    max_records: Option<u64>,
}

impl std::fmt::Debug for WalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalStore")
            .field("last_position", &self.log.last_seq())
            .field("max_records", &self.max_records)
            .finish_non_exhaustive()
    }
}

/// The log options a replica uses: segments of 64 MiB and entries of up to
/// [`MAX_ENTRY_BYTES`].
#[must_use]
pub fn default_log_options() -> FramedLogOptions {
    FramedLogOptions {
        max_segment_bytes: 64 * 1024 * 1024,
        max_record_bytes: MAX_ENTRY_BYTES,
    }
}

pub(crate) fn encode_entry(envelope: &Envelope, chain: &NodeChain) -> Result<Vec<u8>, StoreError> {
    let entry = StoredEntryRef {
        envelope,
        node_chain: chain,
    };
    let bytes = canonical_bytes_of(&entry).map_err(|_| StoreError::Encode)?;
    if bytes.len() > MAX_ENTRY_BYTES {
        return Err(StoreError::TooLarge);
    }
    Ok(bytes)
}

/// The borrowed form of [`StoredEntry`], written with the same members.
#[derive(Serialize)]
struct StoredEntryRef<'a> {
    envelope: &'a Envelope,
    node_chain: &'a NodeChain,
}

pub(crate) fn decode_entry(
    position: u64,
    bytes: &[u8],
) -> Result<(WalRecord, Statement), StoreError> {
    let damaged = || StoreError::Damaged { position };
    let entry: StoredEntry = parse_as(bytes, &ENTRY_LIMITS).map_err(|_| damaged())?;
    let record = WalRecord::from_envelope(entry.envelope).map_err(|_| damaged())?;
    let statement =
        Statement::parse(record.kind(), &record.envelope().payload).map_err(|_| damaged())?;
    Ok((record.with_chain(Arc::new(entry.node_chain)), statement))
}

fn lock(index: &Mutex<Index>) -> MutexGuard<'_, Index> {
    // The index is only ever left half-updated by a panic inside a method
    // that cannot panic; a poisoned lock is still a usable index.
    index.lock().unwrap_or_else(PoisonError::into_inner)
}

impl WalStore {
    /// Opens the store in `dir`, creating it if it does not exist, and
    /// rebuilds the indexes from the log.
    ///
    /// It reads the whole log and blocks: open before serving, or from a
    /// blocking task.
    ///
    /// # Errors
    /// Returns [`StoreError::Log`] when the log refuses to open (see
    /// [`FramedLog::open`]) and [`StoreError::Damaged`] when an entry that
    /// passed its checksum cannot be read as a record. A replica that cannot
    /// read its own log does not start: its peers hold the records, and a
    /// person decides how to restore this one.
    pub fn open(
        dir: &Path,
        options: FramedLogOptions,
    ) -> Result<(Self, StoreOpenReport), StoreError> {
        Self::open_for(dir, options, WalProfile::PRODUCTION)
    }

    /// Open a replica under its configured custody policy.
    ///
    /// # Errors
    /// In addition to [`Self::open`] errors, refuses to reopen a log containing
    /// high-impact records signed under a different profile.
    pub fn open_for(
        dir: &Path,
        options: FramedLogOptions,
        profile: WalProfile,
    ) -> Result<(Self, StoreOpenReport), StoreError> {
        Self::open_for_bounded(dir, options, profile, None)
    }

    /// Opens a replica and refuses recovery once distinct records exceed `max_records`.
    ///
    /// # Errors
    /// Returns [`StoreError::Log`] with [`LogError::Exhausted`] when the rebuilt
    /// index would exceed the configured distinct-record ceiling.
    pub fn open_for_bounded(
        dir: &Path,
        options: FramedLogOptions,
        profile: WalProfile,
        max_records: Option<u64>,
    ) -> Result<(Self, StoreOpenReport), StoreError> {
        let mut index = Index::default();
        let mut repeated = 0_u64;
        let mut conflicting = 0_u64;
        let mut failure: Option<StoreError> = None;
        let (log, report) = FramedLog::open(dir, options, &mut |position, bytes| {
            if failure.is_some() {
                return;
            }
            let entry = decode_entry(position, bytes).and_then(|(record, statement)| {
                if !record.matches_profile(&statement, profile) {
                    return Err(StoreError::ProfileMismatch);
                }
                // The entry was verified before it was written, so its
                // certificate is read back and not judged again. One that
                // cannot be read is damage, like a statement that cannot.
                let writer = record
                    .stored_writer()
                    .ok_or(StoreError::Damaged { position })?;
                Ok((record, statement, writer))
            });
            match entry {
                Ok((record, statement, writer)) => {
                    let digest = record.digest();
                    if !index.slots.contains_key(&digest)
                        && max_records.is_some_and(|cap| {
                            u64::try_from(index.slots.len()).unwrap_or(u64::MAX) >= cap
                        })
                    {
                        failure = Some(StoreError::Log(LogError::Exhausted));
                        return;
                    }
                    let cell = index.slots.entry(digest).or_default().clone();
                    if cell.set(position).is_ok() {
                        index.note(position, &statement);
                        let key = statement.key();
                        // A store never writes either of these. A log that
                        // something else wrote to may hold them, and both
                        // statements are kept for reconciliation to report.
                        let contradicts = index
                            .claims
                            .get(&key)
                            .is_some_and(|held| held.digest != digest)
                            || index.another_instance_dispatched(&statement, &writer);
                        if contradicts {
                            conflicting = conflicting.saturating_add(1);
                        }
                        let writer = index.shared(&writer);
                        index.claims.entry(key).or_insert(Claim { digest, writer });
                    } else {
                        repeated = repeated.saturating_add(1);
                    }
                }
                Err(error) => failure = Some(error),
            }
        })?;
        if let Some(error) = failure {
            return Err(error);
        }
        Ok((
            Self {
                log,
                profile,
                index: Arc::new(Mutex::new(index)),
                conflicts_refused: Arc::new(AtomicU64::new(0)),
                max_records,
            },
            StoreOpenReport {
                log: report,
                repeated_entries: repeated,
                conflicting_entries: conflicting,
            },
        ))
    }

    /// Configures a deterministic fail-closed ceiling on distinct indexed WAL
    /// records so a replica refuses new records with [`LogError::Exhausted`]
    /// (`503`) before exhausting process memory. Idempotent retries of records
    /// already present in the store continue to succeed.
    #[must_use]
    pub fn with_max_records(mut self, max_records: u64) -> Self {
        self.max_records = Some(max_records);
        self
    }

    /// Returns the configured distinct-record capacity bound, if set.
    #[must_use]
    pub const fn max_records(&self) -> Option<u64> {
        self.max_records
    }

    /// Returns the current number of distinct record digests held in the
    /// in-memory replica index.
    #[must_use]
    pub fn indexed_records(&self) -> usize {
        lock(&self.index).slots.len()
    }

    /// Stores a verified record and returns its position once it is on disk.
    ///
    /// A record the store already holds is not written again; the position
    /// of the first is returned with `duplicate` set.
    ///
    /// The write runs to its end even if the future this returns is dropped.
    /// A request timeout or a client that hangs up drops the replica's handler
    /// after the record has been handed to the log's writer, and the writer
    /// does not take it back. If the index update went down with the handler,
    /// the record would be on disk and unknown to the index, and the writer's
    /// retry would append it a second time.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the record has no chain or the chain of
    /// another writer, contradicts a statement the store holds, is too
    /// large, or the log fails. After a failure of the disk the store refuses new
    /// records until it is reopened; records it already holds are still
    /// acknowledged as duplicates, because they are durable.
    pub async fn append(&self, record: &VerifiedRecord) -> Result<Appended, StoreError> {
        let store = self.clone();
        let record = record.clone();
        tokio::spawn(async move { store.write_once(&record).await })
            .await
            // A task that panicked or was cancelled by the runtime shutting
            // down has told nobody that the record is durable.
            .map_err(|_| StoreError::Log(LogError::Closed))?
    }

    async fn write_once(&self, record: &VerifiedRecord) -> Result<Appended, StoreError> {
        // The chain goes to disk beside the record, and on a restart it is
        // read back, and not judged again, to say who wrote the record. So
        // it must name the writer the record was verified for: a record can
        // be verified under one key while it carries the chain of another
        // ([`WalRecord::verify`]).
        if !record
            .record()
            .matches_profile(record.statement(), self.profile)
        {
            return Err(StoreError::ProfileMismatch);
        }
        let chain = record.record().chain().ok_or(StoreError::NoChain)?;
        if record.record().stored_writer().as_ref() != Some(record.writer()) {
            return Err(StoreError::ChainOfAnotherWriter);
        }
        let digest = record.digest();
        let key = record.statement().key();
        let cell = {
            let mut index = lock(&self.index);
            if !index.slots.contains_key(&digest)
                && self
                    .max_records
                    .is_some_and(|cap| u64::try_from(index.slots.len()).unwrap_or(u64::MAX) >= cap)
            {
                return Err(StoreError::Log(LogError::Exhausted));
            }
            // The claim is made before the write so that two different
            // statements for one subject cannot both be in flight. It is
            // released below if the write fails.
            match index.claims.get(&key) {
                Some(held) if held.digest != digest => {
                    self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                    return Err(StoreError::Conflict {
                        kind: record.statement().kind(),
                    });
                }
                Some(_) => {}
                None => {
                    // The claim carries its writer, so the check holds
                    // against a statement that is still being written, and
                    // in any order: an outcome held first refuses the
                    // intent of another instance.
                    if index.another_instance_dispatched(record.statement(), record.writer()) {
                        self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                        return Err(StoreError::OtherWriter {
                            kind: record.statement().kind(),
                        });
                    }
                    let writer = index.shared(record.writer());
                    index.claims.insert(key.clone(), Claim { digest, writer });
                }
            }
            index.slots.entry(digest).or_default().clone()
        };
        let wrote = AtomicBool::new(false);
        let outcome = cell
            .get_or_try_init(|| async {
                let bytes = encode_entry(record.record().envelope(), chain)?;
                let position = self.log.append(bytes).await?;
                lock(&self.index).note(position, record.statement());
                wrote.store(true, Ordering::SeqCst);
                Ok::<u64, StoreError>(position)
            })
            .await;
        match outcome {
            Ok(position) => Ok(Appended {
                position: *position,
                duplicate: !wrote.load(Ordering::SeqCst),
            }),
            Err(error) => {
                let mut index = lock(&self.index);
                // Drop our handle under the lock so the last failing caller
                // reliably observes `strong_count == 1` (the map's reference
                // alone) and never leaks a phantom slot/claim.
                drop(cell);
                let unused = index
                    .slots
                    .get(&digest)
                    .is_some_and(|held| Arc::strong_count(held) == 1 && !held.initialized());
                if unused {
                    index.slots.remove(&digest);
                    if index
                        .claims
                        .get(&key)
                        .is_some_and(|held| held.digest == digest)
                    {
                        index.claims.remove(&key);
                    }
                }
                Err(error)
            }
        }
    }

    /// How many statements this store has refused since it was opened
    /// because they contradicted one it holds: a different statement for the
    /// same subject, or an intent or an outcome of an operation from another
    /// instance than the one that dispatched it.
    #[must_use]
    pub fn conflicts_refused(&self) -> u64 {
        self.conflicts_refused.load(Ordering::SeqCst)
    }

    /// The position of the record with this digest, if the store holds it.
    #[must_use]
    pub fn position_of(&self, digest: &Sha256Digest) -> Option<u64> {
        lock(&self.index)
            .slots
            .get(digest)
            .and_then(|cell| cell.get().copied())
    }

    /// The positions of the records that name `operation_id`, in the order
    /// they were stored.
    #[must_use]
    pub fn positions_for_operation(&self, operation_id: &OperationId) -> Vec<u64> {
        lock(&self.index)
            .by_operation
            .get(operation_id)
            .cloned()
            .unwrap_or_default()
    }

    /// The positions of the mint records for `jti`, in the order they were
    /// stored. More than one is a finding for reconciliation.
    #[must_use]
    pub fn positions_for_jti(&self, jti: &Jti) -> Vec<u64> {
        lock(&self.index)
            .by_jti
            .get(jti)
            .cloned()
            .unwrap_or_default()
    }

    /// The position of the last durable record, or 0 for an empty store.
    #[must_use]
    pub fn last_position(&self) -> u64 {
        self.log.last_seq()
    }

    /// Whether the log has failed a write and now refuses new records.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.log.is_poisoned()
    }

    /// Reads up to `limit` records with a position after `after`, in
    /// position order. `after` of 0 reads from the start. `limit` is capped
    /// at [`MAX_PAGE_RECORDS`], and a page stays within [`MAX_PAGE_BYTES`].
    ///
    /// # Errors
    /// Returns [`StoreError`] when the log cannot be read or an entry is
    /// damaged.
    pub async fn read_after(&self, after: u64, limit: usize) -> Result<Page, StoreError> {
        let limit = limit.clamp(1, MAX_PAGE_RECORDS);
        let from = after
            .checked_add(1)
            .ok_or(StoreError::Log(LogError::Exhausted))?;
        let entries = self.log.read(from, limit, MAX_PAGE_BYTES).await?;
        let mut records = Vec::with_capacity(entries.len());
        let mut next_after = after;
        for entry in entries {
            let (record, _statement) = decode_entry(entry.seq, &entry.bytes)?;
            next_after = entry.seq;
            records.push(StoredRecord {
                position: entry.seq,
                record,
            });
        }
        Ok(Page {
            records,
            next_after,
            last_position: self.log.last_seq(),
        })
    }

    /// The record at `position`.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the log cannot be read or the entry is
    /// damaged.
    pub async fn get(&self, position: u64) -> Result<Option<StoredRecord>, StoreError> {
        let entries = self.log.read(position, 1, MAX_PAGE_BYTES).await?;
        match entries.into_iter().next() {
            Some(entry) if entry.seq == position => {
                let (record, _statement) = decode_entry(entry.seq, &entry.bytes)?;
                Ok(Some(StoredRecord { position, record }))
            }
            Some(_) | None => Ok(None),
        }
    }

    /// Every record that names `operation_id`, in the order stored.
    ///
    /// # Errors
    /// Returns [`StoreError`] when the log cannot be read or an entry is
    /// damaged.
    pub async fn records_for_operation(
        &self,
        operation_id: &OperationId,
    ) -> Result<Vec<StoredRecord>, StoreError> {
        let mut records = Vec::new();
        for position in self.positions_for_operation(operation_id) {
            if let Some(record) = self.get(position).await? {
                records.push(record);
            }
        }
        Ok(records)
    }
}
