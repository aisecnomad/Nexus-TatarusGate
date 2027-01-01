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
use tatarus_core::{Jti, OperationId, Outcome, Reason, Sha256Digest};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::NodeChain;
use tokio::sync::{OnceCell, RwLock};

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

/// Live occupancy snapshot of the replica's in-memory indexes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IndexStats {
    /// Distinct record digests held in the deduplication map.
    pub indexed_records: usize,
    /// Subject claims tracked for contradiction detection.
    pub active_claims: usize,
    /// Distinct operations tracked in the operation index.
    pub tracked_operations: usize,
    /// Distinct token identifiers tracked in the `jti` index.
    pub tracked_jtis: usize,
    /// First monotonic sequence position retained on disk.
    pub first_position: u64,
    /// Last durable sequence position on disk (0 when uncompacted and empty).
    pub last_position: u64,
}

/// Result of a checkpoint-anchored [`WalStore::compact_through`] pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CompactionReport {
    /// Highest prefix position removed from disk and memory.
    pub compacted_through: u64,
    /// Number of records reclaimed by this pass.
    pub records_removed: u64,
    /// Number of records retained on disk after this pass.
    pub records_retained: u64,
    /// First monotonic sequence position now retained on disk.
    pub first_position: u64,
    /// Last durable sequence position on disk (unchanged by compaction).
    pub last_position: u64,
}

/// The first statement the store took for a subject, and who signed it.
struct Claim {
    digest: Sha256Digest,
    writer: Arc<Writer>,
}

#[derive(Default)]
struct Index {
    max_records: Option<u64>,
    slots: HashMap<Sha256Digest, Arc<OnceCell<u64>>>,
    claims: HashMap<StatementKey, Claim>,
    /// Every writer a claim names, once. A replica has few writers and many
    /// statements, so a claim shares its writer and does not hold a copy.
    writers: HashSet<Arc<Writer>>,
    by_operation: HashMap<OperationId, Vec<u64>>,
    by_jti: HashMap<Jti, Vec<u64>>,
    /// Positions that contradicted an earlier statement on open; never
    /// dropped during compaction so forensic reconciliation still reports them.
    conflicting_positions: HashSet<u64>,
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
    /// Count slots reserved by concurrent writes as well as durable records.
    /// Retries join an existing slot even when the store is full.
    fn check_capacity(&self, digest: &Sha256Digest) -> Result<(), StoreError> {
        if self
            .max_records
            .is_some_and(|cap| u64::try_from(self.slots.len()).unwrap_or(u64::MAX) >= cap)
            && !self.slots.contains_key(digest)
        {
            return Err(StoreError::Log(LogError::Exhausted));
        }
        Ok(())
    }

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

    /// Indexes one already-decoded durable entry during recovery or compaction
    /// rebuild. Returns `(repeated, conflicted)`.
    fn index_existing(
        &mut self,
        position: u64,
        digest: Sha256Digest,
        statement: &Statement,
        writer: &Writer,
    ) -> (bool, bool) {
        let cell = self.slots.entry(digest).or_default().clone();
        if cell.set(position).is_ok() {
            self.note(position, statement);
            let key = statement.key();
            // A store never writes either of these. A log that something else
            // wrote to may hold them, and both statements are kept for
            // reconciliation to report.
            let contradicts = self
                .claims
                .get(&key)
                .is_some_and(|held| held.digest != digest)
                || self.another_instance_dispatched(statement, writer);
            if contradicts {
                self.conflicting_positions.insert(position);
            }
            let writer = self.shared(writer);
            self.claims.entry(key).or_insert(Claim { digest, writer });
            (false, contradicts)
        } else {
            (true, false)
        }
    }
}

#[cfg(test)]
#[test]
fn in_flight_slots_count_toward_capacity_but_allow_retries() {
    let mut index = Index {
        max_records: Some(1),
        ..Index::default()
    };
    let pending = Sha256Digest::from_bytes([1; 32]);
    let other = Sha256Digest::from_bytes([2; 32]);
    assert!(index.check_capacity(&pending).is_ok());
    index.slots.entry(pending).or_default();
    assert!(index.check_capacity(&pending).is_ok());
    assert!(matches!(
        index.check_capacity(&other),
        Err(StoreError::Log(LogError::Exhausted))
    ));
    index.slots.remove(&pending);
    assert!(index.check_capacity(&other).is_ok());
}

/// The store of one replica. Cheap to clone: clones share the log and the
/// indexes.
#[derive(Clone)]
pub struct WalStore {
    pub(crate) profile: WalProfile,
    log: FramedLog,
    index: Arc<Mutex<Index>>,
    compaction: Arc<RwLock<()>>,
    conflicts_refused: Arc<AtomicU64>,
}

impl std::fmt::Debug for WalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalStore")
            .field("first_position", &self.log.first_seq())
            .field("last_position", &self.log.last_seq())
            .field("max_records", &self.max_records())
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
    /// A refused recovery leaves the log untouched, including any torn tail.
    ///
    /// # Errors
    /// In addition to [`Self::open_for`] errors, returns
    /// [`StoreError::Log`] with [`LogError::Exhausted`] as soon as recovery
    /// encounters more distinct records than `max_records`.
    pub fn open_for_bounded(
        dir: &Path,
        options: FramedLogOptions,
        profile: WalProfile,
        max_records: Option<u64>,
    ) -> Result<(Self, StoreOpenReport), StoreError> {
        let mut index = Index {
            max_records,
            ..Index::default()
        };
        let mut repeated = 0_u64;
        let mut conflicting = 0_u64;
        let (log, report) =
            FramedLog::open_checked::<StoreError, _>(dir, options, |position, bytes| {
                let (record, statement) = decode_entry(position, bytes)?;
                if !record.matches_profile(&statement, profile) {
                    return Err(StoreError::ProfileMismatch);
                }
                // The entry was verified before it was written, so its
                // certificate is read back and not judged again. One that
                // cannot be read is damage, like a statement that cannot.
                let writer = record
                    .stored_writer()
                    .ok_or(StoreError::Damaged { position })?;
                let digest = record.digest();
                index.check_capacity(&digest)?;
                let (is_repeat, is_conflict) =
                    index.index_existing(position, digest, &statement, &writer);
                if is_repeat {
                    repeated = repeated.saturating_add(1);
                }
                if is_conflict {
                    conflicting = conflicting.saturating_add(1);
                }
                Ok(())
            })?;
        Ok((
            Self {
                log,
                profile,
                index: Arc::new(Mutex::new(index)),
                compaction: Arc::new(RwLock::new(())),
                conflicts_refused: Arc::new(AtomicU64::new(0)),
            },
            StoreOpenReport {
                log: report,
                repeated_entries: repeated,
                conflicting_entries: conflicting,
            },
        ))
    }

    /// Tightens the distinct-record ceiling for every clone of this replica.
    /// Already reserved slots are kept. Further distinct records are refused
    /// with [`LogError::Exhausted`] while at capacity, but retries still succeed.
    /// To enforce the ceiling during recovery use [`Self::open_for_bounded`].
    #[must_use]
    pub fn with_max_records(self, max_records: u64) -> Self {
        let mut index = lock(&self.index);
        index.max_records = Some(
            index
                .max_records
                .map_or(max_records, |old| old.min(max_records)),
        );
        drop(index);
        self
    }

    /// Returns the configured distinct-record capacity bound, if set.
    #[must_use]
    pub fn max_records(&self) -> Option<u64> {
        lock(&self.index).max_records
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
        let _write_guard = self.compaction.read().await;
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
            index.check_capacity(&digest)?;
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

    /// The first monotonic sequence position retained on disk (1 for an
    /// uncompacted store, or `compacted_through + 1` after prefix compaction).
    #[must_use]
    pub fn first_position(&self) -> u64 {
        self.log.first_seq()
    }

    /// The position of the last durable record, or 0 for an empty store.
    #[must_use]
    pub fn last_position(&self) -> u64 {
        self.log.last_seq()
    }

    /// Live occupancy of this replica's in-memory indexes alongside disk bounds.
    #[must_use]
    pub fn index_stats(&self) -> IndexStats {
        let index = lock(&self.index);
        IndexStats {
            indexed_records: index.slots.len(),
            active_claims: index.claims.len(),
            tracked_operations: index.by_operation.len(),
            tracked_jtis: index.by_jti.len(),
            first_position: self.log.first_seq(),
            last_position: self.log.last_seq(),
        }
    }

    /// Whether the log has failed a write and now refuses new records.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.log.is_poisoned()
    }

    /// Reclaims resolved prefix records at or before `checkpoint_position`
    /// while preserving exact monotonic positions for every retained record
    /// (`W7`).
    ///
    /// Safety invariants enforced unconditionally:
    /// - Never drops any record belonging to an unresolved operation (an
    ///   `Intent` or `TaskGrant` that lacks a terminal non-`Unknown`
    ///   `DispatchOutcome`).
    /// - Never splits an operation across the compaction boundary (an
    ///   operation is reclaimed only when every record naming it is at or
    ///   before `checkpoint_position`).
    /// - Never drops any conflicting entry (or the earlier entries of its
    ///   operation) discovered at recovery, preserving forensic evidence for
    ///   reconciliation.
    /// - Never drops an operation whose terminal resolutions disagree, even
    ///   when those resolutions use different statement keys.
    /// - Never renumbers retained records or regresses `last_position()`: the
    ///   next append after compaction always takes `last_position() + 1`.
    ///
    /// # Errors
    /// Returns [`StoreError`] if the underlying log cannot be read or
    /// replaced, or if a stored entry is damaged.
    pub async fn compact_through(
        &self,
        checkpoint_position: u64,
    ) -> Result<CompactionReport, StoreError> {
        let store = self.clone();
        tokio::spawn(async move { store.compact_once(checkpoint_position).await })
            .await
            .map_err(|_| StoreError::Log(LogError::Closed))?
    }

    async fn compact_once(&self, checkpoint_position: u64) -> Result<CompactionReport, StoreError> {
        struct OpLifecycle {
            earliest: u64,
            latest: u64,
            has_open_work: bool,
            has_terminal_outcome: bool,
            seen_outcome_digests: HashSet<Sha256Digest>,
            outcomes: Vec<(Option<Resolution>, Outcome)>,
        }

        let _compact_guard = self.compaction.write().await;
        let first_position = self.log.first_seq();
        let last_position = self.log.last_seq();
        let retained_now = if last_position >= first_position {
            last_position
                .saturating_sub(first_position)
                .saturating_add(1)
        } else {
            0
        };
        if retained_now == 0 || checkpoint_position < first_position {
            return Ok(CompactionReport {
                compacted_through: first_position.saturating_sub(1),
                records_removed: 0,
                records_retained: retained_now,
                first_position,
                last_position,
            });
        }

        let conflicting_positions = lock(&self.index).conflicting_positions.clone();
        let target_prefix = checkpoint_position.min(last_position);

        // Pass 1: stream bounded pages to collect operation spans and conflict
        // partners without buffering raw WAL bytes or decoded statements in RAM.
        let mut ops: HashMap<OperationId, OpLifecycle> = HashMap::new();
        let mut first_by_key: HashMap<StatementKey, u64> = HashMap::new();
        let mut conflicting_ops: HashSet<OperationId> = HashSet::new();
        let mut protected_conflict_positions: Vec<u64> = Vec::new();
        let mut cursor = first_position;
        while cursor <= last_position {
            let batch = self
                .log
                .read(cursor, MAX_PAGE_RECORDS, MAX_PAGE_BYTES)
                .await?;
            if batch.is_empty() {
                return Err(StoreError::Log(LogError::Gap));
            }
            for entry in batch {
                if entry.seq != cursor {
                    return Err(StoreError::Log(LogError::Gap));
                }
                let (record, statement) = decode_entry(entry.seq, &entry.bytes)?;
                if record.stored_writer().is_none() {
                    return Err(StoreError::Damaged {
                        position: entry.seq,
                    });
                }
                if let Some(op_id) = statement.operation_id() {
                    let is_open =
                        matches!(statement, Statement::Intent(_) | Statement::TaskGrant(_));
                    let outcome = match &statement {
                        Statement::Outcome(outcome) => Some((outcome.resolved_by, outcome.outcome)),
                        Statement::TaskGrant(_)
                        | Statement::Intent(_)
                        | Statement::Mint(_)
                        | Statement::ApprovalUse(_)
                        | Statement::RevocationAccepted(_) => None,
                    };
                    let is_terminal = outcome.is_some_and(|(_, result)| result != Outcome::Unknown);
                    let outcome_digest = outcome.map(|_| record.digest());
                    ops.entry(op_id.clone())
                        .and_modify(|life| {
                            life.earliest = life.earliest.min(entry.seq);
                            life.latest = life.latest.max(entry.seq);
                            life.has_open_work |= is_open;
                            life.has_terminal_outcome |= is_terminal;
                            if let (Some(outcome), Some(digest)) = (outcome, outcome_digest)
                                && life.seen_outcome_digests.insert(digest)
                            {
                                life.outcomes.push(outcome);
                            }
                        })
                        .or_insert_with(|| {
                            let mut seen_outcome_digests = HashSet::new();
                            let mut outcomes = Vec::new();
                            if let (Some(outcome), Some(digest)) = (outcome, outcome_digest) {
                                seen_outcome_digests.insert(digest);
                                outcomes.push(outcome);
                            }
                            OpLifecycle {
                                earliest: entry.seq,
                                latest: entry.seq,
                                has_open_work: is_open,
                                has_terminal_outcome: is_terminal,
                                seen_outcome_digests,
                                outcomes,
                            }
                        });
                }
                if !conflicting_positions.is_empty() {
                    let key = statement.key();
                    let first_for_key = *first_by_key.entry(key).or_insert(entry.seq);
                    if conflicting_positions.contains(&entry.seq) {
                        protected_conflict_positions.push(entry.seq);
                        protected_conflict_positions.push(first_for_key);
                        if let Some(op_id) = statement.operation_id() {
                            conflicting_ops.insert(op_id.clone());
                        }
                    }
                }
                cursor = cursor
                    .checked_add(1)
                    .ok_or(StoreError::Log(LogError::Exhausted))?;
            }
        }
        drop(first_by_key);

        let mut safe_prefix = target_prefix;
        for &pos in &conflicting_positions {
            if pos >= first_position {
                safe_prefix = safe_prefix.min(pos.saturating_sub(1));
            }
        }
        for pos in protected_conflict_positions {
            if pos >= first_position {
                safe_prefix = safe_prefix.min(pos.saturating_sub(1));
            }
        }
        for op_id in &conflicting_ops {
            if let Some(life) = ops.get(op_id) {
                safe_prefix = safe_prefix.min(life.earliest.saturating_sub(1));
            }
        }
        for life in ops.values() {
            let unresolved = life.has_open_work && !life.has_terminal_outcome;
            if unresolved || terminal_outcomes_conflict(&life.outcomes) {
                safe_prefix = safe_prefix.min(life.earliest.saturating_sub(1));
            }
        }
        // Fixed-point boundary narrowing: shrinking `safe_prefix` to protect one
        // operation or conflict must never cut across another operation's span.
        loop {
            let mut tightened = safe_prefix;
            for life in ops.values() {
                if life.earliest <= tightened && life.latest > tightened {
                    tightened = tightened.min(life.earliest.saturating_sub(1));
                }
            }
            if tightened == safe_prefix {
                break;
            }
            safe_prefix = tightened;
        }
        if safe_prefix < first_position {
            return Ok(CompactionReport {
                compacted_through: first_position.saturating_sub(1),
                records_removed: 0,
                records_retained: retained_now,
                first_position,
                last_position,
            });
        }
        drop(ops);
        drop(conflicting_ops);

        let new_first = safe_prefix
            .checked_add(1)
            .ok_or(StoreError::Log(LogError::Exhausted))?;

        // Pass 2: rebuild the metadata index over `new_first..=last_position` in
        // bounded pages, releasing raw record bytes immediately after indexing.
        let mut next_index = Index::default();
        let mut rebuild_cursor = new_first;
        while rebuild_cursor <= last_position {
            let batch = self
                .log
                .read(rebuild_cursor, MAX_PAGE_RECORDS, MAX_PAGE_BYTES)
                .await?;
            if batch.is_empty() {
                return Err(StoreError::Log(LogError::Gap));
            }
            for entry in batch {
                if entry.seq != rebuild_cursor {
                    return Err(StoreError::Log(LogError::Gap));
                }
                let (record, statement) = decode_entry(entry.seq, &entry.bytes)?;
                let writer = record.stored_writer().ok_or(StoreError::Damaged {
                    position: entry.seq,
                })?;
                next_index.index_existing(entry.seq, record.digest(), &statement, &writer);
                rebuild_cursor = rebuild_cursor
                    .checked_add(1)
                    .ok_or(StoreError::Log(LogError::Exhausted))?;
            }
        }

        // Pass 3: stream retained frames directly on disk inside the log writer
        // thread, then publish `next_index` while still holding `_compact_guard`.
        let records_retained = self.log.compact_prefix(new_first).await?;
        // A clone can tighten the ceiling while we rebuild. Carry over the
        // latest setting under the same lock used to publish the new index.
        let mut index = lock(&self.index);
        next_index.max_records = index.max_records;
        *index = next_index;

        Ok(CompactionReport {
            compacted_through: safe_prefix,
            records_removed: new_first.saturating_sub(first_position),
            records_retained,
            first_position: new_first,
            last_position,
        })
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

/// Whether the outcomes of one operation contradict each other.
///
/// This matches reconciliation: two statements of the same resolution way, or
/// two settled resolutions that disagree, are conflict evidence that
/// compaction must keep.
fn terminal_outcomes_conflict(outcomes: &[(Option<Resolution>, Outcome)]) -> bool {
    let mut ways = HashSet::new();
    let repeated_way = outcomes.iter().any(|(way, _)| !ways.insert(*way));
    let mut settled = outcomes
        .iter()
        .filter(|(way, outcome)| way.is_some() && *outcome != Outcome::Unknown)
        .map(|(_, outcome)| *outcome);
    let settled_differently = settled
        .next()
        .is_some_and(|first| settled.any(|other| other != first));
    repeated_way || settled_differently
}
