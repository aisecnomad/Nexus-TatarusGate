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

use std::collections::{BTreeSet, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Jti, KeyId, OperationId, Outcome, Reason, Sha256Digest, SpiffeId};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::NodeChain;
use tokio::sync::OnceCell;

use crate::framed::{FramedLog, FramedLogOptions, LogError, OpenReport};
use crate::record::{VerifiedRecord, WalRecord};
use crate::statement::{Statement, StatementKey, StatementKind};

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
    /// The record has no certificate chain, so a reader could not attribute
    /// it later.
    #[error("the record carries no certificate chain")]
    NoChain,
    /// The record and its chain are larger than an entry may be.
    #[error("the record and its chain are larger than an entry may be")]
    TooLarge,
    /// The entry could not be written as canonical JSON.
    #[error("the entry cannot be written as canonical JSON")]
    Encode,
    /// The store holds a different statement for the same subject: another
    /// intent for the operation, another mint for the token, an outcome signed
    /// by another key than the intent, or an unauthorised/unanchored resolution.
    /// The replica refuses the second (record 0010, `CC-SWARM-039`, `CCA-051`).
    #[error("the store holds a different {kind} for the same subject")]
    Conflict {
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
            Self::Log(LogError::Busy) => Reason::Overloaded,
            Self::Log(LogError::RecordTooLarge { .. }) | Self::TooLarge => Reason::TooLarge,
            Self::NoChain => Reason::MalformedRequest,
            // The list of reasons has none for a contradiction. A rule of the
            // log forbids the statement, which is what `PolicyDenied` says.
            Self::Conflict { .. } => Reason::PolicyDenied,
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
    /// for the same subject. A store never writes one. Both are kept and
    /// both are indexed, so that reconciliation reports the contradiction.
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

#[derive(Default)]
struct Index {
    slots: HashMap<Sha256Digest, Arc<OnceCell<u64>>>,
    claims: HashMap<StatementKey, Sha256Digest>,
    /// Certified signing key ID of each operation's dispatch intent (`CC-SWARM-039`).
    intent_signers: HashMap<OperationId, KeyId>,
    /// Certified signing key ID of each operation's non-resolution outcome (`CC-SWARM-039`).
    outcome_signers: HashMap<OperationId, KeyId>,
    /// Operations that have recorded a non-resolution `Outcome::Unknown` eligible for
    /// a subsequent resolution statement (`CCA-051`).
    unknown_outcomes: HashSet<OperationId>,
    by_operation: HashMap<OperationId, Vec<u64>>,
    by_jti: HashMap<Jti, Vec<u64>>,
}

impl Index {
    fn note_signer_metadata(&mut self, signer: Option<&KeyId>, statement: &Statement) {
        match statement {
            Statement::Intent(intent) => {
                if let Some(kid) = signer {
                    self.intent_signers
                        .entry(intent.operation_id.clone())
                        .or_insert_with(|| kid.clone());
                }
            }
            Statement::Outcome(outcome) if outcome.resolved_by.is_none() => {
                if let Some(kid) = signer {
                    self.outcome_signers
                        .entry(outcome.operation_id.clone())
                        .or_insert_with(|| kid.clone());
                }
                if outcome.outcome == Outcome::Unknown {
                    self.unknown_outcomes.insert(outcome.operation_id.clone());
                }
            }
            Statement::Outcome(_)
            | Statement::Mint(_)
            | Statement::ApprovalUse(_)
            | Statement::RevocationAccepted(_) => {}
        }
    }

    fn note(&mut self, position: u64, signer: Option<&KeyId>, statement: &Statement) {
        self.note_signer_metadata(signer, statement);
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
    log: FramedLog,
    index: Arc<Mutex<Index>>,
    conflicts_refused: Arc<AtomicU64>,
    authorized_resolvers: Arc<BTreeSet<SpiffeId>>,
}

impl std::fmt::Debug for WalStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WalStore")
            .field("last_position", &self.log.last_seq())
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

fn encode_entry(envelope: &Envelope, chain: &NodeChain) -> Result<Vec<u8>, StoreError> {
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

fn decode_entry(position: u64, bytes: &[u8]) -> Result<(WalRecord, Statement), StoreError> {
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
        let mut index = Index::default();
        let mut repeated = 0_u64;
        let mut conflicting = 0_u64;
        let mut failure: Option<StoreError> = None;
        let (log, report) = FramedLog::open(dir, options, &mut |position, bytes| {
            if failure.is_some() {
                return;
            }
            match decode_entry(position, bytes) {
                Ok((record, statement)) => {
                    let digest = record.digest();
                    let cell = index.slots.entry(digest).or_default().clone();
                    if cell.set(position).is_ok() {
                        index.note(position, record.claimed_key_id(), &statement);
                        let first = *index.claims.entry(statement.key()).or_insert(digest);
                        if first != digest {
                            conflicting = conflicting.saturating_add(1);
                        }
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
                index: Arc::new(Mutex::new(index)),
                conflicts_refused: Arc::new(AtomicU64::new(0)),
                authorized_resolvers: Arc::new(BTreeSet::new()),
            },
            StoreOpenReport {
                log: report,
                repeated_entries: repeated,
                conflicting_entries: conflicting,
            },
        ))
    }

    /// Configures workloads explicitly authorised to write resolution outcomes
    /// (`resolved_by.is_some()`) for another node's `Outcome::Unknown` (`CCA-051`).
    ///
    /// Without an explicit resolver allowlist, only the certified signing key that
    /// opened the operation (or wrote its `Outcome::Unknown`) may write a resolution,
    /// and a prior `Outcome::Unknown` is always required.
    #[must_use]
    pub fn with_authorized_resolvers(
        mut self,
        resolvers: impl IntoIterator<Item = SpiffeId>,
    ) -> Self {
        self.authorized_resolvers = Arc::new(resolvers.into_iter().collect());
        self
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
    /// Returns [`StoreError`] when the record has no chain, is too large, or
    /// the log fails. After a failure of the disk the store refuses new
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
        let digest = record.digest();
        let key = record.statement().key();
        let signer_kid = record.signer_key_id();
        let mut claimed_intent_signer: Option<OperationId> = None;
        let mut claimed_outcome_signer: Option<OperationId> = None;
        let mut claimed_unknown_outcome: Option<OperationId> = None;

        let cell = {
            let mut index = lock(&self.index);
            // The claim is made before the write so that two different
            // statements for one subject cannot both be in flight. It is
            // released below if the write fails.
            match index.claims.get(&key) {
                Some(held) if *held != digest => {
                    self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                    return Err(StoreError::Conflict {
                        kind: record.statement().kind(),
                    });
                }
                Some(_) => {}
                None => {
                    match record.statement() {
                        Statement::Intent(intent) => {
                            // CC-SWARM-039 (reverse order): refuse an intent if a non-resolution
                            // outcome signed by a different certified key already holds the op.
                            if let Some(outcome_kid) =
                                index.outcome_signers.get(&intent.operation_id)
                                && outcome_kid != signer_kid
                            {
                                self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                                return Err(StoreError::Conflict {
                                    kind: StatementKind::DispatchIntent,
                                });
                            }
                            if !index.intent_signers.contains_key(&intent.operation_id) {
                                index
                                    .intent_signers
                                    .insert(intent.operation_id.clone(), signer_kid.clone());
                                claimed_intent_signer = Some(intent.operation_id.clone());
                            }
                        }
                        Statement::Outcome(outcome) if outcome.resolved_by.is_none() => {
                            // CC-SWARM-039 (forward order): bind non-resolution outcomes to the
                            // exact certified signing KeyId (not shared deployment SpiffeId).
                            if let Some(intent_kid) =
                                index.intent_signers.get(&outcome.operation_id)
                                && intent_kid != signer_kid
                            {
                                self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                                return Err(StoreError::Conflict {
                                    kind: StatementKind::DispatchOutcome,
                                });
                            }
                            if !index.outcome_signers.contains_key(&outcome.operation_id) {
                                index
                                    .outcome_signers
                                    .insert(outcome.operation_id.clone(), signer_kid.clone());
                                claimed_outcome_signer = Some(outcome.operation_id.clone());
                            }
                            if outcome.outcome == Outcome::Unknown
                                && index.unknown_outcomes.insert(outcome.operation_id.clone())
                            {
                                claimed_unknown_outcome = Some(outcome.operation_id.clone());
                            }
                        }
                        Statement::Outcome(outcome) => {
                            // CCA-051: a resolution outcome requires a prior `Outcome::Unknown`
                            // AND must be signed either by an authorised resolver workload or
                            // by the exact certified key that owns the operation.
                            if !index.unknown_outcomes.contains(&outcome.operation_id) {
                                self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                                return Err(StoreError::Conflict {
                                    kind: StatementKind::DispatchOutcome,
                                });
                            }
                            let is_authorized_resolver =
                                self.authorized_resolvers.contains(record.subject());
                            let owner_kid = index
                                .intent_signers
                                .get(&outcome.operation_id)
                                .or_else(|| index.outcome_signers.get(&outcome.operation_id));
                            let is_owner_key = owner_kid.is_some_and(|kid| kid == signer_kid);
                            if !is_authorized_resolver && !is_owner_key {
                                self.conflicts_refused.fetch_add(1, Ordering::SeqCst);
                                return Err(StoreError::Conflict {
                                    kind: StatementKind::DispatchOutcome,
                                });
                            }
                        }
                        Statement::Mint(_)
                        | Statement::ApprovalUse(_)
                        | Statement::RevocationAccepted(_) => {}
                    }
                    index.claims.insert(key.clone(), digest);
                }
            }
            index.slots.entry(digest).or_default().clone()
        };
        let wrote = AtomicBool::new(false);
        let outcome = cell
            .get_or_try_init(|| async {
                let chain = record.record().chain().ok_or(StoreError::NoChain)?;
                let bytes = encode_entry(record.record().envelope(), chain)?;
                let position = self.log.append(bytes).await?;
                lock(&self.index).note(position, Some(record.signer_key_id()), record.statement());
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
                // Release the slot, claim, and claim-time signer metadata unless another
                // caller is waiting on the slot. This function and the map each hold
                // one reference.
                if Arc::strong_count(&cell) == 2 && !cell.initialized() {
                    index.slots.remove(&digest);
                    if index.claims.get(&key) == Some(&digest) {
                        index.claims.remove(&key);
                        if let Some(op_id) = claimed_intent_signer {
                            index.intent_signers.remove(&op_id);
                        }
                        if let Some(op_id) = claimed_outcome_signer {
                            index.outcome_signers.remove(&op_id);
                        }
                        if let Some(op_id) = claimed_unknown_outcome {
                            index.unknown_outcomes.remove(&op_id);
                        }
                    }
                }
                Err(error)
            }
        }
    }

    /// How many statements this store has refused as conflicting since it
    /// was opened.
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
