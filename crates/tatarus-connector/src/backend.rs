//! The backend the connector fronts: one read, one reversible write.
//!
//! [`BackendPort`] is what the connector calls. [`MemoryBackend`] is the
//! Release 1a backend itself. Its durable mode commits the records and the
//! operator's journal in one snapshot. It is served over a Unix socket by [`crate::uds::serve_backend`] and
//! reached through [`crate::uds::UdsBackend`]; tests use it directly.

use std::collections::BTreeMap;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tatarus_core::{Clock, OperationId, Sha256Digest, SystemClock, UnixMillis};

mod arrivals;
mod directory;
mod snapshot;
use arrivals::{ArrivalBook, PendingArrival};
const MAX_PENDING_ARRIVALS: usize = 64;
pub use arrivals::{
    ARRIVAL_LOG_FILE, ArrivalAttribution, ArrivalKind, ArrivalRecord, ChainedArrival,
    DEFAULT_MAX_ARRIVAL_BYTES, MAX_ARRIVAL_BYTES_CEILING, verify_arrival_log,
};
use snapshot::Snapshot;

use crate::record::{
    Annotation, IdempotencyKey, MAX_NOTES_PER_RECORD, Note, NoteId, NoteText, Record, RecordError,
    RecordId,
};

/// Why a backend call did not return what was asked.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackendError {
    /// No record has the identifier.
    #[error("no such record")]
    NotFound,
    /// The operation, approval or record-local key already names another write.
    #[error("a different write already used this operation, approval or key")]
    Conflict,
    /// The resource has changed since the approved preview.
    #[error("the approved preview no longer matches the record")]
    StalePreview,
    /// The authorization no longer holds at commit time.
    #[error("the authorization expired before commit")]
    Expired,
    /// The record holds as many notes as it may. Nothing is written until the
    /// operator retracts one.
    #[error("the record holds as many notes as it may")]
    Full,
    /// The backend refused the connector's own credential. A deployment
    /// fault, never the caller's.
    #[error("the backend refused the connector's credential")]
    Refused,
    /// The call was sent, and the backend's answer did not arrive or is not
    /// its protocol. For a write see [`OutcomeUnknown`](Self::OutcomeUnknown).
    #[error("the backend's answer could not be read")]
    Malformed,
    /// The backend could not be reached, and nothing was sent.
    #[error("the backend is unavailable")]
    Unavailable,
    /// A write was sent and its fate is still unknown. Resolve against the
    /// resource journal before considering another attempt.
    #[error("the write was sent and its outcome is unknown")]
    OutcomeUnknown,
    /// An earlier call used this operation up. The backend does not read
    /// again, and it commits nothing.
    #[error("the backend has already taken a call for this operation")]
    Spent,
}

/// The binding stored with the effect in the resource's own commit journal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CommitEvidence {
    /// The operation identifier bound to the authorization.
    pub operation: OperationId,
    /// The single-use approval, independently unique across operations.
    pub approval_h: Sha256Digest,
    /// The approved version of the record.
    pub expected_preview: Sha256Digest,
    /// Digest of the exact MCP request verified by the connector.
    pub request_digest: Sha256Digest,
    /// The earliest expiry of the credential, approval and any required task.
    pub expires_at: UnixMillis,
}

/// A write admitted by the connector. Only the connector and its
/// authenticated backend protocol can construct one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriteContext(pub(crate) CommitEvidence);

impl WriteContext {
    pub(crate) fn new(
        operation: OperationId,
        approval_h: Sha256Digest,
        expected_preview: Sha256Digest,
        request_digest: Sha256Digest,
        expires_at: UnixMillis,
    ) -> Self {
        Self(CommitEvidence {
            operation,
            approval_h,
            expected_preview,
            request_digest,
            expires_at,
        })
    }

    /// The binding the backend must enforce and record at commit.
    #[must_use]
    pub const fn evidence(&self) -> &CommitEvidence {
        &self.0
    }
}

/// The future a backend call returns.
pub type BackendFuture<'a, T> = Pin<Box<dyn Future<Output = Result<T, BackendError>> + Send + 'a>>;

/// The Release 1a backend and its read-only commit lookup.
///
/// The calls take values the connector has already parsed and bounded. An
/// implementation never widens them: there is no list, no search and no
/// delete behind this port.
///
/// The connector remembers the credentials it spent in memory only. The
/// lasting memory is the backend's. Once it has read a record for an
/// attributed operation, or refused its write as full, stale or expired, it
/// reads nothing and commits nothing for that operation again, also for
/// another connector. A repeated read is answered [`BackendError::Spent`],
/// and the exact replay of a committed write returns its commit. A call that
/// found no record need not be remembered where none is added after the store
/// is made, as in [`MemoryBackend::open_durable`]. An implementation that
/// forgets the rest lets a restarted or a second connector use a spent
/// credential again.
pub trait BackendPort: Send + Sync {
    /// The internal read.
    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record>;

    /// The internal read carrying verified connector attribution so the
    /// backend store can independently stamp and journal the arrival, and
    /// take its operation once.
    fn read_attributed(
        &self,
        id: &RecordId,
        _attribution: &ArrivalAttribution,
    ) -> BackendFuture<'_, Record> {
        self.read(id)
    }

    /// Resolve a previously sent write without attempting another effect.
    /// An implementation unable to attest a commit must report uncertainty.
    fn resolve(&self, _operation: &OperationId) -> BackendFuture<'_, JournalEntry> {
        Box::pin(async { Err(BackendError::OutcomeUnknown) })
    }

    /// Check the approved version and expiry, consume the operation and
    /// approval once each and append the note in a single transaction. Only
    /// an exact replay may return an existing commit.
    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
    ) -> BackendFuture<'_, Annotation>;

    /// Check and commit a reversible write while independently recording its
    /// backend arrival attribution.
    fn annotate_attributed(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
        _attribution: &ArrivalAttribution,
    ) -> BackendFuture<'_, Annotation> {
        self.annotate(id, text, key, context)
    }
}

/// One line of the backend's journal: what was written, and whether the
/// operator took it back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalEntry {
    /// Evidence consumed by this write, retained even after retraction.
    pub evidence: CommitEvidence,
    /// The record.
    pub record: RecordId,
    /// The note as written.
    pub note: Note,
    /// Whether [`MemoryBackend::retract`] removed it.
    pub retracted: bool,
}

impl JournalEntry {
    /// Prove that a journal entry describes exactly the attempted write.
    pub(crate) fn replay(
        &self,
        id: &RecordId,
        text: &NoteText,
        key: &IdempotencyKey,
        evidence: &CommitEvidence,
    ) -> Result<Annotation, BackendError> {
        if self.record != *id
            || self.note.text != *text
            || self.note.key != *key
            || self.evidence != *evidence
        {
            return Err(BackendError::Conflict);
        }
        Ok(Annotation {
            record: id.clone(),
            note: self.note.id,
            replayed: true,
        })
    }
}

/// The Release 1a backend. [`Self::open_durable`] backs its in-memory
/// records and commit journal with a single durable transaction.
///
/// Reads and writes are serialised on one lock, which is the right size for
/// a backend whose purpose is to be the far end of one qualified path.
#[derive(Debug)]
pub struct MemoryBackend {
    state: Mutex<State>,
    arrivals: Mutex<ArrivalBook>,
    clock: Arc<dyn Clock>,
    snapshot: Option<Snapshot>,
}

impl Default for MemoryBackend {
    fn default() -> Self {
        Self::with_clock(Arc::new(SystemClock))
    }
}

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct State {
    records: BTreeMap<RecordId, Record>,
    journal: Vec<JournalEntry>,
    next_note: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pending_arrivals: Vec<PendingArrival>,
}

impl MemoryBackend {
    /// An empty backend.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// An empty backend using its own clock for commit checks.
    #[must_use]
    pub fn with_clock(clock: Arc<dyn Clock>) -> Self {
        Self {
            state: Mutex::default(),
            arrivals: Mutex::new(ArrivalBook::memory(DEFAULT_MAX_ARRIVAL_BYTES)),
            clock,
            snapshot: None,
        }
    }

    /// Open the service's record store. A seed initializes a new directory
    /// exactly once. Reopening requires an existing complete snapshot and
    /// no seed, so a lost volume cannot silently reset spent approvals.
    /// `owner` is the service's effective user ID.
    ///
    /// # Errors
    /// Refuses an in-use, non-private or invalid store, a second
    /// initialization, or a seed that exceeds the record limits.
    pub fn open_durable(
        directory: &Path,
        owner: u32,
        seed: Option<Vec<Record>>,
        clock: Arc<dyn Clock>,
    ) -> std::io::Result<Self> {
        Self::open_durable_with_max_arrival_bytes(
            directory,
            owner,
            seed,
            clock,
            DEFAULT_MAX_ARRIVAL_BYTES,
        )
    }

    /// Open the service's durable record store with an explicit arrival ledger
    /// size ceiling (bounded by [`MAX_ARRIVAL_BYTES_CEILING`]).
    ///
    /// # Errors
    /// Refuses an in-use, non-private, corrupted, or tampered store or arrival
    /// ledger, a second initialization, or a seed exceeding record bounds.
    pub fn open_durable_with_max_arrival_bytes(
        directory: &Path,
        owner: u32,
        seed: Option<Vec<Record>>,
        clock: Arc<dyn Clock>,
        max_arrival_bytes: u64,
    ) -> std::io::Result<Self> {
        let mut backend = Self::with_clock(clock);
        let snapshot = if let Some(records) = seed {
            for record in records {
                backend.seed(record).map_err(std::io::Error::other)?;
            }
            let snapshot = Snapshot::open(directory, true, owner)?;
            snapshot
                .save(&backend.lock(), None)
                .map_err(std::io::Error::other)?;
            snapshot
        } else {
            let snapshot = Snapshot::open(directory, false, owner)?;
            backend.state = Mutex::new(snapshot.load()?);
            snapshot
        };
        backend.arrivals = Mutex::new(ArrivalBook::open_durable(
            snapshot.directory.clone(),
            max_arrival_bytes,
        )?);
        backend.snapshot = Some(snapshot);
        {
            let mut state = backend.lock();
            backend.flush_pending_arrivals(&mut state).map_err(|_| {
                std::io::Error::other("failed to recover pending arrival attribution")
            })?;
        }
        Ok(backend)
    }

    /// Return the backend's hash-chained arrival ledger entries, oldest first.
    ///
    /// # Errors
    /// Refuses incomplete, unreadable or unverifiable history.
    pub fn arrivals(&self) -> std::io::Result<Vec<ChainedArrival>> {
        let state = self.lock();
        self.check_store().map_err(std::io::Error::other)?;
        if !state.pending_arrivals.is_empty() {
            return Err(std::io::Error::other("arrival recovery pending"));
        }
        Ok(self.lock_arrivals().entries()?.into_owned())
    }

    /// Adds or replaces a record. Its notes are taken as given and are not
    /// journaled: this is the operator loading data, not a write on the path.
    ///
    /// # Errors
    /// [`RecordError`] when the record is over the bounds a stored record
    /// keeps, so that no seed can make a record the path cannot read.
    pub fn seed(&self, record: Record) -> Result<(), RecordError> {
        if self.snapshot.is_some() {
            return Err(RecordError::AlreadyInitialized);
        }
        record.check_bounds()?;
        let mut state = self.lock();
        let max_note = record.notes.iter().map(|n| n.id.0).max().unwrap_or(0);
        let next_note = max_note
            .checked_add(1)
            .ok_or(RecordError::NoteIdExhausted)?;
        state.next_note = state.next_note.max(next_note);
        state.records.insert(record.id.clone(), record);
        Ok(())
    }

    /// The journal, oldest first.
    #[must_use]
    pub fn journal(&self) -> Vec<JournalEntry> {
        self.lock().journal.clone()
    }

    /// Resolve an operation from the journal that changed with the record.
    /// An absent entry does not rule out a write still in flight.
    ///
    /// If the operation's committed annotation arrival has not yet been
    /// persisted to the arrival ledger, this attempts idempotent recovery and
    /// returns `None` until durability succeeds.
    #[must_use]
    pub fn commit(&self, operation: &OperationId) -> Option<JournalEntry> {
        let mut state = self.lock();
        self.check_store().ok()?;
        let entry = state
            .journal
            .iter()
            .find(|entry| entry.evidence.operation == *operation)
            .cloned()?;
        if state
            .pending_arrivals
            .iter()
            .any(|pending| pending.attribution.operation == *operation)
            && self.flush_pending_arrivals(&mut state).is_err()
        {
            return None;
        }
        Some(entry)
    }

    /// Append any committed-but-unflushed annotation arrivals idempotently
    /// (always holding `state` before `arrivals` to preserve lock ordering),
    /// then clear them from the snapshot.
    fn flush_pending_arrivals(&self, state: &mut State) -> Result<(), BackendError> {
        if state.pending_arrivals.is_empty() {
            return Ok(());
        }
        {
            let mut arrivals = self.lock_arrivals();
            for pending in &state.pending_arrivals {
                if !arrivals.has_annotation(pending)? {
                    arrivals.record(
                        pending.arrived_at_unix_secs,
                        pending.arrived_at_subsec_ns,
                        pending.arrived_at_ms,
                        ArrivalKind::Annotation,
                        pending.record.clone(),
                        pending.attribution.clone(),
                    )?;
                }
            }
        }
        self.change(state, None, |candidate| {
            candidate.pending_arrivals.clear();
            Ok(())
        })
    }

    /// The operator's undo: removes a note the path wrote and marks it
    /// retracted in the journal. The key stays spent, so a retry of the
    /// retracted write does not write it again.
    ///
    /// This is not a tool. Nothing an agent can call reaches it.
    ///
    /// # Errors
    /// [`BackendError::NotFound`] when the record or the note does not exist,
    /// or the note was already retracted.
    pub fn retract(&self, record: &RecordId, note: NoteId) -> Result<Note, BackendError> {
        let mut state = self.lock();
        self.check_store()?;
        self.change(&mut state, None, |state| {
            let entry = state
                .journal
                .iter_mut()
                .find(|e| e.record == *record && e.note.id == note && !e.retracted)
                .ok_or(BackendError::NotFound)?;
            let stored = state
                .records
                .get_mut(record)
                .ok_or(BackendError::NotFound)?;
            entry.retracted = true;
            stored.notes.retain(|n| n.id != note);
            Ok(entry.note.clone())
        })
    }

    // Hold the same resource lock from validation through publication.
    // Never let a failed write advance the in-memory copy on its own.
    fn change<T>(
        &self,
        state: &mut State,
        expiry: Option<UnixMillis>,
        apply: impl FnOnce(&mut State) -> Result<T, BackendError>,
    ) -> Result<T, BackendError> {
        let Some(snapshot) = &self.snapshot else {
            return apply(state);
        };
        let mut candidate = state.clone();
        let result = apply(&mut candidate)?;
        snapshot.save(&candidate, expiry.map(|at| (self.clock.as_ref(), at)))?;
        *state = candidate;
        Ok(result)
    }

    fn check_store(&self) -> Result<(), BackendError> {
        if let Some(snapshot) = &self.snapshot {
            if snapshot.uncertain() {
                return Err(BackendError::OutcomeUnknown);
            }
            snapshot
                .directory
                .check()
                .map_err(|_| BackendError::Unavailable)?;
        }
        Ok(())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        // A poisoned lock means a panic while the state was held. The data is
        // a map and a vector that are each changed in one step, so what is
        // there is whole; refusing every later call would turn one failed
        // request into an outage of the backend.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn lock_arrivals(&self) -> std::sync::MutexGuard<'_, ArrivalBook> {
        self.arrivals
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn now_wall_time(&self) -> (u64, u32, UnixMillis) {
        let ms = self.clock.now();
        let (secs, subsec_ns) = SystemTime::now().duration_since(UNIX_EPOCH).map_or_else(
            |_| {
                let non_neg_ms = u64::try_from(ms.0.max(0)).unwrap_or(0);
                let secs = non_neg_ms / 1_000;
                let subsec_ns =
                    u32::try_from((non_neg_ms % 1_000).saturating_mul(1_000_000)).unwrap_or(0);
                (secs, subsec_ns)
            },
            |d| (d.as_secs(), d.subsec_nanos()),
        );
        (secs, subsec_ns, ms)
    }

    pub(crate) fn read_now(&self, id: &RecordId) -> Result<Record, BackendError> {
        self.read_attributed_now(id, None)
    }

    pub(crate) fn read_attributed_now(
        &self,
        id: &RecordId,
        attribution: Option<&ArrivalAttribution>,
    ) -> Result<Record, BackendError> {
        // Keep state locked through the arrival append. A read must not
        // consume capacity ahead of an already committed annotation.
        let mut state = self.lock();
        self.check_store().map_err(|_| BackendError::Unavailable)?;
        self.flush_pending_arrivals(&mut state)
            .map_err(|_| BackendError::Unavailable)?;
        let record = state
            .records
            .get(id)
            .cloned()
            .ok_or(BackendError::NotFound)?;
        if let Some(attr) = attribution {
            let (secs, subsec_ns, arrived_at_ms) = self.now_wall_time();
            let mut arrivals = self.lock_arrivals();
            if arrivals.spent(&attr.operation) {
                return Err(BackendError::Spent);
            }
            // Written before the record is handed out.
            arrivals.record(
                secs,
                subsec_ns,
                arrived_at_ms,
                ArrivalKind::Read,
                id.clone(),
                attr.clone(),
            )?;
        }
        Ok(record)
    }

    pub(crate) fn annotate_now(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
    ) -> Result<Annotation, BackendError> {
        self.annotate_attributed_now(id, text, key, context, None)
    }

    pub(crate) fn annotate_attributed_now(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
        attribution: Option<&ArrivalAttribution>,
    ) -> Result<Annotation, BackendError> {
        let mut state = self.lock();
        self.check_store()?;
        // Resolve exact retries before comparing versions. A successful
        // commit already changed the preview. Retractions keep all three
        // identifiers spent.
        let evidence = context.evidence();
        // Direct BackendPort callers must satisfy the same binding as UDS.
        if attribution.is_some_and(|attr| {
            attr.operation != evidence.operation || attr.request_digest != evidence.request_digest
        }) {
            return Err(BackendError::Conflict);
        }
        if let Some(earlier) = state
            .journal
            .iter()
            .find(|entry| {
                entry.evidence.operation == evidence.operation
                    || entry.evidence.approval_h == evidence.approval_h
                    || (entry.record == *id && entry.note.key == key)
            })
            .cloned()
        {
            let replayed = earlier.replay(id, &text, &key, evidence)?;
            if state
                .pending_arrivals
                .iter()
                .any(|pending| pending.attribution.operation == evidence.operation)
            {
                self.flush_pending_arrivals(&mut state)
                    .map_err(|_| BackendError::OutcomeUnknown)?;
            }
            return Ok(replayed);
        }
        let result = self.commit_note(&mut state, id, text, key, context, attribution);
        // A retraction or a clock set back could let the same write pass
        // later. The operation has had its one try. No record is added to a
        // durable store, so NotFound needs no memory.
        if let (
            Err(BackendError::Full | BackendError::StalePreview | BackendError::Expired),
            Some(attr),
        ) = (&result, attribution)
        {
            self.refuse(&mut state, id, attr);
        }
        result
    }

    // Take the operation of a write that was not committed.
    fn refuse(&self, state: &mut State, id: &RecordId, attribution: &ArrivalAttribution) {
        // A committed note that still waits for the ledger comes first in it.
        let drained = self.flush_pending_arrivals(state).is_ok();
        let (secs, subsec_ns, arrived_at_ms) = self.now_wall_time();
        let mut arrivals = self.lock_arrivals();
        if arrivals.spent(&attribution.operation) {
            return;
        }
        arrivals.spend(attribution.operation.clone());
        if !drained
            || arrivals
                .record(
                    secs,
                    subsec_ns,
                    arrived_at_ms,
                    ArrivalKind::Refused,
                    id.clone(),
                    attribution.clone(),
                )
                .is_err()
        {
            tracing::error!(
                operation = %attribution.operation,
                "a refused write is not in the arrival ledger; a restart of the store forgets it"
            );
        }
    }

    // A write that no earlier one answers, under the caller's state lock.
    fn commit_note(
        &self,
        state: &mut State,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
        attribution: Option<&ArrivalAttribution>,
    ) -> Result<Annotation, BackendError> {
        let evidence = context.evidence();
        let record = state.records.get(id).ok_or(BackendError::NotFound)?;
        if record.notes.len() >= MAX_NOTES_PER_RECORD {
            return Err(BackendError::Full);
        }
        let note_id = NoteId(state.next_note);
        let note = Note {
            id: note_id,
            text,
            key,
        };
        // Check the complete candidate before changing the record or journal.
        // The stored body can expand sixfold when the socket serialises it.
        let mut updated = record.clone();
        updated.notes.push(note.clone());
        updated.check_bounds().map_err(|_| BackendError::Full)?;
        let next_note = state.next_note.checked_add(1).ok_or(BackendError::Full)?;
        if record.preview_digest().ok() != Some(evidence.expected_preview) {
            return Err(BackendError::StalePreview);
        }
        if self.clock.now() >= evidence.expires_at {
            return Err(BackendError::Expired);
        }
        let mut pending_and_arrivals = if let Some(attr) = attribution {
            // Drain any previously committed arrivals before reserving capacity
            // and committing the next mutation so arrival ordering stays intact.
            self.flush_pending_arrivals(state)
                .map_err(|_| BackendError::Unavailable)?;
            if state.pending_arrivals.len() >= MAX_PENDING_ARRIVALS {
                return Err(BackendError::Full);
            }
            // Hold the arrival lock across capacity check, snapshot commit, and
            // arrival append (preserving `state -> arrivals` lock order) so
            // concurrent reads cannot exhaust arrival headroom mid-commit.
            let arrivals = self.lock_arrivals();
            arrivals.check_capacity_for(state.pending_arrivals.len().saturating_add(1))?;
            // One call for an operation. A refused write stays refused,
            // also when the record is again as the approver saw it.
            if arrivals.spent(&attr.operation) {
                return Err(BackendError::Spent);
            }
            let (secs, subsec_ns, arrived_at_ms) = self.now_wall_time();
            Some((
                PendingArrival {
                    arrived_at_unix_secs: secs,
                    arrived_at_subsec_ns: subsec_ns,
                    arrived_at_ms,
                    record: id.clone(),
                    attribution: attr.clone(),
                },
                arrivals,
            ))
        } else {
            None
        };
        let pending_for_snapshot = pending_and_arrivals
            .as_ref()
            .map(|(pending, _)| pending.clone());
        // All fallible validation precedes the only state change, under
        // the same lock as the version and independent replay checks.
        // Persist any attribution metadata atomically inside the snapshot so a
        // crash or arrival-log failure after commit remains recoverable.
        let annotation = self.change(state, Some(evidence.expires_at), |state| {
            state.next_note = next_note;
            state.journal.push(JournalEntry {
                evidence: evidence.clone(),
                record: id.clone(),
                note,
                retracted: false,
            });
            state.records.insert(id.clone(), updated);
            if let Some(pending) = pending_for_snapshot {
                state.pending_arrivals.push(pending);
            }
            Ok(Annotation {
                record: id.clone(),
                note: note_id,
                replayed: false,
            })
        })?;
        if let Some((pending, mut arrivals)) = pending_and_arrivals.take() {
            // The record mutation and pending arrival are already durable. If
            // persisting to arrivals.v1.jsonl or clearing the outbox fails now,
            // report OutcomeUnknown (never Unavailable) so retry, /commits, or
            // restart recovers it idempotently.
            arrivals
                .record(
                    pending.arrived_at_unix_secs,
                    pending.arrived_at_subsec_ns,
                    pending.arrived_at_ms,
                    ArrivalKind::Annotation,
                    pending.record,
                    pending.attribution,
                )
                .map_err(|_| BackendError::OutcomeUnknown)?;
            drop(arrivals);
            self.change(state, None, |candidate| {
                candidate.pending_arrivals.clear();
                Ok(())
            })
            .map_err(|_| BackendError::OutcomeUnknown)?;
        }
        Ok(annotation)
    }
}

impl BackendPort for MemoryBackend {
    fn resolve(&self, operation: &OperationId) -> BackendFuture<'_, JournalEntry> {
        let result = self.commit(operation).ok_or(BackendError::OutcomeUnknown);
        Box::pin(async move { result })
    }

    fn read(&self, id: &RecordId) -> BackendFuture<'_, Record> {
        let result = self.read_now(id);
        Box::pin(async move { result })
    }

    fn read_attributed(
        &self,
        id: &RecordId,
        attribution: &ArrivalAttribution,
    ) -> BackendFuture<'_, Record> {
        let result = self.read_attributed_now(id, Some(attribution));
        Box::pin(async move { result })
    }

    fn annotate(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
    ) -> BackendFuture<'_, Annotation> {
        let result = self.annotate_now(id, text, key, context);
        Box::pin(async move { result })
    }

    fn annotate_attributed(
        &self,
        id: &RecordId,
        text: NoteText,
        key: IdempotencyKey,
        context: &WriteContext,
        attribution: &ArrivalAttribution,
    ) -> BackendFuture<'_, Annotation> {
        let result = self.annotate_attributed_now(id, text, key, context, Some(attribution));
        Box::pin(async move { result })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    fn id(text: &str) -> RecordId {
        RecordId::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn key(text: &str) -> IdempotencyKey {
        IdempotencyKey::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn text(text: &str) -> NoteText {
        NoteText::parse(text).unwrap_or_else(|e| panic!("{e}"))
    }

    fn backend() -> MemoryBackend {
        let backend = MemoryBackend::new();
        backend
            .seed(Record {
                id: id("inv-1"),
                body: "invoice one".to_owned(),
                notes: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("{e}"));
        backend
    }

    fn proof(operation: u8, approval: u8, expected_preview: Sha256Digest) -> WriteContext {
        WriteContext::new(
            OperationId::from_random([operation; 16]),
            Sha256Digest::from_bytes([approval; 32]),
            expected_preview,
            Sha256Digest::from_bytes([7; 32]),
            UnixMillis(i64::MAX),
        )
    }

    fn preview(backend: &MemoryBackend, record: &RecordId) -> Sha256Digest {
        backend
            .read_now(record)
            .unwrap_or_else(|e| panic!("{e}"))
            .preview_digest()
            .unwrap_or_else(|e| panic!("{e}"))
    }

    #[test]
    fn a_restart_recovers_effect_and_spends_together_and_cannot_reseed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let open = |seed| MemoryBackend::open_durable(&path, owner, seed, Arc::new(SystemClock));
        assert!(open(None).is_err());
        let record = backend().read_now(&id("inv-1")).unwrap();
        let backend = open(Some(vec![record.clone()])).unwrap();
        assert!(open(None).is_err(), "another writer owns the store");
        assert_eq!(
            backend.seed(record.clone()),
            Err(RecordError::AlreadyInitialized)
        );
        let context = proof(1, 2, record.preview_digest().unwrap());
        let first = backend
            .annotate_now(&record.id, text("paid"), key("key"), &context)
            .unwrap();
        drop(backend);
        assert!(open(Some(vec![record.clone()])).is_err());
        // A transient file from an interrupted transaction cannot replace
        // the committed version when recovering.
        std::fs::write(path.join("records.pending"), b"incomplete").unwrap();
        let backend = open(None).unwrap();
        assert_eq!(backend.read_now(&record.id).unwrap().notes.len(), 1);
        let changed = preview(&backend, &record.id);
        assert_eq!(
            backend.annotate_now(&record.id, text("other"), key("k2"), &proof(3, 2, changed)),
            Err(BackendError::Conflict)
        );
        let retry = backend
            .annotate_now(&record.id, text("paid"), key("key"), &context)
            .unwrap();
        assert!(retry.replayed);
        assert_eq!(retry.note, first.note);
        backend.retract(&record.id, first.note).unwrap();
        drop(backend);
        let backend = open(None).unwrap();
        assert!(backend.commit(&context.0.operation).unwrap().retracted);
        assert_eq!(backend.read_now(&record.id), Ok(record));
        drop(backend);
        std::fs::write(path.join("records.v1"), b"corrupt").unwrap();
        assert!(open(None).is_err(), "do not start from a partial snapshot");
    }

    #[test]
    fn expiry_cleanup_stays_in_the_locked_store_if_its_path_is_replaced() {
        use std::fs;
        use std::path::PathBuf;
        #[derive(Debug)]
        struct ReplaceDirectory(PathBuf);
        impl Clock for ReplaceDirectory {
            fn now(&self) -> UnixMillis {
                fs::rename(self.0.join("store"), self.0.join("locked")).unwrap();
                fs::rename(self.0.join("other"), self.0.join("store")).unwrap();
                UnixMillis(11)
            }
        }

        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let snapshot = Snapshot::open(&path, true, owner).unwrap();
        let other = dir.path().join("other");
        fs::create_dir(&other).unwrap();
        fs::write(other.join("records.pending"), b"untouched").unwrap();
        let clock = ReplaceDirectory(dir.path().to_path_buf());
        let backend = backend();
        assert_eq!(
            snapshot.save(&backend.lock(), Some((&clock, UnixMillis(11)))),
            Err(BackendError::Expired)
        );
        assert!(!dir.path().join("locked/records.pending").exists());
        assert_eq!(
            fs::read(path.join("records.pending")).unwrap(),
            b"untouched"
        );
    }

    #[test]
    fn expiry_during_sync_aborts_before_publication() {
        use std::sync::atomic::{AtomicBool, Ordering};
        #[derive(Debug, Default)]
        struct Tick(AtomicBool);
        impl Clock for Tick {
            fn now(&self) -> UnixMillis {
                UnixMillis(if self.0.swap(true, Ordering::SeqCst) {
                    11
                } else {
                    10
                })
            }
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let record = backend().read_now(&id("inv-1")).unwrap();
        let mut context = proof(1, 2, record.preview_digest().unwrap());
        context.0.expires_at = UnixMillis(11);
        let backend = MemoryBackend::open_durable(
            &path,
            owner,
            Some(vec![record.clone()]),
            Arc::new(Tick::default()),
        )
        .unwrap();
        let write = |store: &MemoryBackend| {
            store.annotate_now(&record.id, text("paid"), key("key"), &context)
        };
        assert_eq!(write(&backend), Err(BackendError::Expired));
        assert!(backend.journal().is_empty());
        drop(backend);
        let clock = Arc::new(tatarus_core::ManualClock::new(UnixMillis(10)));
        let backend = MemoryBackend::open_durable(&path, owner, None, clock).unwrap();
        assert_eq!(backend.read_now(&record.id), Ok(record.clone()));
        assert!(backend.journal().is_empty());
        assert!(!write(&backend).unwrap().replayed);
    }

    #[test]
    fn a_stale_or_expired_write_consumes_neither_identifier() {
        let clock = Arc::new(tatarus_core::ManualClock::new(UnixMillis(10)));
        let backend = MemoryBackend::with_clock(clock.clone());
        let record = Record {
            id: id("inv-1"),
            body: "before".to_owned(),
            notes: Vec::new(),
        };
        backend
            .seed(record.clone())
            .unwrap_or_else(|e| panic!("{e}"));
        let mut context = proof(1, 2, preview(&backend, &record.id));
        context.0.expires_at = UnixMillis(11);
        let write = || backend.annotate_now(&record.id, text("paid"), key("a"), &context);
        backend
            .seed(Record {
                body: "edited after approval".into(),
                ..record.clone()
            })
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(write(), Err(BackendError::StalePreview));
        assert_eq!(backend.commit(&context.0.operation), None);
        backend
            .seed(record.clone())
            .unwrap_or_else(|e| panic!("{e}"));
        clock.set(UnixMillis(11));
        assert_eq!(write(), Err(BackendError::Expired));
        assert_eq!(backend.read_now(&record.id), Ok(record.clone()));
        assert!(backend.journal().is_empty());
        clock.set(UnixMillis(10));
        assert!(write().is_ok());
        assert_eq!(backend.journal().len(), 1);
    }

    #[test]
    fn a_refused_attributed_write_stays_refused_after_a_restart_and_a_clock_set_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let clock = Arc::new(tatarus_core::ManualClock::new(UnixMillis(11)));
        let record = backend().read_now(&id("inv-1")).unwrap();
        let mut context = proof(11, 12, record.preview_digest().unwrap());
        context.0.expires_at = UnixMillis(11);
        let attr = attribution(&context);
        let write = |store: &MemoryBackend| {
            store.annotate_attributed_now(&record.id, text("paid"), key("k"), &context, Some(&attr))
        };
        let open = |seed| MemoryBackend::open_durable(&path, owner, seed, clock.clone());

        let store = open(Some(vec![record.clone()])).unwrap();
        assert_eq!(write(&store), Err(BackendError::Expired));
        drop(store);

        clock.set(UnixMillis(10));
        let store = open(None).unwrap();
        assert_eq!(write(&store), Err(BackendError::Spent));
        assert!(store.journal().is_empty());
        let arrivals = store.arrivals().unwrap();
        assert_eq!(arrivals.len(), 1);
        assert_eq!(arrivals[0].record.kind, ArrivalKind::Refused);
    }

    // Room that a retraction makes must not let an earlier refused write in.
    #[test]
    fn a_write_refused_as_full_stays_refused_after_a_retraction_and_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let mut record = backend().read_now(&id("inv-1")).unwrap();
        record.notes = (1..)
            .take(MAX_NOTES_PER_RECORD - 1)
            .map(|n| Note {
                id: NoteId(n),
                text: text("seen"),
                key: key(&format!("seeded-{n}")),
            })
            .collect();
        let approved = record.preview_digest().unwrap();
        let context = proof(13, 14, approved);
        let attr = attribution(&context);
        let write = |store: &MemoryBackend| {
            store.annotate_attributed_now(&record.id, text("paid"), key("k"), &context, Some(&attr))
        };
        let open = |seed| MemoryBackend::open_durable(&path, owner, seed, Arc::new(SystemClock));

        let store = open(Some(vec![record.clone()])).unwrap();
        // Another writer's note takes the last place.
        let other = store
            .annotate_now(&record.id, text("held"), key("o"), &proof(15, 16, approved))
            .unwrap();
        assert_eq!(write(&store), Err(BackendError::Full));
        store.retract(&record.id, other.note).unwrap();
        drop(store);

        // The record is as the approver saw it once more.
        let store = open(None).unwrap();
        assert_eq!(write(&store), Err(BackendError::Spent));
        assert_eq!(store.read_now(&record.id), Ok(record.clone()));
        let arrivals = store.arrivals().unwrap();
        assert_eq!(arrivals.len(), 1);
        assert_eq!(arrivals[0].record.kind, ArrivalKind::Refused);
    }

    #[test]
    fn a_refused_write_the_ledger_cannot_take_stays_refused_while_the_store_runs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let clock = Arc::new(tatarus_core::ManualClock::new(UnixMillis(11)));
        let record = backend().read_now(&id("inv-1")).unwrap();
        let mut context = proof(11, 12, record.preview_digest().unwrap());
        context.0.expires_at = UnixMillis(11);
        let attr = attribution(&context);
        let store =
            MemoryBackend::open_durable(&path, owner, Some(vec![record.clone()]), clock.clone())
                .unwrap();
        let write = || {
            store.annotate_attributed_now(&record.id, text("paid"), key("k"), &context, Some(&attr))
        };

        // A file the store did not make sits at the ledger's name, so the
        // append fails. Then it is taken away and appends work again.
        std::fs::write(path.join(ARRIVAL_LOG_FILE), b"").unwrap();
        assert_eq!(write(), Err(BackendError::Expired));
        std::fs::remove_file(path.join(ARRIVAL_LOG_FILE)).unwrap();

        clock.set(UnixMillis(10));
        assert_eq!(write(), Err(BackendError::Spent));
        assert!(store.journal().is_empty());
        assert!(store.arrivals().unwrap().is_empty());
    }

    #[test]
    fn independent_operation_and_approval_uniqueness_and_exact_replay() {
        let backend = backend();
        let record = id("inv-1");
        let context = proof(1, 2, preview(&backend, &record));
        let write = |key_text: &str, proof: &WriteContext| {
            backend.annotate_now(&record, text("paid"), key(key_text), proof)
        };
        let original = write("a", &context).unwrap_or_else(|e| panic!("{e}"));
        let current = preview(&backend, &record);
        assert_ne!(context.0.expected_preview, current);
        // Each attempt has a fresh application key and a current version.
        assert_eq!(
            write("b", &proof(3, 2, current)),
            Err(BackendError::Conflict)
        );
        assert_eq!(
            write("c", &proof(1, 4, current)),
            Err(BackendError::Conflict)
        );
        let mut changed = context.clone();
        changed.0.request_digest = Sha256Digest::from_bytes([9; 32]);
        assert_eq!(write("a", &changed), Err(BackendError::Conflict));
        assert_eq!(
            write("a", &context),
            Ok(Annotation {
                replayed: true,
                ..original
            })
        );
        assert_eq!(backend.journal().len(), 1);
        let entry = backend
            .commit(&context.0.operation)
            .unwrap_or_else(|| panic!("commit missing"));
        assert_eq!(entry.evidence, context.0);
        assert_eq!(entry.note.id, original.note);
    }

    #[test]
    fn concurrent_operations_cannot_both_spend_an_approval() {
        let backend = backend();
        let record = id("inv-1");
        let digest = preview(&backend, &record);
        let gate = std::sync::Barrier::new(2);
        let race = |n| {
            gate.wait();
            backend.annotate_now(
                &record,
                text("paid"),
                key(&format!("k-{n}")),
                &proof(n, 42, digest),
            )
        };
        std::thread::scope(|scope| {
            let other = scope.spawn(|| race(2));
            let a = race(1);
            let b = other.join().unwrap_or_else(|_| panic!("racer failed"));
            assert!(matches!(
                (a, b),
                (Ok(_), Err(BackendError::Conflict)) | (Err(BackendError::Conflict), Ok(_))
            ));
        });
        assert_eq!(backend.journal().len(), 1);
        assert_eq!(
            backend
                .read_now(&record)
                .unwrap_or_else(|e| panic!("{e}"))
                .notes
                .len(),
            1
        );
    }

    #[test]
    fn a_write_is_made_once_per_key_and_a_different_text_under_the_key_is_refused() {
        let backend = backend();
        let context = proof(1, 2, preview(&backend, &id("inv-1")));
        let first = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"), &context)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(!first.replayed);
        let again = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"), &context)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(again.replayed);
        assert_eq!(again.note, first.note);
        assert_eq!(
            backend.annotate_now(&id("inv-1"), text("unpaid"), key("k1"), &context),
            Err(BackendError::Conflict)
        );
        let record = backend
            .read_now(&id("inv-1"))
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(record.notes.len(), 1);
        assert_eq!(backend.journal().len(), 1);
    }

    #[test]
    fn the_operator_can_retract_a_note_and_the_key_stays_spent() {
        let backend = backend();
        let context = proof(1, 2, preview(&backend, &id("inv-1")));
        let written = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"), &context)
            .unwrap_or_else(|e| panic!("{e}"));
        let removed = backend
            .retract(&id("inv-1"), written.note)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(removed.text, text("paid"));
        assert!(
            backend
                .read_now(&id("inv-1"))
                .unwrap_or_else(|e| panic!("{e}"))
                .notes
                .is_empty()
        );
        assert_eq!(
            backend.retract(&id("inv-1"), written.note),
            Err(BackendError::NotFound)
        );
        // The retried write is the retracted one: nothing is written again.
        let retry = backend
            .annotate_now(&id("inv-1"), text("paid"), key("k1"), &context)
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(retry.replayed);
        assert!(
            backend
                .read_now(&id("inv-1"))
                .unwrap_or_else(|e| panic!("{e}"))
                .notes
                .is_empty()
        );
        assert!(backend.journal()[0].retracted);
    }

    #[test]
    fn an_unknown_record_is_not_found_for_reads_and_writes() {
        let backend = backend();
        assert_eq!(backend.read_now(&id("nope")), Err(BackendError::NotFound));
        assert_eq!(
            backend.annotate_now(
                &id("nope"),
                text("x"),
                key("k"),
                &proof(1, 2, Sha256Digest::from_bytes([0; 32]))
            ),
            Err(BackendError::NotFound)
        );
        assert!(backend.journal().is_empty());

        // Neither is listed. No record is added to a durable store, and an
        // older backend cannot open a ledger with a `refused` line in it.
        let context = proof(3, 4, Sha256Digest::from_bytes([0; 32]));
        let attr = attribution(&context);
        assert_eq!(
            backend.read_attributed_now(&id("nope"), Some(&attr)),
            Err(BackendError::NotFound)
        );
        assert_eq!(
            backend.annotate_attributed_now(
                &id("nope"),
                text("x"),
                key("k"),
                &context,
                Some(&attr)
            ),
            Err(BackendError::NotFound)
        );
        assert!(backend.arrivals().unwrap().is_empty());
    }

    #[test]
    fn an_append_that_exceeds_the_wire_limit_changes_neither_record_nor_journal() {
        let backend = MemoryBackend::new();
        let record_id = id("control-heavy");
        backend
            .seed(Record {
                id: record_id.clone(),
                body: "\0".repeat(crate::record::MAX_RECORD_BODY_BYTES),
                notes: Vec::new(),
            })
            .unwrap_or_else(|e| panic!("{e}"));
        let escaped = text(&"\t".repeat(crate::record::MAX_NOTE_BYTES));
        backend
            .annotate_now(
                &record_id,
                escaped.clone(),
                key("first"),
                &proof(1, 2, preview(&backend, &record_id)),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let before = backend
            .read_now(&record_id)
            .unwrap_or_else(|e| panic!("{e}"));
        let journal = backend.journal();
        let next_note = backend.lock().next_note;

        assert_eq!(
            backend.annotate_now(
                &record_id,
                escaped,
                key("overflow"),
                &proof(3, 4, preview(&backend, &record_id))
            ),
            Err(BackendError::Full)
        );
        assert_eq!(backend.read_now(&record_id), Ok(before.clone()));
        assert_eq!(backend.journal(), journal);
        assert_eq!(backend.lock().next_note, next_note);
        assert!(
            serde_json::to_vec(&before)
                .unwrap_or_else(|e| panic!("{e}"))
                .len()
                <= crate::uds::MAX_BODY_BYTES
        );
    }

    #[test]
    fn exhausted_seed_note_identifiers_cannot_be_reused() {
        let backend = backend();
        let record = |note_id| Record {
            id: id("last-identifier"),
            body: "record".to_owned(),
            notes: vec![Note {
                id: NoteId(note_id),
                text: text("seed"),
                key: key("seed"),
            }],
        };
        let before = backend.lock().next_note;
        assert_eq!(
            backend.seed(record(u64::MAX)),
            Err(RecordError::NoteIdExhausted)
        );
        assert_eq!(backend.lock().next_note, before);
        assert_eq!(
            backend.read_now(&id("last-identifier")),
            Err(BackendError::NotFound)
        );

        let last = record(u64::MAX - 1);
        backend.seed(last.clone()).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            backend.annotate_now(
                &last.id,
                text("another"),
                key("another"),
                &proof(1, 2, Sha256Digest::from_bytes([0; 32]))
            ),
            Err(BackendError::Full)
        );
        assert_eq!(backend.read_now(&last.id), Ok(last));
        assert!(backend.journal().is_empty());
    }

    fn attribution(context: &WriteContext) -> ArrivalAttribution {
        ArrivalAttribution {
            operation: context.0.operation.clone(),
            txn: tatarus_core::Txn::from_random([0x42; 16]),
            request_digest: context.0.request_digest,
            audience: tatarus_core::ResourceUri::parse("https://records.internal/mcp").unwrap(),
            gateway: tatarus_core::SpiffeId::parse("spiffe://dev.example/ns/gw/sa/envoy").unwrap(),
            gateway_pod: None,
            gateway_thumbprint: tatarus_crypto::sha256(b"gw-cert"),
        }
    }

    #[test]
    fn memory_capacity_includes_the_newline_and_refuses_before_commit() {
        let store = backend();
        let record = id("inv-1");
        let context = proof(11, 12, preview(&store, &record));
        let attr = attribution(&context);
        let read = |book: &mut ArrivalBook| {
            book.record(
                1,
                0,
                UnixMillis(1000),
                ArrivalKind::Read,
                record.clone(),
                attr.clone(),
            )
        };
        let first = read(&mut ArrivalBook::memory(DEFAULT_MAX_ARRIVAL_BYTES)).unwrap();
        let line =
            u64::try_from(tatarus_canon::canonical_bytes_of(&first).unwrap().len()).unwrap() + 1;
        assert_eq!(
            read(&mut ArrivalBook::memory(line - 1)),
            Err(BackendError::Full)
        );
        let mut book = ArrivalBook::memory(line);
        assert_eq!(read(&mut book).unwrap(), first);
        assert_eq!(read(&mut book), Err(BackendError::Full));
        *store.lock_arrivals() = book;
        assert_eq!(
            store.annotate_attributed_now(&record, text("paid"), key("k"), &context, Some(&attr)),
            Err(BackendError::Full)
        );
        assert!(store.journal().is_empty());
        assert_eq!(store.arrivals().unwrap(), [first]);
    }

    #[test]
    fn direct_annotation_requires_the_commit_operation_and_digest() {
        let store = backend();
        let record = id("inv-1");
        let context = proof(11, 12, preview(&store, &record));
        for attr in [
            ArrivalAttribution {
                operation: OperationId::from_random([2; 16]),
                ..attribution(&context)
            },
            ArrivalAttribution {
                request_digest: Sha256Digest::from_bytes([42; 32]),
                ..attribution(&context)
            },
        ] {
            assert_eq!(
                store.annotate_attributed_now(
                    &record,
                    text("paid"),
                    key("k"),
                    &context,
                    Some(&attr)
                ),
                Err(BackendError::Conflict)
            );
        }
        assert!(store.journal().is_empty());
        assert!(store.arrivals().unwrap().is_empty());
    }

    #[test]
    fn reads_recover_pending_annotations_first_and_refuse_conflicting_evidence() {
        let store = backend();
        let record = id("inv-1");
        let context = proof(11, 12, preview(&store, &record));
        store
            .annotate_now(&record, text("paid"), key("k"), &context)
            .unwrap();
        // Model a committed effect whose arrival append did not finish.
        let mut pending = PendingArrival {
            arrived_at_unix_secs: 1,
            arrived_at_subsec_ns: 0,
            arrived_at_ms: UnixMillis(1000),
            record: record.clone(),
            attribution: attribution(&context),
        };
        store.lock().pending_arrivals.push(pending.clone());
        assert!(store.arrivals().is_err());
        let read = attribution(&proof(21, 22, context.0.expected_preview));
        store.read_attributed_now(&record, Some(&read)).unwrap();
        let log = store.arrivals().unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].record.kind, ArrivalKind::Annotation);
        assert_eq!(log[0].record.attribution, pending.attribution);
        assert_eq!(log[1].record.kind, ArrivalKind::Read);

        // The same operation alone cannot settle a different pending row.
        pending.attribution.gateway_thumbprint = tatarus_crypto::sha256(b"other");
        store.lock().pending_arrivals.push(pending);
        assert_eq!(store.read_now(&record), Err(BackendError::Unavailable));
        assert!(store.commit(&context.0.operation).is_none());
        assert_eq!(store.lock().pending_arrivals.len(), 1);
    }

    #[test]
    fn committed_annotation_attribution_recovers_across_failure_and_restart_without_duplication() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("store");
        let owner = dir.path().metadata().unwrap().uid();
        let clock = Arc::new(tatarus_core::ManualClock::new(UnixMillis(
            1_700_000_000_000,
        )));
        let record = backend().read_now(&id("inv-1")).unwrap();
        let mut context = proof(11, 12, record.preview_digest().unwrap());
        context.0.expires_at = UnixMillis(1_700_000_060_000);
        let op = context.0.operation.clone();
        let attr = attribution(&context);

        // 1. Commit an attributed annotation, then simulate a crash/write failure
        //    leaving the snapshot with the pending arrival before arrivals.v1.jsonl.
        let store =
            MemoryBackend::open_durable(&path, owner, Some(vec![record.clone()]), clock.clone())
                .unwrap();
        let first = store
            .annotate_attributed_now(&record.id, text("paid"), key("k-1"), &context, Some(&attr))
            .unwrap();
        let history = store.arrivals().unwrap();
        assert_eq!(history.len(), 1);
        let recorded_entry = history[0].record.clone();
        let pending = PendingArrival {
            arrived_at_unix_secs: recorded_entry.arrived_at_unix_secs,
            arrived_at_subsec_ns: recorded_entry.arrived_at_subsec_ns,
            arrived_at_ms: recorded_entry.arrived_at_ms,
            record: recorded_entry.record.clone(),
            attribution: recorded_entry.attribution.clone(),
        };

        // Simulate arrival already written on disk while snapshot still holds pending.
        {
            let mut state = store.lock();
            store
                .change(&mut state, None, |candidate| {
                    candidate.pending_arrivals.push(pending.clone());
                    Ok(())
                })
                .unwrap();
            store.lock_arrivals().poison_for_test();
        }
        // While the arrival ledger is poisoned, commit() and exact retry fail closed.
        assert_eq!(store.commit(&op), None);
        assert_eq!(
            store.annotate_attributed_now(
                &record.id,
                text("paid"),
                key("k-1"),
                &context,
                Some(&attr)
            ),
            Err(BackendError::OutcomeUnknown)
        );
        drop(store);

        // Reopen clears pending_arrivals without duplicating the already-written arrival.
        let reopened = MemoryBackend::open_durable(&path, owner, None, clock.clone()).unwrap();
        assert!(reopened.commit(&op).is_some());
        assert_eq!(reopened.arrivals().unwrap().len(), 1);
        assert!(reopened.lock().pending_arrivals.is_empty());
        let retry = reopened
            .annotate_attributed_now(&record.id, text("paid"), key("k-1"), &context, Some(&attr))
            .unwrap();
        assert!(retry.replayed);
        assert_eq!(retry.note, first.note);
        assert_eq!(reopened.arrivals().unwrap().len(), 1);

        // 2. Now simulate a crash where records.v1 persisted pending_arrivals and
        //    arrivals.v1.jsonl was never created yet.
        {
            let mut state = reopened.lock();
            reopened
                .change(&mut state, None, |candidate| {
                    candidate.pending_arrivals.push(pending);
                    Ok(())
                })
                .unwrap();
        }
        drop(reopened);
        std::fs::remove_file(path.join(ARRIVAL_LOG_FILE)).unwrap();

        let recovered = MemoryBackend::open_durable(&path, owner, None, clock).unwrap();
        assert!(recovered.commit(&op).is_some());
        assert!(recovered.lock().pending_arrivals.is_empty());
        let recovered_arrivals = recovered.arrivals().unwrap();
        assert_eq!(recovered_arrivals.len(), 1);
        assert_eq!(recovered_arrivals[0].record.attribution, attr);
        assert_eq!(
            recovered_arrivals[0].record.arrived_at_ms,
            recorded_entry.arrived_at_ms
        );
    }
}
