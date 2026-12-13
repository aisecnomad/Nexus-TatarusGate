//! Durable retry of signed dispatch outcomes. No payload, credential or
//! connector is available here. Losing an acknowledgement can at worst
//! resend the same envelope. Replicas deduplicate it by digest.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};

use tatarus_core::Sha256Digest;
use tatarus_trust::TrustRoots;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

use crate::store::{decode_entry, default_log_options, encode_entry};
use crate::{Durable, FramedLog, LogError, Statement, StoreError, WalClient, WalRecord, Writer};

/// Limit both disk use and the number of records reconstructed at startup.
/// One permit belongs to each open call or uncompacted frame.
const CAPACITY: usize = 4096;

/// Stop a single recovery pass after this many consecutive WAL append failures
/// so a prolonged WAL outage cannot stall compaction or backlog reporting.
const MAX_CONSECUTIVE_WAL_FAILURES: usize = 4;

struct PendingEntry {
    record: WalRecord,
    encoded: Vec<u8>,
}

type Pending = BTreeMap<Sha256Digest, PendingEntry>;

/// A node-local journal. The service must run [`Self::recover`] periodically.
/// One process holds the directory lock for the lifetime of this value.
pub struct OutcomeJournal {
    log: FramedLog,
    writer: Writer,
    roots: StdRwLock<TrustRoots>,
    capacity: Arc<Semaphore>,
    pending: Mutex<Pending>,
    // Serialize recovery passes without holding the pending index during I/O.
    // Resume after the last attempted digest even when that entry was removed.
    recovery_cursor: Mutex<Option<Sha256Digest>>,
    // Concurrent appends share a group commit. Compaction excludes every
    // append until both the disk and the in-memory index agree.
    generation: RwLock<()>,
}

/// A slot reserved before the corresponding intent is dispatched.
pub struct OutcomeSlot {
    journal: Arc<OutcomeJournal>,
    permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for OutcomeSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutcomeSlot").finish_non_exhaustive()
    }
}

/// Why an outcome journal cannot be trusted or updated.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// Disk, locking, or frame failure.
    #[error(transparent)]
    Log(#[from] LogError),
    /// Encoding or decoding failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The outcome does not belong to this writer or did not verify.
    #[error("invalid signed outcome or wrong writer in outcome journal")]
    Invalid,
    /// Disk contents exceed the bound for this service.
    #[error("outcome journal exceeds capacity")]
    Capacity,
}

fn verify(record: &WalRecord, roots: &TrustRoots, writer: &Writer) -> Result<(), JournalError> {
    let chain = record.chain().ok_or(JournalError::Invalid)?;
    let Statement::Outcome(outcome) = Statement::parse(record.kind(), &record.envelope().payload)
        .map_err(|_| JournalError::Invalid)?
    else {
        return Err(JournalError::Invalid);
    };
    // Check attribution at signing time. Replicas still apply their own
    // current-time checks. Never re-sign expired records to force acceptance.
    let verified = record
        .verify_with_chain(chain, roots, outcome.time)
        .map_err(|_| JournalError::Invalid)?;
    if outcome.resolved_by.is_some() || verified.writer() != writer {
        return Err(JournalError::Invalid);
    }
    Ok(())
}

fn encode(record: &WalRecord) -> Result<Vec<u8>, JournalError> {
    let chain = record.chain().ok_or(JournalError::Invalid)?;
    Ok(encode_entry(record.envelope(), chain)?)
}

impl OutcomeJournal {
    /// Open before serving. Verify every retained envelope and certificate
    /// chain against this instance and the pinned roots before modifying any
    /// segment on disk.
    ///
    /// # Errors
    /// Refuses an invalid record, a second opener or a storage error.
    pub fn open(dir: &Path, writer: Writer, roots: TrustRoots) -> Result<Arc<Self>, JournalError> {
        let mut pending = Pending::new();
        let (log, report) = FramedLog::open_checked(dir, default_log_options(), |seq, bytes| {
            if usize::try_from(seq).unwrap_or(usize::MAX) > CAPACITY {
                return Err(JournalError::Capacity);
            }
            let (record, _) = decode_entry(seq, bytes)?;
            verify(&record, &roots, &writer)?;
            pending.insert(
                record.digest(),
                PendingEntry {
                    record,
                    encoded: bytes.to_vec(),
                },
            );
            Ok(())
        })?;
        if report.dropped_bytes != 0 {
            tracing::error!(
                bytes = report.dropped_bytes,
                "outcome journal tail repaired; reconcile outstanding intents"
            );
        }
        let used = usize::try_from(report.records).map_err(|_| JournalError::Capacity)?;
        Ok(Arc::new(Self {
            log,
            writer,
            roots: StdRwLock::new(roots),
            capacity: Arc::new(Semaphore::new(CAPACITY.saturating_sub(used))),
            pending: Mutex::new(pending),
            recovery_cursor: Mutex::new(None),
            generation: RwLock::new(()),
        }))
    }

    /// Replace the trust roots used to verify newly staged outcomes after a CA
    /// bundle reload. Already-staged outcomes stay verified against the roots
    /// that were active when they were staged.
    pub fn replace_roots(&self, roots: TrustRoots) {
        let mut guard = self.roots.write().unwrap_or_else(PoisonError::into_inner);
        *guard = roots;
    }

    /// Refuse new dispatch when the journal is full, unavailable or for a
    /// different writer. Dropping an unused slot releases it.
    #[must_use]
    pub fn reserve(self: &Arc<Self>, writer: &Writer) -> Option<OutcomeSlot> {
        if self.log.is_poisoned() || writer != &self.writer {
            return None;
        }
        Some(OutcomeSlot {
            journal: self.clone(),
            permit: self.capacity.clone().try_acquire_owned().ok()?,
        })
    }

    /// Retry one snapshot, then atomically discard only acknowledged
    /// records. Returns the remaining backlog, including new arrivals.
    /// A cancelled pass may leave acknowledged records for the next pass.
    ///
    /// # Errors
    /// On compaction failure keep all remaining records and stop admission.
    pub async fn recover(self: &Arc<Self>, wal: &WalClient) -> Result<usize, JournalError> {
        let mut cursor = self.recovery_cursor.lock().await;
        // Reclaim acknowledged frames first. A disk failure closes admission,
        // but the WAL can still accept the signed records held in memory.
        let reclaim = self.compact_detached().await;
        let mut records: Vec<_> = self
            .pending
            .lock()
            .await
            .values()
            .map(|entry| entry.record.clone())
            .collect();
        // The snapshot is in digest order. A permanently refused prefix
        // must not consume every pass's consecutive failure budget.
        if let Some(last) = *cursor {
            let start = records.partition_point(|record| record.digest() <= last);
            records.rotate_left(start);
        }
        let mut consecutive_failures = 0usize;
        for record in records {
            *cursor = Some(record.digest());
            if let Ok(ack) = wal.append(&record).await {
                consecutive_failures = 0;
                self.acknowledge(&ack).await;
            } else {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= MAX_CONSECUTIVE_WAL_FAILURES {
                    break;
                }
            }
        }
        reclaim?;
        self.compact_detached().await
    }

    async fn compact_detached(self: &Arc<Self>) -> Result<usize, JournalError> {
        let journal = self.clone();
        // Cancellation must not return permits before the new generation
        // commits, nor leave a queued replace racing the next append.
        tokio::spawn(async move {
            let result = journal.compact().await;
            if result.is_err() {
                journal.capacity.close();
            }
            result
        })
        .await
        .map_err(|_| {
            self.capacity.close();
            JournalError::Log(LogError::Closed)
        })?
    }

    async fn acknowledge(&self, ack: &Durable) {
        self.pending.lock().await.remove(&ack.digest());
    }

    async fn compact(&self) -> Result<usize, JournalError> {
        let _exclusive = self.generation.write().await;
        let pending = self.pending.lock().await;
        let used = usize::try_from(self.log.last_seq()).map_err(|_| JournalError::Capacity)?;
        let freed = used.saturating_sub(pending.len());
        if freed != 0 {
            let keep = pending
                .values()
                .map(|entry| entry.encoded.clone())
                .collect();
            self.log.replace_with(keep).await?;
            self.capacity.add_permits(freed);
        }
        Ok(pending.len())
    }

    async fn stage(
        &self,
        permit: OwnedSemaphorePermit,
        record: WalRecord,
    ) -> Result<(), JournalError> {
        {
            let roots = self.roots.read().map_err(|_| JournalError::Invalid)?;
            verify(&record, &roots, &self.writer)?;
        }
        let encoded = encode(&record)?;
        let _generation = self.generation.read().await;
        self.log.append(encoded.clone()).await?;
        // The frame now owns the permit, including across a restart.
        permit.forget();
        self.pending
            .lock()
            .await
            .insert(record.digest(), PendingEntry { record, encoded });
        Ok(())
    }
}

impl OutcomeSlot {
    /// Stage a signed outcome for recovery without waiting for a WAL quorum.
    /// This lets the recorder retain a `not_sent` close for a minority intent
    /// without waiting through a second WAL deadline on the refusal path.
    /// A local failure is logged and stops subsequent admission. Staging
    /// alone never proves that the outcome reached a quorum.
    pub async fn defer(self, record: &WalRecord) {
        let Self { journal, permit } = self;
        let staging = journal.clone();
        let copy = record.clone();
        let staged = tokio::spawn(async move {
            if let Err(error) = staging.stage(permit, copy).await {
                staging.capacity.close();
                tracing::error!(
                    %error,
                    "local outcome staging failed; admission stopped, reconcile with backend"
                );
            }
        })
        .await;
        if let Err(error) = staged {
            journal.capacity.close();
            tracing::error!(%error, "outcome staging task failed; reconcile with backend");
        }
    }

    /// Persist a signed outcome before the first remote attempt. If storage
    /// fails after the backend has acted, still attempt the remote quorum and
    /// stop subsequent admissions. Only a remote quorum yields [`Durable`].
    ///
    /// # Errors
    /// Returns the quorum failure, whether or not local staging succeeded.
    pub async fn append(
        self,
        wal: &WalClient,
        record: &WalRecord,
    ) -> Result<Durable, crate::WalError> {
        let journal = self.journal.clone();
        self.defer(record).await;
        let ack = wal.append(record).await?;
        journal.acknowledge(&ack).await;
        Ok(ack)
    }
}
