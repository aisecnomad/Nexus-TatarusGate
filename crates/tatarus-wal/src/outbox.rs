//! Durable retry of signed dispatch outcomes. No payload, credential or
//! connector is available here. Losing an acknowledgement can at worst
//! resend the same envelope. Replicas deduplicate it by digest.

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use tatarus_core::Sha256Digest;
use tatarus_trust::TrustRoots;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

use crate::store::{decode_entry, default_log_options, encode_entry};
use crate::{Durable, FramedLog, LogError, Statement, StoreError, WalClient, WalRecord, Writer};

/// Limit both disk use and the number of records reconstructed at startup.
/// One permit belongs to each open call or uncompacted frame.
const CAPACITY: usize = 4096;

type Pending = BTreeMap<Sha256Digest, WalRecord>;

/// A node-local journal. The service must run [`Self::recover`] periodically.
/// One process holds the directory lock for the lifetime of this value.
pub struct OutcomeJournal {
    log: FramedLog,
    writer: Writer,
    roots: TrustRoots,
    capacity: Arc<Semaphore>,
    pending: Mutex<Pending>,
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
    /// chain against this instance and the pinned roots.
    ///
    /// # Errors
    /// Refuses an invalid record, a second opener or a storage error.
    pub fn open(dir: &Path, writer: Writer, roots: TrustRoots) -> Result<Arc<Self>, JournalError> {
        let mut pending = Pending::new();
        let mut result = Ok(());
        let (log, report) = FramedLog::open(dir, default_log_options(), &mut |seq, bytes| {
            if result.is_err() {
                return;
            }
            result = (|| {
                if usize::try_from(seq).unwrap_or(usize::MAX) > CAPACITY {
                    return Err(JournalError::Capacity);
                }
                let (record, _) = decode_entry(seq, bytes)?;
                verify(&record, &roots, &writer)?;
                pending.insert(record.digest(), record);
                Ok(())
            })();
        })?;
        result?;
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
            roots,
            capacity: Arc::new(Semaphore::new(CAPACITY.saturating_sub(used))),
            pending: Mutex::new(pending),
            generation: RwLock::new(()),
        }))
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
        let records: Vec<_> = self.pending.lock().await.values().cloned().collect();
        for record in records {
            if let Ok(ack) = wal.append(&record).await {
                self.acknowledge(&ack).await;
            }
        }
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
        .map_err(|_| JournalError::Log(LogError::Closed))?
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
                .map(encode)
                .collect::<Result<Vec<_>, _>>()?;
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
        verify(&record, &self.roots, &self.writer)?;
        let bytes = encode(&record)?;
        let _generation = self.generation.read().await;
        self.log.append(bytes).await?;
        // The frame now owns the permit, including across a restart.
        permit.forget();
        self.pending.lock().await.insert(record.digest(), record);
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
