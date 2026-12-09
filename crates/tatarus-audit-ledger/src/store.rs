//! The ledger on disk: an append-only journal of what the ledger admitted, kept on
//! [`tatarus_wal::FramedLog`] and replayed through the ledger's own admission paths at open.
//!
//! [`AuditLedger`] holds its state in memory. [`PersistentLedger`] wraps one and writes a
//! record to the journal for every change the ledger admits, acknowledging the change to its
//! caller only once the record is on disk. Opening the directory again reads every record and
//! replays it onto an empty ledger, so the ledger after a restart holds exactly what it
//! acknowledged before.
//!
//! # Journal records
//!
//! A record is the RFC 8785 canonical JSON of one event: a node chain registered, a receipt
//! appended, a checkpoint stored or re-stored with an advanced status, a quarantine, a stream
//! flushed, an unflushed disconnect, or a spool recovery. Each carries what the ledger needs to
//! admit it again under the same pinned [`TrustRoots`] without a Key Manager: a checkpoint
//! record carries the ledger's countersignature as it was made, and a quarantine the ledger's
//! signed statement. Replay verifies every signature again
//! ([`AuditLedger::restore_checkpoint`], [`AuditLedger::restore_quarantine`]); nothing is
//! trusted for being on disk.
//!
//! # Durability and `Ok`
//!
//! The log frames each record with its length and a CRC-32 over both, writes it to the current
//! segment and returns only after `fdatasync` has returned (`tatarus_wal::framed`, "What `Ok`
//! means"). A method of [`PersistentLedger`] that returns `Ok` has its change on disk.
//!
//! When the journal write fails the ledger in memory is already ahead of the disk, so the
//! handle is **poisoned**: every later change returns [`LedgerError::StorePoisoned`] until the
//! directory is opened again, which reads what is really on disk. Reads of the in-memory ledger
//! still work, but what they show past the last acknowledged change is not durable. The record
//! that failed may or may not be on disk; a caller that retries after reopening tolerates a
//! duplicate, which every event here does: registering the same chain, marking the same gap and
//! restoring the same checkpoint or quarantine again are accepted and change nothing, and a
//! receipt or checkpoint already stored is refused by its sequence number without harm.
//!
//! # Recovery
//!
//! The log repairs one torn trailing record and refuses anything else, by the rule
//! `tatarus_wal::framed` documents under "Recovery": an incomplete frame at the end of the
//! last segment, with nothing verifying after it, is what one interrupted append leaves behind
//! and is truncated, reported in [`OpenReport::torn_tail`]; a frame that fails before a frame
//! that verifies, a damaged region longer than one frame, or damage in any segment but the last
//! is refused with [`LedgerError::Store`] and the files are left for a person to inspect. The
//! one record a torn tail can lose was never acknowledged. A record that is whole but does not
//! replay (a signature that no longer verifies, a sequence number out of place) is refused with
//! [`LedgerError::InvalidStoredRecord`], naming its position.

use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::KeyManager;
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{CertifiedKey, NodeChain, TrustRoots};
use tatarus_wal::framed::{FramedLog, LogError};
pub use tatarus_wal::framed::{FramedLogOptions, OpenReport, TornTail, TornTailKind};

use crate::chain::{
    AuditLedger, ChainGap, CheckpointStatus, CountersignedCheckpoint, LedgerError, NodeInstanceId,
    QuarantinedCheckpoint, ReplicaLimits, SignedCheckpoint, SignedReceipt,
};

/// The largest journal record: a spool recovery of many receipts.
pub const MAX_JOURNAL_RECORD_BYTES: usize = 16 * 1024 * 1024;

/// The size at which the journal starts a new segment file.
pub const JOURNAL_SEGMENT_BYTES: u64 = 256 * 1024 * 1024;

/// Nesting and node bounds for one journal record. A spool recovery of 25,000 receipts stays
/// inside the node bound; a longer recovery is journaled in parts by the caller.
const JOURNAL_LIMITS: Limits = Limits::new(MAX_JOURNAL_RECORD_BYTES, 16, 1 << 20);

/// The [`FramedLogOptions`] a ledger journal uses unless the deployment sizes its own.
#[must_use]
pub const fn default_journal_options() -> FramedLogOptions {
    FramedLogOptions {
        max_segment_bytes: JOURNAL_SEGMENT_BYTES,
        max_record_bytes: MAX_JOURNAL_RECORD_BYTES,
    }
}

/// One change the ledger admitted, as the journal stores it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum LedgerEvent {
    /// [`AuditLedger::register_node_chain`] at `as_of`.
    NodeChain { chain: NodeChain, as_of: UnixMillis },
    /// [`AuditLedger::append_receipt`] at `as_of`.
    Receipt {
        envelope: Envelope,
        as_of: UnixMillis,
    },
    /// A checkpoint stored by [`AuditLedger::submit_checkpoint`], or re-stored with an advanced
    /// status by [`AuditLedger::countersign_pending_checkpoints`].
    Checkpoint { record: CountersignedCheckpoint },
    /// [`AuditLedger::quarantine_checkpoints`], one record per checkpoint set aside.
    Quarantine { record: QuarantinedCheckpoint },
    /// [`AuditLedger::close_stream_flushed_instance`].
    StreamFlushed { instance: NodeInstanceId },
    /// [`AuditLedger::mark_unflushed_disconnect_instance`].
    UnflushedDisconnect {
        instance: NodeInstanceId,
        detected_at: UnixMillis,
    },
    /// [`AuditLedger::recover_spool_gap_instance`] at `as_of`.
    SpoolRecovered {
        instance: NodeInstanceId,
        receipts: Vec<Envelope>,
        as_of: UnixMillis,
    },
}

/// An [`AuditLedger`] whose every admitted change is on disk before it is acknowledged.
///
/// Reads go through [`PersistentLedger::ledger`]. Changes go through the methods here, which
/// apply the change to the ledger, then write it to the journal, and return `Ok` only once the
/// journal has synchronised it. See the module documentation for what a failed write means.
#[derive(Debug)]
pub struct PersistentLedger {
    ledger: AuditLedger,
    roots: TrustRoots,
    log: FramedLog,
    poisoned: bool,
}

impl PersistentLedger {
    /// Opens the journal in `dir`, creating it if it does not exist, and replays every record
    /// onto an empty ledger running under `ledger_identity` with `limits`, verifying each
    /// against `roots`.
    ///
    /// The directory is locked for the life of the handle; a second opener is refused. The
    /// replay reads the whole journal and blocks.
    ///
    /// # Errors
    /// Returns [`LedgerError::Store`] when the directory cannot be locked or read, or when a
    /// segment is damaged beyond a torn tail (module documentation, "Recovery"), and
    /// [`LedgerError::InvalidStoredRecord`] when a record is whole but does not replay. In both
    /// cases nothing is changed on disk beyond the repair of a torn tail.
    pub fn open(
        dir: &Path,
        ledger_identity: SpiffeId,
        limits: ReplicaLimits,
        roots: TrustRoots,
        options: FramedLogOptions,
    ) -> Result<(Self, OpenReport), LedgerError> {
        let mut ledger = AuditLedger::with_limits(ledger_identity, limits);
        let mut failed: Option<(u64, LedgerError)> = None;
        let (log, report) = {
            let mut visit = |seq: u64, bytes: &[u8]| {
                if failed.is_some() {
                    return;
                }
                if let Err(err) = replay(&mut ledger, &roots, bytes) {
                    failed = Some((seq, err));
                }
            };
            FramedLog::open(dir, options, &mut visit).map_err(store_error)?
        };
        if let Some((seq, err)) = failed {
            return Err(LedgerError::InvalidStoredRecord(format!(
                "journal record {seq}: {err}"
            )));
        }
        Ok((
            Self {
                ledger,
                roots,
                log,
                poisoned: false,
            },
            report,
        ))
    }

    /// The ledger as it stands in memory. Everything it shows was acknowledged, unless the
    /// handle is poisoned ([`Self::is_poisoned`]).
    #[must_use]
    pub const fn ledger(&self) -> &AuditLedger {
        &self.ledger
    }

    /// The pinned roots every record is verified against.
    #[must_use]
    pub const fn roots(&self) -> &TrustRoots {
        &self.roots
    }

    /// Whether a journal write has failed since the handle was opened. A poisoned handle
    /// refuses every change (module documentation, "Durability and `Ok`").
    #[must_use]
    pub const fn is_poisoned(&self) -> bool {
        self.poisoned
    }

    /// The sequence number of the last record the journal holds, or 0 for an empty one.
    #[must_use]
    pub fn journal_len(&self) -> u64 {
        self.log.last_seq()
    }

    /// [`AuditLedger::register_node_chain`], journaled.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn register_node_chain(
        &mut self,
        chain: NodeChain,
        as_of: UnixMillis,
    ) -> Result<CertifiedKey, LedgerError> {
        self.refuse_if_poisoned()?;
        let certified = self
            .ledger
            .register_node_chain(chain.clone(), &self.roots, as_of)?;
        self.journal(&LedgerEvent::NodeChain { chain, as_of })?;
        Ok(certified)
    }

    /// [`AuditLedger::append_receipt`], journaled.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn append_receipt(
        &mut self,
        signed: &SignedReceipt,
        as_of: UnixMillis,
    ) -> Result<(u64, Sha256Digest), LedgerError> {
        self.refuse_if_poisoned()?;
        let admitted = self.ledger.append_receipt(signed, &self.roots, as_of)?;
        self.journal(&LedgerEvent::Receipt {
            envelope: signed.envelope.clone(),
            as_of,
        })?;
        Ok(admitted)
    }

    /// [`AuditLedger::submit_checkpoint`], journaled with the status the ledger gave it.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn submit_checkpoint(
        &mut self,
        checkpoint: &SignedCheckpoint,
        key_manager: &dyn KeyManager,
        received_at: UnixMillis,
    ) -> Result<CountersignedCheckpoint, LedgerError> {
        self.refuse_if_poisoned()?;
        let record =
            self.ledger
                .submit_checkpoint(checkpoint, &self.roots, key_manager, received_at)?;
        self.journal(&LedgerEvent::Checkpoint {
            record: record.clone(),
        })?;
        Ok(record)
    }

    /// [`AuditLedger::countersign_pending_checkpoints`], journaling every checkpoint whose
    /// status advanced, on every replica, whether or not the call as a whole succeeded.
    ///
    /// # Errors
    /// [`LedgerError::StorePoisoned`] or [`LedgerError::Store`] first, since a change that is
    /// not on disk matters more than one replica's refusal; then the ledger's errors.
    pub fn countersign_pending_checkpoints(
        &mut self,
        key_manager: &dyn KeyManager,
        as_of: UnixMillis,
    ) -> Result<usize, LedgerError> {
        self.refuse_if_poisoned()?;
        let before = self.checkpoint_statuses();
        let outcome = self
            .ledger
            .countersign_pending_checkpoints(key_manager, as_of);
        let mut changed = Vec::new();
        for instance in self.ledger.instances() {
            for cp in self.ledger.checkpoints_for_instance(instance) {
                let key = (instance.clone(), cp.payload.checkpoint_seq);
                let unchanged = before
                    .iter()
                    .any(|(k, status)| *k == key && *status == cp.status);
                if !unchanged {
                    changed.push(cp.clone());
                }
            }
        }
        for record in changed {
            self.journal(&LedgerEvent::Checkpoint { record })?;
        }
        outcome
    }

    /// [`AuditLedger::close_stream_flushed_instance`], journaled.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn close_stream_flushed_instance(
        &mut self,
        instance: &NodeInstanceId,
    ) -> Result<(), LedgerError> {
        self.refuse_if_poisoned()?;
        self.ledger.close_stream_flushed_instance(instance)?;
        self.journal(&LedgerEvent::StreamFlushed {
            instance: instance.clone(),
        })
    }

    /// [`AuditLedger::mark_unflushed_disconnect_instance`], journaled.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn mark_unflushed_disconnect_instance(
        &mut self,
        instance: &NodeInstanceId,
        detected_at: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        self.refuse_if_poisoned()?;
        let gap = self
            .ledger
            .mark_unflushed_disconnect_instance(instance, detected_at)?;
        self.journal(&LedgerEvent::UnflushedDisconnect {
            instance: instance.clone(),
            detected_at,
        })?;
        Ok(gap)
    }

    /// [`AuditLedger::recover_spool_gap_instance`], journaled as one record. A recovery whose
    /// receipts do not fit one record ([`MAX_JOURNAL_RECORD_BYTES`]) is refused before the
    /// ledger sees it; the caller recovers in parts.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn recover_spool_gap_instance(
        &mut self,
        instance: &NodeInstanceId,
        recovered_receipts: &[SignedReceipt],
        as_of: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        self.refuse_if_poisoned()?;
        let event = LedgerEvent::SpoolRecovered {
            instance: instance.clone(),
            receipts: recovered_receipts
                .iter()
                .map(|r| r.envelope.clone())
                .collect(),
            as_of,
        };
        let bytes = encode(&event)?;
        if bytes.len() > MAX_JOURNAL_RECORD_BYTES {
            return Err(LedgerError::Store(format!(
                "a spool recovery of {} bytes does not fit one journal record of {MAX_JOURNAL_RECORD_BYTES}",
                bytes.len()
            )));
        }
        let gap = self.ledger.recover_spool_gap_instance(
            instance,
            recovered_receipts,
            &self.roots,
            as_of,
        )?;
        self.journal_bytes(bytes)?;
        Ok(gap)
    }

    /// [`AuditLedger::quarantine_checkpoints`], journaled one record per checkpoint set aside.
    ///
    /// # Errors
    /// The ledger's errors, then [`LedgerError::StorePoisoned`] or [`LedgerError::Store`].
    pub fn quarantine_checkpoints(
        &mut self,
        instance: &NodeInstanceId,
        checkpoint_seqs: &[u64],
        operator: &SpiffeId,
        key_manager: &dyn KeyManager,
        quarantined_at: UnixMillis,
    ) -> Result<Vec<QuarantinedCheckpoint>, LedgerError> {
        self.refuse_if_poisoned()?;
        let set_aside = self.ledger.quarantine_checkpoints(
            instance,
            checkpoint_seqs,
            operator,
            key_manager,
            quarantined_at,
        )?;
        for record in &set_aside {
            self.journal(&LedgerEvent::Quarantine {
                record: record.clone(),
            })?;
        }
        Ok(set_aside)
    }

    fn checkpoint_statuses(&self) -> Vec<((NodeInstanceId, u64), CheckpointStatus)> {
        let mut out = Vec::new();
        for instance in self.ledger.instances() {
            for cp in self.ledger.checkpoints_for_instance(instance) {
                out.push((
                    (instance.clone(), cp.payload.checkpoint_seq),
                    cp.status.clone(),
                ));
            }
        }
        out
    }

    const fn refuse_if_poisoned(&self) -> Result<(), LedgerError> {
        if self.poisoned {
            return Err(LedgerError::StorePoisoned);
        }
        Ok(())
    }

    fn journal(&mut self, event: &LedgerEvent) -> Result<(), LedgerError> {
        let bytes = encode(event)?;
        self.journal_bytes(bytes)
    }

    fn journal_bytes(&mut self, bytes: Vec<u8>) -> Result<(), LedgerError> {
        match block_on(self.log.append(bytes)) {
            Ok(_) => Ok(()),
            Err(err) => {
                // The ledger in memory is ahead of the disk: nothing more is acknowledged
                // until the directory is opened again and shows what is really there.
                self.poisoned = true;
                Err(store_error(err))
            }
        }
    }
}

fn encode(event: &LedgerEvent) -> Result<Vec<u8>, LedgerError> {
    canonical_bytes_of(event).map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))
}

fn store_error(err: LogError) -> LedgerError {
    LedgerError::Store(err.to_string())
}

/// Applies one journal record to `ledger`, verifying it against `roots`.
fn replay(ledger: &mut AuditLedger, roots: &TrustRoots, bytes: &[u8]) -> Result<(), LedgerError> {
    let event: LedgerEvent =
        parse_as(bytes, &JOURNAL_LIMITS).map_err(|_| LedgerError::NonCanonicalPayload)?;
    match event {
        LedgerEvent::NodeChain { chain, as_of } => {
            ledger.register_node_chain(chain, roots, as_of).map(|_| ())
        }
        LedgerEvent::Receipt { envelope, as_of } => ledger
            .append_receipt(&SignedReceipt { envelope }, roots, as_of)
            .map(|_| ()),
        LedgerEvent::Checkpoint { record } => ledger.restore_checkpoint(&record, roots),
        LedgerEvent::Quarantine { record } => ledger.restore_quarantine(&record, roots),
        LedgerEvent::StreamFlushed { instance } => ledger.close_stream_flushed_instance(&instance),
        LedgerEvent::UnflushedDisconnect {
            instance,
            detected_at,
        } => ledger
            .mark_unflushed_disconnect_instance(&instance, detected_at)
            .map(|_| ()),
        LedgerEvent::SpoolRecovered {
            instance,
            receipts,
            as_of,
        } => {
            let signed: Vec<SignedReceipt> = receipts
                .into_iter()
                .map(|envelope| SignedReceipt { envelope })
                .collect();
            ledger
                .recover_spool_gap_instance(&instance, &signed, roots, as_of)
                .map(|_| ())
        }
    }
}

/// Runs a future to completion on the calling thread.
///
/// [`FramedLog::append`] hands its record to a writer thread and resolves when that thread has
/// synchronised it; the future needs no executor, only a waker, so the ledger waits on the
/// thread it was called from. The wait is the disk's `fdatasync`, which is what the
/// acknowledgement means.
fn block_on<F: Future>(future: F) -> F::Output {
    struct Unpark(Thread);
    impl Wake for Unpark {
        fn wake(self: Arc<Self>) {
            self.0.unpark();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.unpark();
        }
    }
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    let mut future = pin!(future);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            Poll::Pending => thread::park(),
        }
    }
}
