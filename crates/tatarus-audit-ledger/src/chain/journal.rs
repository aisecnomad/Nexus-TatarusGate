//! Single-writer, encrypted audit journal with an independently retained commit head.
//!
//! Use a separate journal per trusted enrolment partition. Only admitted transitions
//! are journalled. Recovery re-verifies the original signed inputs at admission time,
//! including rotated keys, and restores the exact countersignatures without a signing
//! key. No receipt state can be read after an ambiguous persistence failure.
//! See `docs/how-to/persist-audit-ledger.md` for the recovery and fencing contract.

mod replicas;
mod storage;
pub use replicas::ScanEvidence;

use std::collections::BTreeSet;
use std::path::Path;

use serde::{Deserialize, Serialize};
use tatarus_core::{Namespace, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::{KeyManager, Secret, dsse::Envelope};
use tatarus_trust::{CertifiedKey, NodeChain, TrustRoots, verify_node_chain};

use super::{
    AuditLedger, ChainGap, CheckpointStatus, CountersignedCheckpoint, LedgerError, NodeInstanceId,
    QuarantinedCheckpoint, ReplicaLimits, SignedCheckpoint, SignedReceipt, try_countersign,
};
use storage::Storage;

/// Configuration from the authenticated deployment. Do not derive membership from receipts.
pub struct JournalConfig<'a> {
    /// Private directory for the encrypted journal.
    pub data_dir: &'a Path,
    /// Separate, independently protected directory for the writer's commit head.
    pub head_dir: &'a Path,
    /// Workload allowed to sign for this ledger.
    pub identity: SpiffeId,
    /// Stable name of this enrolment partition, bound into every encrypted entry.
    pub partition: Namespace,
    /// Dedicated journal encryption key from trusted custody.
    pub key: &'a Secret<32>,
    /// Historical and current trust roots.
    pub roots: &'a TrustRoots,
    /// Instances authorized to register here, including historical enrolments.
    pub members: &'a BTreeSet<NodeInstanceId>,
    /// Limits enforced in both live ingestion and replay.
    pub limits: ReplicaLimits,
}

/// Commit receipt. Retain outside both storage volumes to detect a joint rollback.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct JournalHead {
    /// Exact committed byte length.
    pub bytes: u64,
    /// Digest of the last sealed frame, transitively authenticated back to genesis.
    pub digest: Sha256Digest,
}

/// Admission refusals are safe to correct and retry. On storage failure stop and reopen.
#[derive(Debug, thiserror::Error)]
pub enum AuditStorageError {
    /// The underlying ledger rejected a transition.
    #[error(transparent)]
    Rejected(#[from] LedgerError),
    /// A valid node key is insufficient without a grant for the exact pod in this partition.
    #[error("audit replica is outside the partition roster")]
    Unenrolled,
    /// The single-writer lock or commit head could not be used.
    #[error(transparent)]
    Guard(#[from] tatarus_trust::RollbackError),
    /// Journal I/O failed.
    #[error("audit journal I/O failure")]
    Io(#[from] std::io::Error),
    /// A frame could not be sealed or authenticated.
    #[error("audit journal authentication failed")]
    Authentication,
    /// A transition could not be encoded or decoded.
    #[error("invalid audit journal entry")]
    Encoding,
    /// A journal or transition exceeded its safety limit.
    #[error("audit journal size limit exceeded")]
    Limit,
    /// Missing head, inconsistent metadata or a history incompatible with the trusted floor.
    #[error("audit journal history mismatch")]
    Mismatch,
    /// A replica or already authenticated WAL observation was lost.
    #[error("audit journal and current WAL membership or history disagree")]
    ReplicaRegression,
    /// The last writer may have stopped before committing a frame.
    #[error("audit journal has an uncommitted suffix")]
    Tail,
    /// A prior error requires restarting from the durable head before use.
    #[error("reopen the audit journal before continuing")]
    Unavailable,
}

use AuditStorageError as Error;

// A verified reply has at most one 64 KiB payload plus base64 and DSSE metadata.
// Leave room within the 8 MiB frame even at that limit.
const RETRY_BATCH: usize = 64;

// These entries are private to the storage boundary. Callers cannot supply pre-verified
// statements, a replay clock, a saved signer response or a replacement ledger.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
enum Event {
    Start,
    Register(NodeChain, UnixMillis),
    Receipt(SignedReceipt, UnixMillis),
    Checkpoint(SignedCheckpoint, UnixMillis, CheckpointStatus),
    Retry {
        at: UnixMillis,
        // Legacy records visited every replica in one pass. New records name the
        // exact range of active checkpoints at this position in the event stream.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        batch: Option<(NodeInstanceId, std::ops::Range<usize>)>,
        replies: Vec<Option<CheckpointStatus>>,
        partial: bool,
    },
    Quarantine(
        NodeInstanceId,
        Vec<u64>,
        SpiffeId,
        UnixMillis,
        Vec<Envelope>,
    ),
    Disconnect(NodeInstanceId, UnixMillis),
    Recover(NodeInstanceId, Vec<SignedReceipt>, UnixMillis),
    Flush(NodeInstanceId),
    // The first authenticated delivery after a clean close and its reopen
    // form one durable transition. A rejected delivery cannot reopen a stream.
    ResumeReceipt(SignedReceipt, UnixMillis),
    ResumeCheckpoint(SignedCheckpoint, UnixMillis, CheckpointStatus),
    Scan(ScanEvidence, Vec<Sha256Digest>),
    /// Upgrade frame retiring matched legacy `v1` attribution digests once `v2` digests are persisted.
    ScanUpgrade {
        scan: ScanEvidence,
        added: Vec<Sha256Digest>,
        retired: Vec<Sha256Digest>,
    },
}

fn missing_signature() -> LedgerError {
    LedgerError::InvalidCountersignature("journal lacks signer response".to_owned())
}

/// Durable ingestion boundary. The underlying ledger is accessible only for reading.
/// Use a single fenced writer. The file locks do not implement distributed consensus.
pub struct DurableAuditLedger<'a> {
    ledger: AuditLedger,
    storage: Storage<'a>,
    roots: &'a TrustRoots,
    members: &'a BTreeSet<NodeInstanceId>,
    unavailable: bool,
    history: replicas::History,
}

impl<'a> DurableAuditLedger<'a> {
    /// Stream original signed enrolments and receipts as the reconciliation JSON array.
    ///
    /// Memory is bounded to one encrypted frame and one counter per enrolled stream.
    /// Checkpoints remain in the journal; this format is the receipt side of WAL joins.
    /// The caller must keep the output private and publish it only after success: a
    /// failed read can have written an incomplete prefix. This method does not flush
    /// or publish the caller's writer.
    ///
    /// # Errors
    /// Refuses unavailable state, journal authentication or head mismatch, sequence
    /// gaps, and output errors. No record is silently omitted after a failure.
    pub fn write_receipt_stream(&self, output: &mut impl std::io::Write) -> Result<(), Error> {
        self.write_receipt_stream_bounded(output, usize::MAX, usize::MAX)
    }

    /// Stream original signed enrolments and receipts as the reconciliation JSON array,
    /// enforcing explicit `max_events` and `max_bytes` ceilings before writing.
    ///
    /// # Errors
    /// Returns [`AuditStorageError::Limit`] if the exported event count or JSON byte
    /// length exceeds `max_events` or `max_bytes`, or any [`Self::write_receipt_stream`]
    /// error on storage/verification failure.
    pub fn write_receipt_stream_bounded(
        &self,
        output: &mut impl std::io::Write,
        max_events: usize,
        max_bytes: usize,
    ) -> Result<(), Error> {
        self.ready()?;
        if max_bytes < 3 {
            return Err(Error::Limit);
        }
        #[derive(Serialize)]
        #[serde(tag = "kind", content = "value", rename_all = "snake_case")]
        enum Item<'b> {
            Register(&'b NodeChain),
            Receipt(&'b SignedReceipt),
        }
        let mut seen = std::collections::BTreeMap::<NodeInstanceId, u64>::new();
        let mut first = true;
        let mut emitted_events = 0_usize;
        // Reserve 1 byte for "[" and 2 bytes for "]\n".
        let mut written_bytes = 3_usize;
        output.write_all(b"[")?;
        self.storage.visit(|event| {
            let mut write = |item: Item<'_>| -> Result<(), Error> {
                if emitted_events >= max_events {
                    return Err(Error::Limit);
                }
                emitted_events = emitted_events.saturating_add(1);
                let sep = usize::from(!first);
                let bytes =
                    tatarus_canon::canonical_bytes_of(&item).map_err(|_| Error::Encoding)?;
                written_bytes = written_bytes
                    .checked_add(sep)
                    .and_then(|n| n.checked_add(bytes.len()))
                    .filter(|n| *n <= max_bytes)
                    .ok_or(Error::Limit)?;
                if !first {
                    output.write_all(b",")?;
                }
                output.write_all(&bytes)?;
                first = false;
                Ok(())
            };
            let mut receipt = |signed: &SignedReceipt| -> Result<(), Error> {
                let payload: super::ReceiptEnvelopePayload = tatarus_canon::parse_as(
                    &signed.envelope.payload,
                    &tatarus_canon::Limits::new(128 * 1024, 16, 4096),
                )
                .map_err(|_| Error::Encoding)?;
                let instance = payload.body.instance_id();
                let held = seen.entry(instance).or_default();
                if payload.body.seq <= *held {
                    return Ok(());
                }
                if held.checked_add(1) != Some(payload.body.seq) {
                    return Err(Error::Mismatch);
                }
                write(Item::Receipt(signed))?;
                *held = payload.body.seq;
                Ok(())
            };
            match event {
                Event::Register(chain, _) => write(Item::Register(&chain)),
                Event::Receipt(signed, _) | Event::ResumeReceipt(signed, _) => receipt(&signed),
                Event::Recover(_, recovered, _) => {
                    for signed in &recovered {
                        receipt(signed)?;
                    }
                    Ok(())
                }
                Event::Start
                | Event::Checkpoint(..)
                | Event::ResumeCheckpoint(..)
                | Event::Retry { .. }
                | Event::Quarantine(..)
                | Event::Disconnect(..)
                | Event::Flush(..)
                | Event::Scan(..)
                | Event::ScanUpgrade { .. } => Ok(()),
            }
        })?;
        for member in self.members {
            if seen.get(member).copied().unwrap_or(0) != self.ledger.chain_len_for_instance(member)
            {
                return Err(Error::Mismatch);
            }
        }
        output.write_all(b"]\n")?;
        Ok(())
    }

    /// Explicit first boot. Never fall back to this operation after a resume failure.
    ///
    /// # Errors
    /// Refuses any existing log or committed head, unavailable key or unsafe storage.
    pub fn create(config: JournalConfig<'a>) -> Result<Self, Error> {
        let mut store = Self::start(config, true)?;
        store.commit(Event::Start)?;
        Ok(store)
    }

    /// Verify the committed history and an independent minimum before serving reads or writes.
    ///
    /// # Errors
    /// Refuses missing, truncated, rewritten, unauthorized or otherwise inconsistent history.
    /// A surplus tail requires explicit operator recovery.
    pub fn open(config: JournalConfig<'a>, minimum: JournalHead) -> Result<Self, Error> {
        Self::restore(config, minimum, false)
    }

    /// Open and verify the committed prefix up to the independent commit head in
    /// read-only mode without acquiring the writer lock, tolerating an in-flight
    /// uncommitted tail frame from a concurrent live writer.
    ///
    /// # Errors
    /// Refuses missing, truncated, rewritten, unauthorized, or below-`minimum` history.
    pub fn open_read_only(config: JournalConfig<'a>, minimum: JournalHead) -> Result<Self, Error> {
        let storage = Storage::open_read_only(&config)?;
        let mut state = Self {
            ledger: AuditLedger::with_limits(config.identity, config.limits),
            storage,
            roots: config.roots,
            members: config.members,
            unavailable: false,
            history: replicas::History::default(),
        };
        state.storage.replay(minimum, |event| {
            event.replay(
                &mut state.ledger,
                state.roots,
                state.members,
                &mut state.history,
            )
        })?;
        for (instance, node) in &state.ledger.nodes {
            for cp in &node.checkpoints {
                state.ledger.verify_stored_checkpoint(
                    instance,
                    cp.payload.checkpoint_seq,
                    state.roots,
                )?;
            }
            for cp in &node.quarantined_checkpoints {
                cp.verify_statement(state.roots)?;
            }
        }
        Ok(state)
    }

    /// Remove only an uncommitted suffix after the operator has verified the exact
    /// committed head, fenced the old writer and preserved the original log for review.
    ///
    /// # Errors
    /// Every committed frame must verify and the trusted head must match exactly.
    pub fn repair_tail(config: JournalConfig<'a>, exact: JournalHead) -> Result<Self, Error> {
        Self::restore(config, exact, true)
    }

    fn start(config: JournalConfig<'a>, create: bool) -> Result<Self, Error> {
        let storage = Storage::open(&config, create)?;
        Ok(Self {
            ledger: AuditLedger::with_limits(config.identity, config.limits),
            storage,
            roots: config.roots,
            members: config.members,
            unavailable: false,
            history: replicas::History::default(),
        })
    }

    fn restore(
        config: JournalConfig<'a>,
        minimum: JournalHead,
        repair: bool,
    ) -> Result<Self, Error> {
        let mut state = Self::start(config, false)?;
        state.storage.replay(minimum, |event| {
            event.replay(
                &mut state.ledger,
                state.roots,
                state.members,
                &mut state.history,
            )
        })?;
        for (instance, node) in &state.ledger.nodes {
            for cp in &node.checkpoints {
                state.ledger.verify_stored_checkpoint(
                    instance,
                    cp.payload.checkpoint_seq,
                    state.roots,
                )?;
            }
            for cp in &node.quarantined_checkpoints {
                cp.verify_statement(state.roots)?;
            }
        }
        state.storage.finish(repair, minimum)?;
        Ok(state)
    }

    fn ready(&self) -> Result<(), Error> {
        if self.unavailable {
            Err(Error::Unavailable)
        } else {
            Ok(())
        }
    }

    fn commit(&mut self, event: Event) -> Result<(), Error> {
        // Mutations are private under &mut self. Never publish one before the
        // independent head commits, even on a partial write or lost acknowledgement.
        self.unavailable = true;
        let plain = storage::encode(&event)?;
        self.persist(&plain)
    }

    fn persist(&mut self, plain: &[u8]) -> Result<(), Error> {
        self.unavailable = true;
        self.storage.append(plain)?;
        self.unavailable = false;
        Ok(())
    }

    /// The last acknowledged head for an independent witness.
    ///
    /// # Errors
    /// Unavailable after ambiguous writes.
    pub fn head(&self) -> Result<JournalHead, Error> {
        self.ready()?;
        Ok(self.storage.head)
    }

    /// A verified view for evidence export, proof verification and WAL reconciliation.
    ///
    /// # Errors
    /// Unavailable after ambiguous writes.
    pub fn ledger(&self) -> Result<&AuditLedger, Error> {
        self.ready()?;
        Ok(&self.ledger)
    }

    /// True when `chain` is already the active enrolment and registration would not write.
    ///
    /// Comparison uses the stored chain bytes. Callers still verify the chain before
    /// treating it as authority; this only decides whether a journal frame is required.
    ///
    /// # Errors
    /// Unavailable after ambiguous writes.
    pub fn records_active_chain(&self, chain: &NodeChain) -> Result<bool, Error> {
        self.ready()?;
        Ok(self.ledger.nodes.values().any(|node| {
            node.chains_by_kid
                .get(&node.active_key_id)
                .is_some_and(|entry| entry.chain == *chain)
        }))
    }

    /// Persist a verified enrolment or key rotation within the partition roster.
    ///
    /// # Errors
    /// Rejects unknown instances, invalid chains, rollback or a failed durable write.
    pub fn register_node_chain(
        &mut self,
        chain: NodeChain,
        at: UnixMillis,
    ) -> Result<CertifiedKey, Error> {
        self.ready()?;
        let (instance, cert) = verify_member(&chain, self.roots, self.members, at)?;
        if let Some(node) = self.ledger.nodes.get(&instance) {
            if node.active_key_id == cert.key_id()
                && node
                    .chains_by_kid
                    .get(&node.active_key_id)
                    .is_some_and(|entry| entry.chain == chain)
            {
                return Ok(cert);
            }
            // Rotation retires the old key at the new key's issue time. Never
            // commit an overlapping rotation that breaks a stored signature.
            if node
                .checkpoints
                .last()
                .is_some_and(|cp| cp.payload.signed_at >= cert.issued_at())
                || node
                    .quarantined_checkpoints
                    .iter()
                    .any(|cp| cp.checkpoint.payload.signed_at >= cert.issued_at())
            {
                return Err(LedgerError::InvalidKeyRotation.into());
            }
        }
        let key = self
            .ledger
            .register_node_chain(chain.clone(), self.roots, at)?;
        self.commit(Event::Register(chain, at))?;
        Ok(key)
    }

    /// Append an original signed receipt. A repeated sequence is refused, including after restart.
    ///
    /// # Errors
    /// Rejects unauthenticated or conflicting receipts and failed durable writes.
    pub fn append_receipt(
        &mut self,
        receipt: SignedReceipt,
        at: UnixMillis,
    ) -> Result<(u64, Sha256Digest), Error> {
        self.ready()?;
        let link = self.ledger.append_receipt(&receipt, self.roots, at)?;
        self.commit(Event::Receipt(receipt, at))?;
        Ok(link)
    }

    /// Resume a cleanly closed stream with its next authenticated receipt.
    /// Ordinary appends still refuse closed streams.
    ///
    /// # Errors
    /// Refuses an open stream, gap, invalid receipt or failed durable write.
    pub fn resume_with_receipt(
        &mut self,
        receipt: SignedReceipt,
        at: UnixMillis,
    ) -> Result<(), Error> {
        self.ready()?;
        resume_receipt(&mut self.ledger, &receipt, self.roots, at)?;
        self.commit(Event::ResumeReceipt(receipt, at))
    }

    /// Resume a cleanly closed stream with its next authenticated checkpoint.
    ///
    /// # Errors
    /// Refuses an open stream, gap, invalid checkpoint or failed durable write.
    pub fn resume_with_checkpoint(
        &mut self,
        checkpoint: SignedCheckpoint,
        manager: &dyn KeyManager,
        at: UnixMillis,
    ) -> Result<(), Error> {
        self.ready()?;
        let instance = checkpoint_instance(&checkpoint)?;
        let result = resume(&mut self.ledger, &instance, |ledger| {
            ledger.submit_checkpoint(&checkpoint, self.roots, manager, at)
        })?;
        self.unavailable = true;
        self.ledger.verify_stored_checkpoint(
            &instance,
            result.payload.checkpoint_seq,
            self.roots,
        )?;
        self.commit(Event::ResumeCheckpoint(checkpoint, at, result.status))
    }

    /// Commit a node-signed checkpoint, preserving pending status during a key outage.
    ///
    /// # Errors
    /// Returns ledger verification or storage failures.
    pub fn submit_checkpoint(
        &mut self,
        checkpoint: SignedCheckpoint,
        manager: &dyn KeyManager,
        at: UnixMillis,
    ) -> Result<CountersignedCheckpoint, Error> {
        self.ready()?;
        let result = self
            .ledger
            .submit_checkpoint(&checkpoint, self.roots, manager, at)?;
        self.unavailable = true;
        self.ledger.verify_stored_checkpoint(
            &result.payload.instance_id(),
            result.payload.checkpoint_seq,
            self.roots,
        )?;
        self.commit(Event::Checkpoint(checkpoint, at, result.status.clone()))?;
        Ok(result)
    }

    /// Retry deferred signatures in bounded, independently committed batches.
    /// Preserve signer replies for batches that advance at least one checkpoint.
    /// A retry with no state change leaves the durable head unchanged.
    ///
    /// # Errors
    /// A rejected replica does not discard other replicas' progress. Read back the head
    /// even after a refusal. A failed signature check or write requires reopening.
    pub fn countersign_pending_checkpoints(
        &mut self,
        manager: &dyn KeyManager,
        at: UnixMillis,
    ) -> Result<usize, Error> {
        self.ready()?;
        let replicas: Vec<_> = self
            .ledger
            .nodes
            .iter()
            .map(|(id, state)| (id.clone(), state.checkpoints.len()))
            .collect();
        let mut count = 0usize;
        let mut first_error = None;
        for (instance, len) in replicas {
            for start in (0..len).step_by(RETRY_BATCH) {
                let end = start.saturating_add(RETRY_BATCH).min(len);
                // Retry can only move a checkpoint forward, from waiting for
                // receipts to waiting for a signature and then to signed. The
                // first transition can precede a clock or signer refusal.
                let awaiting_receipts = |ledger: &AuditLedger| -> Result<usize, Error> {
                    let batch = ledger
                        .checkpoints_for_instance(&instance)
                        .get(start..end)
                        .ok_or(Error::Unavailable)?;
                    Ok(batch
                        .iter()
                        .filter(|cp| cp.status == CheckpointStatus::PendingReceiptVerification)
                        .count())
                };
                let waiting_before = awaiting_receipts(&self.ledger)?;
                self.unavailable = true;
                let mut replies = Vec::new();
                let mut changed = Vec::new();
                let result = self.ledger.retry_with(
                    at,
                    Some((&instance, start..end)),
                    |id, payload, input| {
                        let attempt = try_countersign(id, manager, input);
                        if matches!(attempt, Ok(CheckpointStatus::Countersigned { .. })) {
                            changed.push(payload.checkpoint_seq);
                        }
                        replies.push(attempt.as_ref().ok().cloned());
                        attempt
                    },
                );
                for &seq in &changed {
                    self.ledger
                        .verify_stored_checkpoint(&instance, seq, self.roots)?;
                }
                if !changed.is_empty() || awaiting_receipts(&self.ledger)? != waiting_before {
                    self.commit(Event::Retry {
                        at,
                        batch: Some((instance.clone(), start..end)),
                        replies,
                        partial: result.is_err(),
                    })?;
                }
                match result {
                    Ok(done) => count = count.saturating_add(done),
                    Err(err) => {
                        // Stop only this replica. Other replicas can still advance.
                        first_error.get_or_insert(err);
                        break;
                    }
                }
            }
        }
        self.unavailable = false;
        first_error.map_or(Ok(count), |err| Err(Error::Rejected(err)))
    }

    /// Set aside stalled checkpoints under an independently authorized operator order.
    /// The caller authenticates and authorizes the operator before invoking this method.
    ///
    /// # Errors
    /// Refuses invalid orders, signing failures and failed durable writes.
    pub fn quarantine_checkpoints(
        &mut self,
        instance: &NodeInstanceId,
        sequences: &[u64],
        operator: &SpiffeId,
        manager: &dyn KeyManager,
        at: UnixMillis,
    ) -> Result<Vec<QuarantinedCheckpoint>, Error> {
        self.ready()?;
        let records = self
            .ledger
            .quarantine_checkpoints(instance, sequences, operator, manager, at)?;
        self.unavailable = true;
        for record in &records {
            record.verify_statement(self.roots)?;
        }
        let statements = records.iter().map(|r| r.ledger_statement.clone()).collect();
        self.commit(Event::Quarantine(
            instance.clone(),
            records
                .iter()
                .map(|r| r.checkpoint.payload.checkpoint_seq)
                .collect(),
            operator.clone(),
            at,
            statements,
        ))?;
        Ok(records)
    }

    /// Persist an open gap for a disconnected stream.
    ///
    /// # Errors
    /// Refuses unknown instances and failed durable writes.
    pub fn mark_unflushed_disconnect(
        &mut self,
        instance: &NodeInstanceId,
        at: UnixMillis,
    ) -> Result<ChainGap, Error> {
        self.ready()?;
        let gap = self
            .ledger
            .mark_unflushed_disconnect_instance(instance, at)?;
        self.commit(Event::Disconnect(instance.clone(), at))?;
        Ok(gap)
    }

    /// Commit an entire verified spool batch or leave the gap open.
    ///
    /// # Errors
    /// Refuses a wrong stream, a broken chain, a mismatched checkpoint or a storage failure.
    pub fn recover_spool_gap(
        &mut self,
        instance: &NodeInstanceId,
        records: Vec<SignedReceipt>,
        at: UnixMillis,
    ) -> Result<ChainGap, Error> {
        self.ready()?;
        let event = Event::Recover(instance.clone(), records, at);
        let encoded = storage::encode(&event)?;
        let Event::Recover(_, records, _) = event else {
            return Err(Error::Encoding);
        };
        let gap = self
            .ledger
            .recover_spool_gap_instance(instance, &records, self.roots, at)?;
        self.persist(&encoded)?;
        Ok(gap)
    }

    /// Persist a clean stream close.
    ///
    /// # Errors
    /// Rejects a stream with a gap or a storage failure.
    pub fn close_stream_flushed(&mut self, instance: &NodeInstanceId) -> Result<(), Error> {
        self.ready()?;
        self.ledger.close_stream_flushed_instance(instance)?;
        self.commit(Event::Flush(instance.clone()))?;
        Ok(())
    }
}

fn verify_member(
    chain: &NodeChain,
    roots: &TrustRoots,
    members: &BTreeSet<NodeInstanceId>,
    at: UnixMillis,
) -> Result<(NodeInstanceId, CertifiedKey), Error> {
    let cert = verify_node_chain(chain, roots, at).map_err(LedgerError::from)?;
    let instance = NodeInstanceId::new(cert.subject().clone(), cert.pod_uid().cloned());
    if !members.contains(&instance) {
        return Err(Error::Unenrolled);
    }
    Ok((instance, cert))
}

// The untrusted payload only selects the stream. Its original signature,
// continuity and membership are verified by the regular ledger admission path.
fn resume<T>(
    ledger: &mut AuditLedger,
    instance: &NodeInstanceId,
    admit: impl FnOnce(&mut AuditLedger) -> Result<T, LedgerError>,
) -> Result<T, Error> {
    if ledger.stream_state_for_instance(instance) != Some(super::NodeStreamState::FlushedClosed) {
        return Err(Error::Mismatch);
    }
    let undo = ledger
        .stream_undo_point(instance)
        .ok_or(Error::Unenrolled)?;
    ledger.reopen_stream_instance(instance)?;
    admit(ledger).map_err(|err| {
        ledger.rollback_stream_to(instance, undo);
        Error::Rejected(err)
    })
}

fn resume_receipt(
    ledger: &mut AuditLedger,
    receipt: &SignedReceipt,
    roots: &TrustRoots,
    at: UnixMillis,
) -> Result<(), Error> {
    let payload: super::ReceiptEnvelopePayload =
        tatarus_canon::parse_as(&receipt.envelope.payload, &super::JSON_LIMITS)
            .map_err(|_| LedgerError::NonCanonicalPayload)?;
    resume(ledger, &payload.body.instance_id(), |ledger| {
        ledger.append_receipt(receipt, roots, at)
    })?;
    Ok(())
}

fn checkpoint_instance(checkpoint: &SignedCheckpoint) -> Result<NodeInstanceId, Error> {
    let payload: super::CheckpointPayload =
        tatarus_canon::parse_as(&checkpoint.envelope.payload, &super::JSON_LIMITS)
            .map_err(|_| LedgerError::NonCanonicalPayload)?;
    Ok(payload.instance_id())
}

impl Event {
    fn replay(
        self,
        ledger: &mut AuditLedger,
        roots: &TrustRoots,
        members: &BTreeSet<NodeInstanceId>,
        history: &mut replicas::History,
    ) -> Result<(), Error> {
        match self {
            Self::Start => {}
            Self::Scan(scan, added) => history.record(scan, added),
            Self::ScanUpgrade {
                scan,
                added,
                retired,
            } => history.record_upgrade(scan, added, retired)?,
            Self::Register(chain, at) => {
                verify_member(&chain, roots, members, at)?;
                ledger.register_node_chain(chain, roots, at)?;
            }
            Self::Receipt(receipt, at) => {
                ledger.append_receipt(&receipt, roots, at)?;
            }
            Self::ResumeReceipt(receipt, at) => {
                resume_receipt(ledger, &receipt, roots, at)?;
            }
            Self::ResumeCheckpoint(checkpoint, at, status) => {
                let instance = checkpoint_instance(&checkpoint)?;
                let result = resume(ledger, &instance, |ledger| {
                    ledger.submit_with(&checkpoint, roots, at, |_, _| Ok(status.clone()))
                })?;
                if result.status != status {
                    return Err(Error::Mismatch);
                }
            }
            Self::Checkpoint(checkpoint, at, status) => {
                let result =
                    ledger.submit_with(&checkpoint, roots, at, |_, _| Ok(status.clone()))?;
                if result.status != status {
                    return Err(Error::Mismatch);
                }
            }
            Self::Retry {
                at,
                batch,
                replies,
                partial,
            } => {
                if let Some((instance, range)) = &batch
                    && (range.is_empty()
                        || ledger
                            .nodes
                            .get(instance)
                            .is_none_or(|state| range.end > state.checkpoints.len()))
                {
                    return Err(Error::Mismatch);
                }
                let scope = batch.as_ref().map(|(id, bounds)| (id, bounds.clone()));
                let mut replies = replies.into_iter();
                let mut missing = false;
                let result = ledger.retry_with(at, scope, |_, _, _| {
                    let Some(reply) = replies.next() else {
                        missing = true;
                        return Err(missing_signature());
                    };
                    reply.ok_or_else(missing_signature)
                });
                if missing || partial != result.is_err() || replies.next().is_some() {
                    return Err(Error::Mismatch);
                }
            }
            Self::Quarantine(instance, sequences, operator, at, statements) => {
                let mut replies = statements.into_iter();
                ledger.quarantine_with(&instance, &sequences, &operator, at, |_, _| {
                    replies.next().ok_or_else(missing_signature)
                })?;
                if replies.next().is_some() {
                    return Err(Error::Mismatch);
                }
            }
            Self::Disconnect(instance, at) => {
                ledger.mark_unflushed_disconnect_instance(&instance, at)?;
            }
            Self::Recover(instance, receipts, at) => {
                ledger.recover_spool_gap_instance(&instance, &receipts, roots, at)?;
            }
            Self::Flush(instance) => {
                ledger.close_stream_flushed_instance(&instance)?;
            }
        }
        Ok(())
    }
}

#[test]
fn legacy_retry_frame_keeps_its_full_replica_scope() {
    let original =
        br#"{"Retry":{"at":123,"replies":["pending_countersignature",null],"partial":true}}"#;
    let event: Event = serde_json::from_slice(original).unwrap();
    assert!(matches!(event, Event::Retry { batch: None, .. }));
    assert_eq!(storage::encode(&event).unwrap().as_slice(), original);
}
