//! Durable local receipt spool integration (`RS1`, `OBS-058..064`, `DEP-162..164`).
//!
//! Wires [`tatarus_receipt_spool::Recorder`] into [`super::Deployment`] for:
//! - admission backpressure before a call is dispatched, refusing the call
//!   with `503` and `Retry-After` when the durable spool reaches its critical
//!   high-water (90%), stops, or the unsettled-receipt table reaches 90% of
//!   its bound;
//! - strictly monotonic, non-blocking receipt recording (`OBS-058`, `OBS-060`)
//!   with keyed HMAC-SHA256 argument digests so raw arguments never enter the
//!   receipt body.
//!
//! The pending table never drops an unsettled receipt to make room. A full
//! table or a poisoned lock fails the call closed and counts the fault.
//! Settlement removes the pending entry under the lock before recording, so
//! a response and an orphan cleanup cannot both record the same call.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::Receiver;

use tatarus_audit_ledger::chain::RUNTIME_RECEIPT_SCHEMA;
use tatarus_audit_ledger::{NodeInstanceId, ReceiptBody, ReceiptDecision};
use tatarus_core::{
    BackendName, EnforcementMode, OperationId, Outcome, Reason, Sha256Digest, SpiffeId, Subject,
    ToolName, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::{HmacKey, Secret, hmac_sha256};
use tatarus_receipt_spool::{Admission, Recorder};

use super::DeploymentError;

/// Upper bound on concurrent unsettled operations tracked for Gate 8 / orphan
/// receipt settlement so malformed or abandoned streams cannot exhaust memory.
const MAX_PENDING_RECEIPTS: usize = 16_384;

/// Pending entries at or above this count refuse a new dispatch. The
/// remainder of the table is headroom for calls already in flight.
const PENDING_HIGH_WATER_PERCENT: usize = 90;

/// Why evidence was not recorded. Callers must refuse the call or withhold
/// the response; they must not continue as if the receipt existed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum SpoolFault {
    /// The unsettled-receipt table is at [`MAX_PENDING_RECEIPTS`].
    #[error("pending receipt table is full")]
    Saturated,
    /// A prior panic held a receipt lock. The table is not trustworthy.
    #[error("receipt spool lock poisoned")]
    Poisoned,
    /// The durable spool refused the receipt.
    #[error("receipt spool rejected the receipt")]
    Rejected,
}

/// Decision metadata retained from Gate 5 Allow until Gate 8 settlement or
/// orphan cleanup (`Deployment::settle`).
#[derive(Debug, Clone)]
pub(crate) struct SpoolReceiptContext {
    pub(crate) trace_id: TraceId,
    pub(crate) txn: Txn,
    pub(crate) sub: Subject,
    pub(crate) actor: SpiffeId,
    pub(crate) backend: BackendName,
    pub(crate) tool: ToolName,
    pub(crate) tool_pin: Sha256Digest,
    pub(crate) raw_arguments: Vec<u8>,
    pub(crate) policy_bundle_version: u64,
}

/// Facts recorded for one gateway decision or settled outcome.
pub(crate) struct SpoolRecordInput<'a> {
    pub(crate) timestamp: UnixMillis,
    pub(crate) trace_id: &'a TraceId,
    pub(crate) txn: &'a Txn,
    pub(crate) sub: &'a Subject,
    pub(crate) actor: &'a SpiffeId,
    pub(crate) backend: Option<&'a BackendName>,
    pub(crate) tool: Option<&'a ToolName>,
    pub(crate) tool_pin: Option<Sha256Digest>,
    pub(crate) raw_arguments: &'a [u8],
    pub(crate) policy_bundle_version: u64,
    pub(crate) decision: ReceiptDecision,
    pub(crate) refusal_reason: Option<Reason>,
    pub(crate) operation_id: Option<OperationId>,
    pub(crate) dispatch_outcome: Option<Outcome>,
}

/// Non-blocking receipt spool gate attached to a [`super::Deployment`].
pub(crate) struct ReceiptSpoolGate {
    admission: Recorder,
    writer: Mutex<(u64, Recorder)>,
    pending: Mutex<BTreeMap<OperationId, SpoolReceiptContext>>,
    stream: NodeInstanceId,
    arg_hash_key: HmacKey,
    saturated: AtomicU64,
    poisoned: AtomicU64,
    rejected: AtomicU64,
    /// Set when a lock is poisoned. Later admissions fail closed.
    failed: AtomicBool,
}

impl fmt::Debug for ReceiptSpoolGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptSpoolGate")
            .field("stream", &self.stream)
            .field("saturated", &self.saturated.load(Ordering::Relaxed))
            .field("poisoned", &self.poisoned.load(Ordering::Relaxed))
            .field("rejected", &self.rejected.load(Ordering::Relaxed))
            .finish_non_exhaustive()
    }
}

impl ReceiptSpoolGate {
    /// Builds a receipt spool gate starting at `start_seq` (`>= 1`).
    pub(crate) fn new(
        recorder: Recorder,
        stream: NodeInstanceId,
        start_seq: u64,
    ) -> Result<Self, DeploymentError> {
        let arg_hash_key = HmacKey::from_secret(&Secret::<32>::random()?);
        let admission = recorder.clone();
        Ok(Self {
            admission,
            writer: Mutex::new((start_seq.max(1), recorder)),
            pending: Mutex::new(BTreeMap::new()),
            stream,
            arg_hash_key,
            saturated: AtomicU64::new(0),
            poisoned: AtomicU64::new(0),
            rejected: AtomicU64::new(0),
            failed: AtomicBool::new(false),
        })
    }

    /// How many times the pending table refused a new unsettled receipt.
    #[cfg(test)]
    pub(crate) fn saturated_faults(&self) -> u64 {
        self.saturated.load(Ordering::Relaxed)
    }

    /// How many times a poisoned lock stopped evidence handling.
    #[cfg(test)]
    pub(crate) fn poisoned_faults(&self) -> u64 {
        self.poisoned.load(Ordering::Relaxed)
    }

    fn note(&self, fault: SpoolFault) {
        let counter = match fault {
            SpoolFault::Saturated => &self.saturated,
            SpoolFault::Poisoned => {
                self.failed.store(true, Ordering::SeqCst);
                &self.poisoned
            }
            SpoolFault::Rejected => &self.rejected,
        };
        let total = counter.fetch_add(1, Ordering::Relaxed).saturating_add(1);
        tracing::error!(
            fault = %fault,
            total,
            saturated = self.saturated.load(Ordering::Relaxed),
            poisoned = self.poisoned.load(Ordering::Relaxed),
            rejected = self.rejected.load(Ordering::Relaxed),
            "receipt evidence fault; failing closed"
        );
    }

    /// Whether a new call may be dispatched (`OBS-062`, `DEP-164`).
    ///
    /// Takes the pending lock to read the table's length. A pending table at
    /// its high-water, a poisoned lock, or a durable spool at its critical
    /// high-water, stopped, or failed refuses the call before dispatch.
    #[must_use]
    pub(crate) fn admit_for_dispatch(&self) -> Admission {
        if self.failed.load(Ordering::SeqCst) {
            return Admission::Refuse {
                retry_after_secs: 1,
            };
        }
        if let Ok(pending) = self.pending.lock() {
            if pending_at_high_water(pending.len()) {
                return Admission::Refuse {
                    retry_after_secs: 1,
                };
            }
        } else {
            self.note(SpoolFault::Poisoned);
            return Admission::Refuse {
                retry_after_secs: 1,
            };
        }
        self.admission.admit_backpressure()
    }

    /// Retains receipt metadata for an allowed operation until either Gate 8
    /// or orphan cleanup records its final outcome.
    ///
    /// # Errors
    /// [`SpoolFault::Saturated`] when the table is full. The oldest unsettled
    /// receipt is left in place. [`SpoolFault::Poisoned`] when the lock is
    /// poisoned.
    pub(crate) fn track_pending(
        &self,
        operation: OperationId,
        context: SpoolReceiptContext,
    ) -> Result<(), SpoolFault> {
        let mut pending = self.pending.lock().map_err(|_| {
            self.note(SpoolFault::Poisoned);
            SpoolFault::Poisoned
        })?;
        if pending.len() >= MAX_PENDING_RECEIPTS && !pending.contains_key(&operation) {
            self.note(SpoolFault::Saturated);
            tracing::error!(
                %operation,
                capacity = MAX_PENDING_RECEIPTS,
                "pending receipt table full; refusing the call without dropping unsettled receipts"
            );
            return Err(SpoolFault::Saturated);
        }
        pending.insert(operation, context);
        Ok(())
    }

    /// Removes a staged pending receipt when Gate 5 aborts before emitting an
    /// Allow decision, so failed admission never leaks a pending slot.
    pub(crate) fn discard_pending(&self, operation: &OperationId) {
        if let Ok(mut pending) = self.pending.lock() {
            pending.remove(operation);
        }
    }

    /// Records the settled `ReceiptDecision::Allow` receipt for `operation`.
    ///
    /// The pending entry is removed under the lock before the spool is asked,
    /// so a concurrent settlement cannot record the same call. A missing
    /// entry (already taken, or never tracked) is not an error. Settlement
    /// is terminal. There is no retry worker for these operation IDs, so a
    /// refusal must signal the evidence gap and still free the pending slot.
    ///
    /// # Errors
    /// [`SpoolFault::Poisoned`] or [`SpoolFault::Rejected`].
    pub(crate) fn record_settled(
        &self,
        operation: &OperationId,
        outcome: Outcome,
        timestamp: UnixMillis,
    ) -> Result<(), SpoolFault> {
        self.record_tracked(operation, outcome, timestamp, false)
            .map(|_| ())
    }

    /// A missing pending entry is harmless for orphan cleanup, but cannot
    /// prove a receipt was accepted for a write awaiting settlement.
    pub(crate) fn record_tracked(
        &self,
        operation: &OperationId,
        outcome: Outcome,
        timestamp: UnixMillis,
        confirm: bool,
    ) -> Result<Option<Receiver<()>>, SpoolFault> {
        let receipt = {
            let mut pending = self.pending.lock().map_err(|_| {
                self.note(SpoolFault::Poisoned);
                SpoolFault::Poisoned
            })?;
            pending.remove(operation)
        };
        let Some(receipt) = receipt else {
            return Ok(None);
        };
        let input = SpoolRecordInput {
            timestamp,
            trace_id: &receipt.trace_id,
            txn: &receipt.txn,
            sub: &receipt.sub,
            actor: &receipt.actor,
            backend: Some(&receipt.backend),
            tool: Some(&receipt.tool),
            tool_pin: Some(receipt.tool_pin),
            raw_arguments: &receipt.raw_arguments,
            policy_bundle_version: receipt.policy_bundle_version,
            decision: ReceiptDecision::Allow,
            refusal_reason: None,
            operation_id: Some(operation.clone()),
            dispatch_outcome: Some(outcome),
        };
        self.enqueue(&input, confirm)
    }

    /// Enqueues a chained [`ReceiptBody`] with strictly increasing `seq`.
    ///
    /// Sequence numbers advance only when [`Recorder::record`] accepts the
    /// receipt, preventing gaps in the per-stream chain under contention or
    /// transient refusal.
    ///
    /// # Errors
    /// [`SpoolFault::Poisoned`] when the sequence lock is poisoned, or
    /// [`SpoolFault::Rejected`] when the spool does not accept the receipt.
    pub(crate) fn record(&self, input: &SpoolRecordInput<'_>) -> Result<(), SpoolFault> {
        self.enqueue(input, false).map(|_| ())
    }

    fn enqueue(
        &self,
        input: &SpoolRecordInput<'_>,
        confirm: bool,
    ) -> Result<Option<Receiver<()>>, SpoolFault> {
        let mut guard = self.writer.lock().map_err(|_| {
            self.note(SpoolFault::Poisoned);
            SpoolFault::Poisoned
        })?;
        let (next_seq, recorder) = &mut *guard;
        let arguments_keyed_hash =
            Sha256Digest::from_bytes(hmac_sha256(&self.arg_hash_key, input.raw_arguments));
        let body = ReceiptBody {
            schema: RUNTIME_RECEIPT_SCHEMA.to_owned(),
            node_id: self.stream.node_id.clone(),
            pod_uid: self.stream.pod_uid.clone(),
            seq: *next_seq,
            timestamp: input.timestamp,
            trace_id: input.trace_id.clone(),
            txn: input.txn.clone(),
            sub: input.sub.clone(),
            actor: input.actor.clone(),
            mode: EnforcementMode::Gateway,
            lower_assurance: false,
            backend: input.backend.cloned(),
            tool: input.tool.cloned(),
            tool_pin: input.tool_pin,
            arguments_keyed_hash,
            policy_bundle_version: input.policy_bundle_version,
            deciding_rule: None,
            decision: input.decision,
            refusal_reason: input.refusal_reason,
            operation_id: input.operation_id.clone(),
            dispatch_outcome: input.dispatch_outcome,
            minted_jti: None,
            partition_mode: false,
        };
        let result = if confirm {
            recorder.record_with_ack(body).map(Some)
        } else {
            recorder.record(body).map(|()| None)
        };
        match result {
            Ok(ack) => {
                *next_seq = next_seq.saturating_add(1);
                Ok(ack)
            }
            Err(error) => {
                self.note(SpoolFault::Rejected);
                tracing::error!(
                    %error,
                    seq = *next_seq,
                    "receipt spool rejected decision receipt; evidence was not dropped silently"
                );
                Err(SpoolFault::Rejected)
            }
        }
    }

    /// Whether `operation` is still waiting for settlement.
    #[cfg(test)]
    fn contains_pending(&self, operation: &OperationId) -> bool {
        self.pending
            .lock()
            .map(|pending| pending.contains_key(operation))
            .unwrap_or(false)
    }
}

fn pending_at_high_water(len: usize) -> bool {
    len.saturating_mul(100) >= MAX_PENDING_RECEIPTS.saturating_mul(PENDING_HIGH_WATER_PERCENT)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use tatarus_audit_ledger::NodeInstanceId;
    use tatarus_core::{Clock, Outcome, SpiffeId, SystemClock};
    use tatarus_crypto::aead::SealingKey;
    use tatarus_crypto::{Secret, SignatureAlgorithm, SigningKey};
    use tatarus_receipt_spool::{
        LedgerLink, LinkError, NoObserver, Position, Spool, SpoolConfig, Spooled,
    };

    use super::*;

    struct HoldingLink;

    impl LedgerLink for HoldingLink {
        fn position(&mut self) -> Result<Position, LinkError> {
            Ok(Position {
                receipts: 0,
                checkpoints: 0,
            })
        }

        fn deliver(&mut self, _entries: &[Spooled]) -> Result<(), LinkError> {
            Err(LinkError::Unavailable)
        }

        fn close_flushed(&mut self) -> Result<(), LinkError> {
            Ok(())
        }
    }

    fn operation(n: u128) -> OperationId {
        let bytes = n.to_be_bytes();
        OperationId::from_random(bytes)
    }

    fn context() -> SpoolReceiptContext {
        SpoolReceiptContext {
            trace_id: TraceId::parse("0123456789abcdef0123456789abcdef").expect("trace"),
            txn: Txn::parse("del-00000000-0000-4000-8000-000000000001").expect("txn"),
            sub: Subject::parse("usr_0123456789abcdef").expect("subject"),
            actor: SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").expect("actor"),
            backend: BackendName::parse("billing").expect("backend"),
            tool: ToolName::parse("read").expect("tool"),
            tool_pin: Sha256Digest::from_bytes([9; 32]),
            raw_arguments: b"{}".to_vec(),
            policy_bundle_version: 1,
        }
    }

    fn open_gate() -> (ReceiptSpoolGate, Spool) {
        let dir = tempfile::tempdir().expect("tempdir");
        let stream = NodeInstanceId::new(
            SpiffeId::parse("spiffe://acme.internal/ns/tatarus/sa/gateway").expect("node"),
            None,
        );
        let config = SpoolConfig::new(dir.path().join("spool"), stream.clone(), 64);
        let sealing = SealingKey::new(&Secret::<32>::random().expect("key")).expect("sealing");
        let signer = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).expect("signer"));
        let spool = Spool::open(
            config,
            sealing,
            signer,
            Arc::new(SystemClock),
            Box::new(HoldingLink),
            Arc::new(NoObserver),
        )
        .expect("spool");
        // Keep the directory alive for the spool threads by leaking the tempdir
        // for the process lifetime of this test. The spool opens files inside it.
        std::mem::forget(dir);
        let gate = ReceiptSpoolGate::new(spool.recorder(), stream, 1).expect("gate");
        (gate, spool)
    }

    fn gate() -> ReceiptSpoolGate {
        open_gate().0
    }

    #[test]
    fn a_write_confirmation_follows_durable_publication() {
        let (gate, spool) = open_gate();
        let op = operation(55);
        gate.track_pending(op.clone(), context()).expect("tracked");
        let ack = gate
            .record_tracked(&op, Outcome::Committed, SystemClock.now(), true)
            .expect("accepted")
            .expect("confirmation channel");
        ack.recv_timeout(std::time::Duration::from_secs(3))
            .expect("durable");
        assert_eq!(spool.status().receipts, 1);
    }

    #[test]
    fn a_full_pending_table_refuses_the_new_receipt_and_keeps_the_oldest() {
        let gate = gate();
        let oldest = operation(1);
        gate.track_pending(oldest.clone(), context())
            .expect("first receipt");
        for n in 2..=MAX_PENDING_RECEIPTS {
            let id = operation(u128::try_from(n).expect("n"));
            gate.track_pending(id, context()).expect("fill to capacity");
        }
        let overflow = operation(u128::from(u16::MAX));
        let error = gate
            .track_pending(overflow, context())
            .expect_err("table must refuse");
        assert_eq!(error, SpoolFault::Saturated);
        assert!(
            gate.contains_pending(&oldest),
            "the oldest unsettled receipt must stay"
        );
        assert_eq!(gate.saturated_faults(), 1);
        assert_eq!(
            gate.admit_for_dispatch(),
            Admission::Refuse {
                retry_after_secs: 1
            }
        );
    }

    #[test]
    fn admission_refuses_at_the_pending_high_water_before_the_table_is_full() {
        let gate = gate();
        let mut admitted = 0usize;
        loop {
            let id = operation(u128::try_from(admitted).expect("n").saturating_add(1));
            if pending_at_high_water(admitted) {
                break;
            }
            gate.track_pending(id, context())
                .expect("below the high-water");
            admitted = admitted.saturating_add(1);
        }
        assert!(admitted < MAX_PENDING_RECEIPTS);
        assert_eq!(
            gate.admit_for_dispatch(),
            Admission::Refuse {
                retry_after_secs: 1
            }
        );
        assert_eq!(gate.saturated_faults(), 0);
    }

    #[test]
    fn rejected_terminal_receipts_free_their_slots_without_discarding_in_flight_calls() {
        let (gate, spool) = open_gate();
        let waiting = operation(1);
        let settled = operation(2);
        gate.track_pending(waiting.clone(), context())
            .expect("waiting");
        gate.track_pending(settled.clone(), context())
            .expect("settled");
        drop(spool);
        assert_eq!(
            gate.record_settled(&settled, Outcome::Committed, SystemClock.now()),
            Err(SpoolFault::Rejected)
        );
        assert!(!gate.contains_pending(&settled));
        assert!(gate.contains_pending(&waiting));
        // A missing entry must never be treated as a recorded write.
        assert!(
            gate.record_tracked(&settled, Outcome::Committed, SystemClock.now(), true)
                .expect("already settled")
                .is_none()
        );
        // Cleanup after a response must not attempt the same recording twice.
        gate.record_settled(&settled, Outcome::Committed, SystemClock.now())
            .expect("already settled");
        assert_eq!(gate.rejected.load(Ordering::Relaxed), 1);
        assert_eq!(gate.writer.lock().expect("writer").0, 1);
    }

    #[test]
    fn concurrent_settlement_records_the_call_once() {
        let (gate, spool) = open_gate();
        let gate = Arc::new(gate);
        let operation = operation(9);
        gate.track_pending(operation.clone(), context())
            .expect("tracked");
        let barrier = Arc::new(std::sync::Barrier::new(2));
        let spawn = |gate: Arc<ReceiptSpoolGate>, barrier: Arc<std::sync::Barrier>| {
            let operation = operation.clone();
            std::thread::spawn(move || {
                barrier.wait();
                gate.record_settled(&operation, Outcome::Committed, SystemClock.now())
            })
        };
        let first = spawn(Arc::clone(&gate), Arc::clone(&barrier));
        let second = spawn(gate.clone(), barrier);
        assert!(first.join().expect("first").is_ok());
        assert!(second.join().expect("second").is_ok());
        let started = std::time::Instant::now();
        while spool.status().receipts != 1 {
            assert!(
                started.elapsed() < std::time::Duration::from_secs(2),
                "the call must be recorded once"
            );
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        assert!(!gate.contains_pending(&operation));
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert_eq!(spool.status().receipts, 1);
    }

    #[test]
    fn a_poisoned_pending_lock_fails_closed_instead_of_skipping_the_receipt() {
        let gate = gate();
        let operation = operation(7);
        gate.track_pending(operation.clone(), context())
            .expect("tracked");
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = gate.pending.lock().expect("lock");
            panic!("poison the pending receipt table");
        }));
        assert!(poisoned.is_err(), "the pending lock must be poisoned");
        let tracked = gate.track_pending(operation.clone(), context());
        assert_eq!(tracked, Err(SpoolFault::Poisoned));
        let settled = gate.record_settled(&operation, Outcome::Committed, SystemClock.now());
        assert_eq!(settled, Err(SpoolFault::Poisoned));
        assert!(gate.poisoned_faults() >= 1);
        assert_eq!(
            gate.admit_for_dispatch(),
            Admission::Refuse {
                retry_after_secs: 1
            }
        );
    }
}
