//! Durable local receipt spool integration (`RS1`, `OBS-058..064`, `DEP-162..164`).
//!
//! Wires [`tatarus_receipt_spool::Recorder`] into [`super::Deployment`] for:
//! - lock-free high-impact backpressure admission at Gate 5 (`admit_high_impact`),
//!   refusing high-impact calls with `503` + `Retry-After` when the spool reaches
//!   90% fill or stops (`OBS-062`, `DEP-164`);
//! - strictly monotonic, non-blocking receipt recording (`OBS-058`, `OBS-060`)
//!   with keyed HMAC-SHA256 argument digests so raw arguments never enter the
//!   receipt body.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Mutex;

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
}

impl fmt::Debug for ReceiptSpoolGate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiptSpoolGate")
            .field("stream", &self.stream)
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
        })
    }

    /// Lock-free high-impact admission check (`OBS-062`, `DEP-164`).
    #[must_use]
    pub(crate) fn admit_high_impact(&self) -> Admission {
        self.admission.admit_high_impact()
    }

    /// Retains receipt metadata for an allowed operation until either Gate 8
    /// (`RouteResponse::response_reply`) or orphan cleanup (`Deployment::settle`)
    /// records its final outcome.
    pub(crate) fn track_pending(&self, operation: OperationId, context: SpoolReceiptContext) {
        let Ok(mut pending) = self.pending.lock() else {
            tracing::error!(%operation, "receipt spool pending-operation lock poisoned");
            return;
        };
        if pending.len() >= MAX_PENDING_RECEIPTS {
            tracing::warn!(
                %operation,
                capacity = MAX_PENDING_RECEIPTS,
                "pending receipt table full; dropping oldest unsettled receipt metadata"
            );
            let _ = pending.pop_first();
        }
        pending.insert(operation, context);
    }

    /// Records the settled `ReceiptDecision::Allow` receipt for `operation` at
    /// most once across normal responses, timeouts, disconnects, unreadable
    /// write replies, and unsent Gate 7 failures.
    pub(crate) fn record_settled(
        &self,
        operation: &OperationId,
        outcome: Outcome,
        timestamp: UnixMillis,
    ) {
        let context = {
            let Ok(mut pending) = self.pending.lock() else {
                tracing::error!(%operation, "receipt spool pending-operation lock poisoned");
                return;
            };
            pending.remove(operation)
        };
        let Some(receipt) = context else {
            return;
        };
        self.record(&SpoolRecordInput {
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
        });
    }

    /// Enqueues a chained [`ReceiptBody`] with strictly increasing `seq`.
    ///
    /// Sequence numbers advance only when [`Recorder::record`] accepts the
    /// receipt, preventing gaps in the per-stream chain under contention or
    /// transient refusal.
    pub(crate) fn record(&self, input: &SpoolRecordInput<'_>) {
        let Ok(mut guard) = self.writer.lock() else {
            tracing::error!("receipt spool sequence lock poisoned; skipping receipt");
            return;
        };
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
        match recorder.record(body) {
            Ok(()) => {
                *next_seq = next_seq.saturating_add(1);
            }
            Err(error) => {
                tracing::warn!(%error, seq = *next_seq, "receipt spool rejected decision receipt");
            }
        }
    }
}
