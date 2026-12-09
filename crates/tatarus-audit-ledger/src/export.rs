//! The exported chain of one replica: the wire form a third party verifies (ADR 0009,
//! amendment of 2026-12-09).
//!
//! A [`ChainExport`] carries everything a verifier that holds the deployment's pinned
//! [`TrustRoots`] needs to check one replica's chain and nothing it has to take on trust: the
//! node's certificate chain, every receipt envelope as the node signed it, and every checkpoint
//! record as the ledger stored it, countersignature included. The Go controller
//! (`controller/internal/receipts`) verifies the same document with the same rules, and the
//! corpus under `tests/fixtures/receipts` pins that both sides accept and refuse the same
//! exports.
//!
//! # What a verifier checks
//!
//! 1. The node chain: an enrolment certificate signed by an `Enrolment` root in force when it
//!    was issued, and a node certificate of class `node_audit` signed by that enrolment key, both
//!    inside their windows, naming one `(node_id, pod_uid)` replica with an Ed25519 key.
//! 2. Each receipt: a DSSE envelope of type [`tatarus_trust::payload_type::RECEIPT`] with exactly one signature
//!    by the node key over the PAE of its payload; a payload that is byte-for-byte RFC 8785
//!    canonical JSON of a [`crate::ReceiptEnvelopePayload`] whose body has [`crate::RECEIPT_SCHEMA`], names
//!    this replica, carries `seq` one past the previous receipt (`1` first), `prev_receipt_hash`
//!    equal to the previous receipt's link hash (absent exactly when `seq` is `1`), a
//!    `receipt_hash` equal to the SHA-256 of the body's canonical JSON, and a timestamp inside
//!    the key's window and no more than [`crate::MAX_RECEIPT_CLOCK_SKEW`] past `as_of`. The link hash
//!    of a receipt is the SHA-256 of its payload bytes, and its Merkle leaf is
//!    `SHA-256(0x00 || payload bytes)` (RFC 6962).
//! 3. Each checkpoint, in order and once: a node-signed envelope of type
//!    [`tatarus_trust::payload_type::CHECKPOINT`] over a canonical [`crate::CheckpointPayload`]
//!    with `checkpoint_seq` one past the previous record's (`1` first), a
//!    `tree_size` no smaller than the previous checkpoint's and no larger than the number of
//!    receipts, a `merkle_root` equal to the RFC 6962 root over the first `tree_size` leaves, a
//!    `last_receipt_link_hash` equal to the link hash of receipt `tree_size` (absent exactly when
//!    `tree_size` is `0`), `signed_at` no earlier than the previous checkpoint's and no more than
//!    the skew past `received_at`, and an `arrived_late` mark that `received_at` earns against
//!    the previous arrival or `enrolled_at`. When the status is `countersigned`, the ledger's
//!    envelope ([`crate::LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE`]) must verify under a
//!    `LedgerCheckpoint` root in force at the signed `countersigned_at` and its body must bind
//!    this very record ([`CountersignedCheckpoint::verify_signatures`]).
//!
//! An export lists each checkpoint exactly once, in the status the ledger last stored for it: a
//! record that repeats a `checkpoint_seq` already listed (a copy, or the same checkpoint listed
//! as pending and again as countersigned) is refused, as the Go verifier refuses it, even though
//! the ledger's own restore path would read the second as a status change.
//!
//! An export with no receipt attests nothing and is refused.

use serde::{Deserialize, Serialize};
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::sha256;
use tatarus_trust::{NodeChain, TrustRoots};

use crate::chain::{
    AuditLedger, CountersignedCheckpoint, LedgerError, NodeInstanceId, ReplicaLimits, SignedReceipt,
};

/// Schema identifier of a [`ChainExport`].
pub const CHAIN_EXPORT_SCHEMA: &str = "tatarusgate/chain-export/v1";

/// One replica's chain, as the ledger exports it for a verifier that holds the pinned roots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainExport {
    /// Always [`CHAIN_EXPORT_SCHEMA`].
    pub schema: String,
    /// When the ledger registered the replica's node chain. The first checkpoint's lateness is
    /// counted from this instant (`OBS-085`).
    pub enrolled_at: UnixMillis,
    /// The instant the ledger judged the chain at: no receipt timestamp may exceed it by more
    /// than [`crate::MAX_RECEIPT_CLOCK_SKEW`].
    pub as_of: UnixMillis,
    /// The replica's enrolment and node certificates.
    pub node_chain: NodeChain,
    /// Every receipt of the chain, in sequence order, as the node signed it.
    pub receipts: Vec<Envelope>,
    /// Every checkpoint of the chain, in `checkpoint_seq` order, as the ledger stored it.
    pub checkpoints: Vec<CountersignedCheckpoint>,
}

/// What verifying a [`ChainExport`] established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainSummary {
    /// The replica the chain belongs to.
    pub instance: NodeInstanceId,
    /// How many receipts verified.
    pub count: u64,
    /// The link hash of the last receipt: `SHA-256` of its canonical payload bytes.
    pub last_link_hash: Sha256Digest,
    /// The RFC 6962 root over every receipt.
    pub merkle_root: Sha256Digest,
    /// How many checkpoints verified.
    pub checkpoints: usize,
}

/// Verifies `export` against `roots` by replaying it onto an empty ledger with `limits`.
///
/// The rules are those of the module documentation. The replay uses the ledger's own
/// admission paths ([`AuditLedger::register_node_chain`], [`AuditLedger::append_receipt`],
/// [`AuditLedger::restore_checkpoint`]), so an export verifies exactly when the ledger would
/// have stored it.
///
/// # Errors
/// Returns the [`LedgerError`] of the first record that fails,
/// [`LedgerError::InvalidCheckpointSequence`] when a checkpoint record is not one past the
/// previous one (a checkpoint listed twice included), or [`LedgerError::InvalidStoredRecord`]
/// when the export as a whole is not one replica's complete chain: wrong schema, no receipt, a
/// checkpoint that claims receipts the export does not hold.
pub fn verify_chain_export(
    export: &ChainExport,
    roots: &TrustRoots,
    limits: ReplicaLimits,
) -> Result<ChainSummary, LedgerError> {
    if export.schema != CHAIN_EXPORT_SCHEMA {
        return Err(LedgerError::InvalidSchema);
    }
    if export.receipts.is_empty() {
        return Err(LedgerError::InvalidStoredRecord(
            "an export must hold at least one receipt".to_owned(),
        ));
    }
    // The replay only admits and restores; a ledger that holds no keys cannot sign anything.
    let mut ledger = AuditLedger::verifier(limits);
    let certified =
        ledger.register_node_chain(export.node_chain.clone(), roots, export.enrolled_at)?;
    let instance = NodeInstanceId::new(certified.subject().clone(), certified.pod_uid().cloned());

    let mut last_link_hash = None;
    for envelope in &export.receipts {
        let signed = SignedReceipt {
            envelope: envelope.clone(),
        };
        let (_, link) = ledger.append_receipt(&signed, roots, export.as_of)?;
        last_link_hash = Some(link);
    }
    let count = ledger.chain_len_for_instance(&instance);

    // Exactly one record per checkpoint, numbered from 1 without a gap or a repeat. The restore
    // path below would take a repeated number as a status change of the stored checkpoint, which
    // an export, holding only final statuses, never contains.
    let mut expected_seq: u64 = 1;
    for record in &export.checkpoints {
        if record.payload.checkpoint_seq != expected_seq {
            return Err(LedgerError::InvalidCheckpointSequence {
                expected: expected_seq,
                got: record.payload.checkpoint_seq,
            });
        }
        expected_seq = expected_seq.saturating_add(1);
        if record.payload.tree_size > count {
            return Err(LedgerError::InvalidStoredRecord(
                "checkpoint claims receipts the export does not hold".to_owned(),
            ));
        }
        ledger.restore_checkpoint(record, roots)?;
    }
    let merkle_root = ledger
        .current_merkle_root_for_instance(&instance)
        .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
    let last_link_hash = last_link_hash.ok_or_else(|| {
        LedgerError::InvalidStoredRecord("an export must hold at least one receipt".to_owned())
    })?;
    Ok(ChainSummary {
        instance,
        count,
        last_link_hash,
        merkle_root,
        checkpoints: export.checkpoints.len(),
    })
}

/// The link hash of a receipt envelope: the SHA-256 of its payload bytes, which the next
/// receipt carries as `prev_receipt_hash` and which the chain's checkpoints name in
/// `last_receipt_link_hash`. It is a function of the bytes alone and proves nothing by itself.
#[must_use]
pub fn receipt_link_hash(envelope: &Envelope) -> Sha256Digest {
    sha256(&envelope.payload)
}
