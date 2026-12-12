//! Selective recovery of independently encrypted receipts (OBS-107, OBS-110–112).
//! Bind the expected replica and checkpoint from the trusted inventory, never
//! from the backup. The hold journal is independent of the backup timeline.

use std::collections::{BTreeMap, BTreeSet};
use tatarus_core::limits::audit::{RECEIPT_RETENTION, REQUEST_LOG_RETENTION};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Namespace, Sha256Digest, Subject, Txn, UnixMillis};
use tatarus_crypto::{PublicKey, aead::SealingKey, sha256};
use tatarus_trust::TrustRoots;

use crate::{
    AuditLedger, CheckpointStatus, CountersignedCheckpoint, InclusionProof, NodeInstanceId,
    ReceiptEnvelopePayload, verify_inclusion_proof,
};

pub mod custody;
pub mod holds;
use holds::Current;

const MAX_OBJECT: usize = 128 * 1024;
const OBJECT_LIMITS: Limits = Limits::new(MAX_OBJECT, 20, 1024);

/// Opaque failure. Do not reveal the case, subject, key or receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("audit archive unavailable or evidence refused")]
pub struct Refused;

/// Defaults count from the original event. A copy never restarts the clock.
#[derive(Clone, Copy)]
pub enum RecordKind {
    /// A signed receipt.
    Receipt,
    /// A human approval or its assertion.
    Approval,
    /// A request log.
    RequestLog,
}

/// Authoritative retention outcome at one journal head.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Retention {
    /// Within ordinary retention.
    Current,
    /// Past retention. Preserve in custody only.
    Held,
    /// Ineligible for recovery, including from older backups.
    Expired,
}

impl Current<'_> {
    /// Check a record against the active subject and tree holds. Before
    /// purging, the storage adapter must compare the same head atomically
    /// with deletion. A failed comparison requires a new assessment.
    ///
    /// # Errors
    /// Refuses cross-tenant records, invalid times and future events.
    pub fn classify(
        &self,
        tenant: &Namespace,
        kind: RecordKind,
        at: UnixMillis,
        subject: &Subject,
        tree: &Txn,
    ) -> Result<Retention, Refused> {
        if tenant != &self.journal.tenant || at <= UnixMillis::EPOCH || at > self.now {
            return Err(Refused);
        }
        let duration = match kind {
            RecordKind::Receipt | RecordKind::Approval => RECEIPT_RETENTION,
            RecordKind::RequestLog => REQUEST_LOG_RETENTION,
        };
        if self.now.since(at) < duration {
            return Ok(Retention::Current);
        }
        if self.journal.matches(subject, tree) {
            Ok(Retention::Held)
        } else {
            Ok(Retention::Expired)
        }
    }
}

/// One tenant-exclusive replica and historic node key from trusted enrolment.
/// Mixed-tenant replicas require an authenticated per-record tenant mapping.
pub struct Replica {
    /// Tenant owning this entire replica.
    pub tenant: Namespace,
    /// Expected node and pod identity.
    pub instance: NodeInstanceId,
    /// Public key enrolled at the checkpoint instant.
    pub key: PublicKey,
}

/// A recovery window pinned to an independently retained checkpoint.
pub struct Archive<'a> {
    replica: &'a Replica,
    checkpoint: &'a CountersignedCheckpoint,
    signed_at: UnixMillis,
    anchor: Sha256Digest,
    key: &'a SealingKey,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Leaf {
    receipt: ReceiptEnvelopePayload,
    proof: InclusionProof,
}

/// Result of checking the complete requested inventory. No expired payloads
/// or hold-only records are returned to the operational reader.
#[derive(Default)]
pub struct Recovery {
    /// Operational evidence, keyed by sequence.
    pub receipts: BTreeMap<u64, ReceiptEnvelopePayload>,
    /// Sequences to preserve in the encrypted archive.
    pub held: BTreeSet<u64>,
    /// Sequences outside retention at the checked journal head.
    pub expired: BTreeSet<u64>,
}

/// Preconditions for an atomic deletion in a tenant archive.
pub struct Purge<'a> {
    /// Exclusive tenant partition.
    pub tenant: &'a Namespace,
    /// Digest of the signed checkpoint naming this object set.
    pub checkpoint: Sha256Digest,
    /// The independent, live hold head must still match at commit.
    pub hold_head: Option<Sha256Digest>,
    /// Delete exactly these sequences if every stored ciphertext still matches.
    pub expired: BTreeMap<u64, Sha256Digest>,
}

impl<'a> Archive<'a> {
    /// Verify the node and ledger signatures before opening the window.
    /// The operator must select the expected checkpoint independently.
    ///
    /// # Errors
    /// Refuses an unconfirmed checkpoint, replica mismatch or untrusted signer.
    pub fn bind(
        replica: &'a Replica,
        checkpoint: &'a CountersignedCheckpoint,
        roots: &TrustRoots,
        key: &'a SealingKey,
    ) -> Result<Self, Refused> {
        let CheckpointStatus::Countersigned {
            countersigned_at, ..
        } = &checkpoint.status
        else {
            return Err(Refused);
        };
        if checkpoint.payload.instance_id() != replica.instance || checkpoint.payload.tree_size == 0
        {
            return Err(Refused);
        }
        checkpoint
            .verify_signatures(&replica.key, roots)
            .map_err(|_| Refused)?;
        let anchor = sha256(&canonical_bytes_of(checkpoint).map_err(|_| Refused)?);
        Ok(Self {
            replica,
            checkpoint,
            signed_at: *countersigned_at,
            anchor,
            key,
        })
    }

    fn address(&self, seq: u64) -> Result<Vec<u8>, Refused> {
        if seq == 0 || seq > self.checkpoint.payload.tree_size {
            return Err(Refused);
        }
        canonical_bytes_of(&(
            "tatarus/receipt-archive/v1",
            &self.replica.tenant,
            self.anchor,
            seq,
        ))
        .map_err(|_| Refused)
    }

    fn verify(&self, seq: u64, leaf: &Leaf, current: &Current<'_>) -> Result<Retention, Refused> {
        let body = &leaf.receipt.body;
        if current.now < self.signed_at
            || body.instance_id() != self.replica.instance
            || body.seq != seq
            || body.canonical_hash().map_err(|_| Refused)? != leaf.receipt.receipt_hash
            || leaf.proof.leaf_index.checked_add(1) != Some(seq)
            || leaf.proof.tree_size != self.checkpoint.payload.tree_size
        {
            return Err(Refused);
        }
        let canonical = canonical_bytes_of(&leaf.receipt).map_err(|_| Refused)?;
        verify_inclusion_proof(
            &leaf.proof,
            &canonical,
            &self.checkpoint.payload.merkle_root,
        )
        .map_err(|_| Refused)?;
        current.classify(
            &self.replica.tenant,
            RecordKind::Receipt,
            body.timestamp,
            &body.sub,
            &body.txn,
        )
    }

    /// Export one verified leaf. Use one immutable object per sequence to
    /// avoid extending the lifetime of adjacent records on a legal hold.
    ///
    /// # Errors
    /// Fails on expired records, missing or inconsistent evidence and key errors.
    pub fn backup(
        &self,
        ledger: &AuditLedger,
        seq: u64,
        current: &Current<'_>,
    ) -> Result<Vec<u8>, Refused> {
        let aad = self.address(seq)?;
        let (proof, bytes) = ledger
            .receipt_inclusion_proof_for_instance(
                &self.replica.instance,
                seq,
                self.checkpoint.payload.tree_size,
            )
            .map_err(|_| Refused)?;
        let receipt = parse_as(&bytes, &OBJECT_LIMITS).map_err(|_| Refused)?;
        let leaf = Leaf { receipt, proof };
        if self.verify(seq, &leaf, current)? == Retention::Expired {
            return Err(Refused);
        }
        let plain = canonical_bytes_of(&leaf).map_err(|_| Refused)?;
        if plain.len() > MAX_OBJECT {
            return Err(Refused);
        }
        self.key.seal(&aad, &plain).map_err(|_| Refused)
    }

    fn open(
        &self,
        seq: u64,
        ciphertext: &[u8],
        current: &Current<'_>,
    ) -> Result<(ReceiptEnvelopePayload, Retention), Refused> {
        if ciphertext.len() > MAX_OBJECT + 64 {
            return Err(Refused);
        }
        let plain = self
            .key
            .open(&self.address(seq)?, ciphertext)
            .map_err(|_| Refused)?;
        let leaf = parse_as(&plain, &OBJECT_LIMITS).map_err(|_| Refused)?;
        let retention = self.verify(seq, &leaf, current)?;
        Ok((leaf.receipt, retention))
    }

    /// Verify an entire bounded batch before returning any plaintext. Pass
    /// the expected sequence roster from the independent object inventory.
    ///
    /// # Errors
    /// Refuses missing, extra, altered, unauthenticated or misplaced records.
    pub fn recover(
        &self,
        expected: &BTreeSet<u64>,
        objects: &BTreeMap<u64, Vec<u8>>,
        current: &Current<'_>,
    ) -> Result<Recovery, Refused> {
        if expected.is_empty() || expected.len() > 1024 || !objects.keys().eq(expected.iter()) {
            return Err(Refused);
        }
        let mut recovery = Recovery::default();
        for (&seq, ciphertext) in objects {
            let (receipt, retention) = self.open(seq, ciphertext, current)?;
            match retention {
                Retention::Current => {
                    recovery.receipts.insert(seq, receipt);
                }
                Retention::Held => {
                    recovery.held.insert(seq);
                }
                Retention::Expired => {
                    recovery.expired.insert(seq);
                }
            }
        }
        Ok(recovery)
    }

    /// Authenticate the entire batch before requesting removal. The storage
    /// transaction must check the tenant, checkpoint, head and every digest,
    /// delete the selected objects and update the trusted inventory together.
    /// An empty selection makes no storage call.
    ///
    /// # Errors
    /// On any refusal or ambiguous commit, reload both inventory and hold
    /// authority from the writer before retrying.
    pub fn sweep(
        &self,
        expected: &BTreeSet<u64>,
        objects: &BTreeMap<u64, Vec<u8>>,
        current: &Current<'_>,
        compare_remove: impl FnOnce(Purge<'_>) -> Result<(), Refused>,
    ) -> Result<usize, Refused> {
        let expired = self.recover(expected, objects, current)?.expired;
        let count = expired.len();
        if count != 0 {
            let digests = expired
                .into_iter()
                .map(|seq| {
                    let bytes = objects.get(&seq).ok_or(Refused)?;
                    Ok((seq, sha256(bytes)))
                })
                .collect::<Result<_, Refused>>()?;
            compare_remove(Purge {
                tenant: &self.replica.tenant,
                checkpoint: self.anchor,
                hold_head: current.journal.head,
                expired: digests,
            })?;
        }
        Ok(count)
    }
}
