//! Per-instance receipt chains, RFC 6962 Merkle checkpoints, Key-Manager countersigning,
//! stream gap tracking, spool recovery, and evidence-pack export (`RMP-036`, `OBS-037..040`,
//! `OBS-064..068`, `OBS-072..075`, `OBS-084..087`).
//!
//! What one replica may hold is bounded ([`ReplicaLimits`], `CCA-050`): a node's own signatures
//! admit its records, so the ledger counts receipts and checkpoints per replica, lets a checkpoint
//! run only so far ahead of the receipts it has stored, and lets an operator set aside
//! ([`AuditLedger::quarantine_checkpoints`]) named checkpoints whose receipts never verified,
//! so that one bad checkpoint cannot wedge a replica's chain for good.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::audit::{CHECKPOINT_INTERVAL, CHECKPOINT_LAG_ALERT};
use tatarus_core::{
    BackendName, EnforcementMode, Jti, KeyId, OperationId, Outcome, PodUid, Reason, RuleId,
    Sha256Digest, SpiffeId, Subject, ToolName, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::dsse::{self, Envelope, EnvelopeSignature};
use tatarus_crypto::{
    KeyManager, KeyManagerError, PublicKey, RootKeyClass, RootSigner, SignatureAlgorithm, Signer,
    sha256,
};
use tatarus_trust::{
    CertificateError, CertifiedKey, NodeChain, TrustRoots, WorkingKeyClass, payload_type,
    verify_node_chain,
};

use crate::integrity::VerifiedEntry;
use crate::merkle::{
    ConsistencyProof, InclusionProof, MerkleError, MerkleTree, verify_consistency_proof,
};

#[cfg(unix)]
pub mod journal;

/// Schema identifier compatible with `nexus-symbiote/runtime-receipt/v1` (`OBS-040`).
pub const RUNTIME_RECEIPT_SCHEMA: &str = "nexus-symbiote/runtime-receipt/v1";

/// Schema identifier for a node-signed RFC 6962 Merkle checkpoint (`OBS-072`, `OBS-073`).
pub const CHECKPOINT_SCHEMA: &str = "tatarusgate/audit-checkpoint/v1";

/// Schema identifier of the statement the Audit Ledger signs when it countersigns a checkpoint
/// (`OBS-075`, `OBS-085`).
pub const LEDGER_COUNTERSIGNATURE_SCHEMA: &str = "tatarusgate/ledger-countersignature/v1";

/// DSSE payload type of a [`LedgerCountersignaturePayload`].
///
/// It has the form of the kinds in [`tatarus_trust::payload_type`] and names a kind of its own,
/// so a node-signed checkpoint envelope ([`payload_type::CHECKPOINT`]) can never pass as the
/// ledger's countersignature, nor the countersignature as a checkpoint. It is the Audit Ledger's
/// own statement about a checkpoint it received, not a WAL statement, so it is not one of the
/// kinds a WAL replica admits.
pub const LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE: &str =
    "application/vnd.tatarusgate.ledger-countersignature.v1+json";

/// Schema identifier of a [`LedgerQuarantinePayload`] (`CCA-050`).
pub const LEDGER_QUARANTINE_SCHEMA: &str = "tatarusgate/ledger-quarantine/v1";

/// DSSE payload type of a [`LedgerQuarantinePayload`]: the Audit Ledger's own statement that an
/// operator set a checkpoint aside. A kind of its own, for the reason
/// [`LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE`] is: no node-signed record and no countersignature
/// can pass as it, nor it as one of them.
pub const LEDGER_QUARANTINE_PAYLOAD_TYPE: &str =
    "application/vnd.tatarusgate.ledger-quarantine.v1+json";

/// Maximum serialized DSSE receipt or checkpoint envelope size (`64 KiB`).
pub const MAX_AUDIT_ENVELOPE_BYTES: usize = 64 * 1024;

/// Maximum allowed skew between a receipt or checkpoint timestamp and the ledger clock (`60 s`).
pub const MAX_RECEIPT_CLOCK_SKEW: Duration = Duration::from_secs(60);

const JSON_LIMITS: Limits = Limits::new(MAX_AUDIT_ENVELOPE_BYTES, 12, 2048);

/// Uniquely identifies an enrolled node replica's receipt and checkpoint stream (`OBS-068`, `OBS-070`, `OBS-087`).
///
/// Replicas of a Kubernetes deployment share a service-account [`SpiffeId`] while holding distinct
/// SPIRE-attested [`PodUid`]s; keying ledger state by `(node_id, pod_uid)` guarantees each pod
/// replica maintains an isolated sequence, Merkle tree, checkpoint stream, gap history, and key set.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeInstanceId {
    /// Workload SPIFFE ID of the node.
    pub node_id: SpiffeId,
    /// Attested pod instance UID, when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
}

impl NodeInstanceId {
    /// Creates a [`NodeInstanceId`] from `node_id` and optional `pod_uid`.
    #[must_use]
    pub const fn new(node_id: SpiffeId, pod_uid: Option<PodUid>) -> Self {
        Self { node_id, pod_uid }
    }

    /// Creates a [`NodeInstanceId`] with `pod_uid: None` (for non-Kubernetes hosts without pod UIDs).
    #[must_use]
    pub const fn unbound(node_id: SpiffeId) -> Self {
        Self {
            node_id,
            pod_uid: None,
        }
    }
}

impl fmt::Display for NodeInstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.pod_uid {
            Some(pod) => write!(f, "{}#{pod}", self.node_id),
            None => write!(f, "{}", self.node_id),
        }
    }
}

/// Decision outcome recorded inside a receipt (`OBS-004..011`, `OBS-028`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReceiptDecision {
    /// Request permitted at all evaluated gates (`OBS-004`).
    Allow,
    /// Request denied (`OBS-005`).
    Deny,
    /// Request held for human approval (`OBS-006`).
    RequireApproval,
    /// Token minted by the Token Service (`OBS-007`).
    TokenMint,
    /// Revocation entry issued (`OBS-009`).
    Revocation,
    /// Administrative action (`OBS-011`).
    AdminAction,
}

/// Canonical receipt body whose RFC 8785 digest is recorded in [`ReceiptEnvelopePayload::receipt_hash`] (`OBS-039`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptBody {
    /// Always [`RUNTIME_RECEIPT_SCHEMA`] (`OBS-040`).
    pub schema: String,
    /// Enforcement point or Engine node workload that produced the receipt (`OBS-068`).
    pub node_id: SpiffeId,
    /// Attested pod instance UID of the producing replica, when bound (`OBS-070`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// Strictly increasing 1-based sequence number within `(node_id, pod_uid)`'s chain (`OBS-037`).
    pub seq: u64,
    /// Decision timestamp (`OBS-012`).
    pub timestamp: UnixMillis,
    /// W3C trace identifier (`OBS-013`).
    pub trace_id: TraceId,
    /// Root delegation tree identifier (`OBS-014`).
    pub txn: Txn,
    /// Originating principal (`OBS-015`).
    pub sub: Subject,
    /// Current actor workload identity (`OBS-016`).
    pub actor: SpiffeId,
    /// Enforcement mode reported by the producer (`OBS-017`). Enrolment authenticates
    /// the node identity. A consumer relying on a boundary must also verify its deployment.
    pub mode: EnforcementMode,
    /// Lower-assurance flag set for cooperative modes (`OBS-044`).
    pub lower_assurance: bool,
    /// Target backend, when applicable (`OBS-018`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<BackendName>,
    /// Target tool name, when applicable (`OBS-018`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool: Option<ToolName>,
    /// Tool pin digest (`rfc8785-jcs-v2`), when applicable (`OBS-019`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tool_pin: Option<Sha256Digest>,
    /// Keyed HMAC/HKDF hash of the call arguments (`OBS-022`, `OBS-042`).
    pub arguments_keyed_hash: Sha256Digest,
    /// Policy bundle version used (`OBS-024`).
    pub policy_bundle_version: u64,
    /// Deciding rule identifier, when a specific rule decided (`OBS-024`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deciding_rule: Option<RuleId>,
    /// Decision recorded by this receipt (`OBS-028`).
    pub decision: ReceiptDecision,
    /// Standard refusal reason when `decision == Deny` (`PRIN-085`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<Reason>,
    /// Dispatched high-impact operation ID joining to the Receipt WAL and mint log (`OBS-031`, `OBS-077`).
    ///
    /// Populated (`Some`) **only** when a Receipt WAL `DispatchIntent` was opened for this call;
    /// requests denied before Gate 7 intent commit must leave `operation_id: None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// Dispatched call outcome, when applicable (`OBS-031`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dispatch_outcome: Option<Outcome>,
    /// Minted token `jti`, when `decision == TokenMint` or a token was minted for this call (`OBS-007`, `OBS-076`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub minted_jti: Option<Jti>,
    /// Set to `true` when written while the cluster is in partition mode (`OBS-033`).
    pub partition_mode: bool,
}

impl ReceiptBody {
    /// Returns the [`NodeInstanceId`] (`(node_id, pod_uid)`) of this receipt's producing stream.
    #[must_use]
    pub fn instance_id(&self) -> NodeInstanceId {
        NodeInstanceId {
            node_id: self.node_id.clone(),
            pod_uid: self.pod_uid.clone(),
        }
    }

    /// Computes the SHA-256 digest of this receipt body's RFC 8785 canonical JSON (`OBS-039`).
    ///
    /// # Errors
    /// Returns [`LedgerError::InvalidSchema`] for an unknown schema,
    /// [`LedgerError::MissingLowerAssurance`] for a cooperative receipt missing its label,
    /// or [`LedgerError::CanonicalEncoding`] if serialization fails.
    pub fn canonical_hash(&self) -> Result<Sha256Digest, LedgerError> {
        if self.schema != RUNTIME_RECEIPT_SCHEMA {
            return Err(LedgerError::InvalidSchema);
        }
        if !self.mode.is_boundary() && !self.lower_assurance {
            return Err(LedgerError::MissingLowerAssurance {
                instance: self.instance_id(),
                mode: self.mode,
                seq: self.seq,
            });
        }
        let bytes =
            canonical_bytes_of(self).map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        Ok(sha256(&bytes))
    }
}

/// Chained receipt payload carried inside a DSSE envelope of type [`payload_type::RECEIPT`] (`OBS-037..040`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceiptEnvelopePayload {
    /// Core receipt fields.
    pub body: ReceiptBody,
    /// SHA-256 of the previous receipt's canonical DSSE payload (`None` iff `seq == 1`, `OBS-038`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prev_receipt_hash: Option<Sha256Digest>,
    /// SHA-256 of `body`'s RFC 8785 canonical JSON (`OBS-039`).
    pub receipt_hash: Sha256Digest,
}

/// Signed receipt transported from a node (or recovered from its spool) to the Audit Ledger.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedReceipt {
    /// Single-signer DSSE envelope (`payload_type::RECEIPT`) signed by the node's Ed25519 audit key.
    pub envelope: Envelope,
}

impl SignedReceipt {
    /// Signs `body` as the next receipt in a node replica's chain (`prev_receipt_hash` is `None` iff `body.seq == 1`).
    ///
    /// Returns `(SignedReceipt, chain_link_hash)` where `chain_link_hash` is `SHA-256(envelope.payload)`
    /// (the value the next receipt records in `prev_receipt_hash`, and the leaf bytes hashed with
    /// `0x00` into the replica's RFC 6962 Merkle tree).
    ///
    /// # Errors
    /// Returns [`LedgerError`] if the body or chain link is invalid or the node cannot sign.
    pub fn sign(
        body: ReceiptBody,
        prev_receipt_hash: Option<Sha256Digest>,
        node_audit_signer: &dyn Signer,
    ) -> Result<(Self, Sha256Digest), LedgerError> {
        if body.seq == 0 {
            return Err(LedgerError::InvalidSequence {
                expected: 1,
                got: 0,
            });
        }
        if (body.seq == 1) != prev_receipt_hash.is_none() {
            return Err(LedgerError::BrokenHashChain {
                node_id: body.node_id,
                seq: body.seq,
            });
        }
        if node_audit_signer.algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(LedgerError::WrongKeyAlgorithm);
        }
        let receipt_hash = body.canonical_hash()?;
        let payload_struct = ReceiptEnvelopePayload {
            body,
            prev_receipt_hash,
            receipt_hash,
        };
        let payload_bytes = canonical_bytes_of(&payload_struct)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        let link_hash = sha256(&payload_bytes);
        let envelope = dsse::sign(payload_type::RECEIPT, &payload_bytes, &[node_audit_signer])
            .map_err(|e| LedgerError::InvalidSignature(e.to_string()))?;
        Ok((Self { envelope }, link_hash))
    }
}

/// Payload of a node-signed RFC 6962 Merkle checkpoint (`OBS-072`, `OBS-073`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointPayload {
    /// Always [`CHECKPOINT_SCHEMA`].
    pub schema: String,
    /// Node workload whose receipt chain this checkpoint covers.
    pub node_id: SpiffeId,
    /// Attested pod instance UID of the replica whose chain this checkpoint covers, when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// Monotonically increasing 1-based checkpoint sequence number for this node replica.
    pub checkpoint_seq: u64,
    /// Number of contiguous receipts (`1..=tree_size`) covered by `merkle_root`.
    pub tree_size: u64,
    /// RFC 6962 Merkle root over the canonical payload bytes of receipts `1..=tree_size`.
    pub merkle_root: Sha256Digest,
    /// Chain link hash of receipt `tree_size` (`None` iff `tree_size == 0`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_receipt_link_hash: Option<Sha256Digest>,
    /// Timestamp when the node signed the checkpoint.
    pub signed_at: UnixMillis,
}

impl CheckpointPayload {
    /// Returns the [`NodeInstanceId`] (`(node_id, pod_uid)`) of this checkpoint's stream.
    #[must_use]
    pub fn instance_id(&self) -> NodeInstanceId {
        NodeInstanceId {
            node_id: self.node_id.clone(),
            pod_uid: self.pod_uid.clone(),
        }
    }
    /// Check the root, receipt link and consistency with the preceding node checkpoint
    /// against the ledger's own contiguous receipt prefix.
    fn verify_prefix(
        &self,
        tree: &MerkleTree,
        last_link: Option<Sha256Digest>,
        previous: Option<&CheckpointPayload>,
    ) -> Result<(), LedgerError> {
        if self.tree_size > tree.len()
            || tree.root_at(self.tree_size)? != self.merkle_root
            || self.last_receipt_link_hash != last_link
        {
            return Err(LedgerError::CheckpointRootMismatch {
                node_id: self.node_id.clone(),
                tree_size: self.tree_size,
            });
        }
        if let Some(prev) = previous {
            let proof = tree.consistency_proof(prev.tree_size, self.tree_size)?;
            verify_consistency_proof(&proof, &prev.merkle_root, &self.merkle_root).map_err(
                |_| LedgerError::SplitViewDetected {
                    node_id: self.node_id.clone(),
                    tree_size: self.tree_size,
                },
            )?;
        }
        Ok(())
    }
}

/// Node-signed checkpoint envelope (`payload_type::CHECKPOINT`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedCheckpoint {
    /// DSSE envelope signed by the node's enrolled Ed25519 audit key.
    pub envelope: Envelope,
}

impl SignedCheckpoint {
    /// Signs `payload` with the node's Ed25519 audit key.
    ///
    /// # Errors
    /// Returns [`LedgerError`] on invalid schema, invalid `tree_size`/`last_receipt_link_hash` pairing,
    /// non-Ed25519 signer, or signing failure.
    pub fn sign(
        payload: CheckpointPayload,
        node_audit_signer: &dyn Signer,
    ) -> Result<Self, LedgerError> {
        if payload.schema != CHECKPOINT_SCHEMA {
            return Err(LedgerError::InvalidSchema);
        }
        if payload.checkpoint_seq == 0 {
            return Err(LedgerError::InvalidCheckpointSequence {
                expected: 1,
                got: 0,
            });
        }
        if (payload.tree_size == 0) != payload.last_receipt_link_hash.is_none() {
            return Err(LedgerError::CheckpointRootMismatch {
                node_id: payload.node_id,
                tree_size: payload.tree_size,
            });
        }
        if node_audit_signer.algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(LedgerError::WrongKeyAlgorithm);
        }
        let bytes = canonical_bytes_of(&payload)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        let envelope = dsse::sign(payload_type::CHECKPOINT, &bytes, &[node_audit_signer])
            .map_err(|e| LedgerError::InvalidSignature(e.to_string()))?;
        Ok(Self { envelope })
    }
}

/// What the Audit Ledger attests when it countersigns a checkpoint (`OBS-075`, `OBS-085`).
///
/// The countersignature is the ledger's evidence of *which* node statement it received, under
/// *which* node signature, *when* it arrived, whether it arrived late, and when the ledger signed.
/// All of that is inside the signed body, so a holder of a stored checkpoint or an exported
/// evidence pack cannot move `received_at`, clear `arrived_late`, or pick the instant at which
/// the ledger root must have been in force: [`CountersignedCheckpoint::verify_signatures`] reads
/// those facts from this body only and compares them with the record around it.
///
/// A countersignature made with a leaked root key after that root was retired is still
/// detectable only through an external time anchor; what this body closes is the rewriting of
/// arrival metadata and the choice of verifying root by whoever holds the record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerCountersignaturePayload {
    /// Always [`LEDGER_COUNTERSIGNATURE_SCHEMA`].
    pub schema: String,
    /// The Audit Ledger that countersigned.
    pub ledger_id: SpiffeId,
    /// Identifier of the [`RootKeyClass::LedgerCheckpoint`] key that signed this statement.
    pub ledger_key_id: KeyId,
    /// SHA-256 of the canonical [`CheckpointPayload`] bytes the node signed.
    pub node_payload_digest: Sha256Digest,
    /// Identifier of the node audit key whose signature the ledger verified.
    pub node_key_id: KeyId,
    /// SHA-256 of the node's signature bytes, so the countersignature names one node envelope.
    pub node_signature_digest: Sha256Digest,
    /// When the ledger received the checkpoint (`OBS-085` tamper-window evidence).
    pub received_at: UnixMillis,
    /// Whether the checkpoint arrived two or more intervals after the previous one (`OBS-085`).
    pub arrived_late: bool,
    /// When the ledger signed. Never earlier than `received_at`; it may be much later when the
    /// Key Manager was unavailable at arrival and the countersignature was deferred.
    pub countersigned_at: UnixMillis,
}

/// Verification and countersignature state for a node-authenticated checkpoint (`OBS-075`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointStatus {
    /// Countersigned by [`RootKeyClass::LedgerCheckpoint`] inside the Key Manager.
    Countersigned {
        /// DSSE envelope of type [`LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE`], signed by
        /// `RootKeyClass::LedgerCheckpoint` over a canonical [`LedgerCountersignaturePayload`]
        /// that binds the node's checkpoint and signature, `received_at`, `arrived_late` and
        /// `countersigned_at`.
        ledger_countersignature: Envelope,
        /// Timestamp when the ledger countersigned the checkpoint. A convenience copy of the
        /// signed body's `countersigned_at`; verification refuses a record where they differ.
        countersigned_at: UnixMillis,
    },
    /// The node signature is valid, but the ledger does not yet attest to the receipt prefix.
    PendingReceiptVerification,
    /// The ledger verified the complete receipt prefix while the Key Manager was temporarily unavailable (`OBS-075` note).
    PendingCountersignature,
}

/// Stored checkpoint record inside the Audit Ledger (`OBS-072..075`, `OBS-085`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountersignedCheckpoint {
    /// Node-authenticated [`CheckpointPayload`]. See `status` for ledger verification.
    pub payload: CheckpointPayload,
    /// Original node-signed DSSE envelope.
    pub node_envelope: Envelope,
    /// Timestamp when the Audit Ledger received this checkpoint.
    pub received_at: UnixMillis,
    /// `OBS-085`: Set to `true` when `received_at` reaches or exceeds two checkpoint intervals
    /// after the prior checkpoint or enrolment (`>= previous + 2 * CHECKPOINT_INTERVAL`).
    pub arrived_late: bool,
    /// Receipt verification and ledger countersignature status.
    pub status: CheckpointStatus,
}

impl CountersignedCheckpoint {
    /// Verifies both the node's signature (against `node_key`) and, when countersigned, the
    /// Audit Ledger's `RootKeyClass::LedgerCheckpoint` signature (against `roots`).
    ///
    /// The countersignature is accepted only when its signed [`LedgerCountersignaturePayload`]
    /// names this exact node checkpoint and node signature and agrees with the record's
    /// `received_at`, `arrived_late` and `countersigned_at`; when the node signed no later than
    /// `received_at` plus [`MAX_RECEIPT_CLOCK_SKEW`] and the ledger signed no earlier than it
    /// received; and when the ledger root that verified was in force at the *signed*
    /// `countersigned_at`. The unsigned fields of the record therefore cannot steer which root
    /// is consulted or rewrite the arrival evidence (`OBS-085`).
    ///
    /// # Errors
    /// Returns [`LedgerError`] if either cryptographic signature or canonical payload check fails,
    /// or [`LedgerError::InvalidCountersignature`] when the countersignature does not bind this
    /// record.
    pub fn verify_signatures(
        &self,
        node_key: &PublicKey,
        roots: &TrustRoots,
    ) -> Result<(), LedgerError> {
        if self.node_envelope.payload_type != payload_type::CHECKPOINT {
            return Err(LedgerError::WrongPayloadType);
        }
        let node_signature = single_node_signature(&self.node_envelope)?;
        let expected_key_id = node_key.key_id();
        let resolve_node = |id: &KeyId| (*id == expected_key_id).then(|| node_key.clone());
        let verified_node =
            dsse::verify(&self.node_envelope, &resolve_node, MAX_AUDIT_ENVELOPE_BYTES)
                .map_err(|e| LedgerError::InvalidSignature(e.to_string()))?;
        let canonical = canonical_bytes_of(&self.payload)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        if verified_node.payload() != canonical {
            return Err(LedgerError::NonCanonicalPayload);
        }

        if let CheckpointStatus::Countersigned {
            ledger_countersignature,
            countersigned_at,
        } = &self.status
        {
            if ledger_countersignature.payload_type != LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE {
                return Err(LedgerError::WrongPayloadType);
            }
            // The root is found by key identifier among every `LedgerCheckpoint` root the
            // deployment has pinned; whether it was in force is decided below, at the instant the
            // ledger itself signed, never at an instant the record's holder wrote.
            let resolve_root = |id: &KeyId| {
                roots
                    .roots()
                    .iter()
                    .filter(|r| r.class == RootKeyClass::LedgerCheckpoint)
                    .find(|r| r.key.key_id() == *id)
                    .map(|r| r.key.clone())
            };
            let verified_ledger = dsse::verify(
                ledger_countersignature,
                &resolve_root,
                MAX_AUDIT_ENVELOPE_BYTES,
            )
            .map_err(|e| LedgerError::InvalidCountersignature(e.to_string()))?;
            let body: LedgerCountersignaturePayload =
                parse_as(verified_ledger.payload(), &JSON_LIMITS)
                    .map_err(|_| LedgerError::NonCanonicalPayload)?;
            let body_canonical = canonical_bytes_of(&body)
                .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
            if body_canonical != verified_ledger.payload() {
                return Err(LedgerError::NonCanonicalPayload);
            }
            if body.schema != LEDGER_COUNTERSIGNATURE_SCHEMA {
                return Err(LedgerError::InvalidSchema);
            }
            if body.node_payload_digest != sha256(&canonical) {
                return Err(countersignature_mismatch(
                    "countersignature names a different checkpoint payload",
                ));
            }
            if body.node_key_id != node_signature.keyid
                || body.node_signature_digest != sha256(&node_signature.sig)
            {
                return Err(countersignature_mismatch(
                    "countersignature names a different node signature",
                ));
            }
            if body.received_at != self.received_at {
                return Err(countersignature_mismatch(
                    "received_at differs from the countersigned received_at",
                ));
            }
            if body.arrived_late != self.arrived_late {
                return Err(countersignature_mismatch(
                    "arrived_late differs from the countersigned arrived_late",
                ));
            }
            if body.countersigned_at != *countersigned_at {
                return Err(countersignature_mismatch(
                    "countersigned_at differs from the countersigned countersigned_at",
                ));
            }
            if self.payload.signed_at > body.received_at.plus(MAX_RECEIPT_CLOCK_SKEW) {
                return Err(countersignature_mismatch(
                    "checkpoint signed_at is later than its countersigned arrival allows",
                ));
            }
            if body.countersigned_at < body.received_at {
                return Err(countersignature_mismatch(
                    "countersigned_at precedes received_at",
                ));
            }
            if !verified_ledger.is_signed_by(&body.ledger_key_id) {
                return Err(countersignature_mismatch(
                    "countersignature was not made by the ledger key it names",
                ));
            }
            let root_in_force = roots
                .roots_for(RootKeyClass::LedgerCheckpoint, body.countersigned_at)
                .any(|r| r.key.key_id() == body.ledger_key_id);
            if !root_in_force {
                return Err(countersignature_mismatch(
                    "ledger root was not in force when the ledger signed",
                ));
            }
        }
        Ok(())
    }
}

/// The one node signature a checkpoint envelope must carry.
fn single_node_signature(envelope: &Envelope) -> Result<&EnvelopeSignature, LedgerError> {
    match envelope.signatures.as_slice() {
        [only] => Ok(only),
        _ => Err(LedgerError::InvalidSignature(
            "checkpoint envelope must carry exactly 1 node signature".to_owned(),
        )),
    }
}

fn countersignature_mismatch(what: &str) -> LedgerError {
    LedgerError::InvalidCountersignature(what.to_owned())
}

/// Lifecycle state of a node replica's stream to the Audit Ledger (`OBS-064`, `OBS-065`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStreamState {
    /// Stream is open and receiving receipts/checkpoints.
    Connected,
    /// Node flushed its spool cleanly before closing its stream (`OBS-064`).
    FlushedClosed,
    /// Stream ended without a flush; a [`ChainGap`] is open after `last_seq` (`OBS-065`).
    DisconnectedWithGap,
}

/// O(1) rollback token for one [`AuditLedger::register_node_chain_undoable`] call.
#[derive(Debug)]
pub enum NodeRegistrationUndo {
    /// Exact retry of the active chain; nothing mutated.
    NoChange,
    /// A new replica instance was inserted.
    Inserted(NodeInstanceId),
    /// An existing replica rotated to a new active key.
    Rotated {
        /// Replica identity whose key rotated.
        instance: NodeInstanceId,
        /// Active key ID before rotation.
        prev_active_key_id: KeyId,
        /// Active key issue timestamp before rotation.
        prev_active_issued_at: UnixMillis,
        /// Prior `retired_at` timestamp of `prev_active_key_id`.
        prev_retired_at: Option<UnixMillis>,
        /// Stream state before rotation.
        prev_stream_state: NodeStreamState,
        /// Newly inserted active key ID.
        inserted_key_id: KeyId,
    },
}

/// O(1) rollback snapshot for one replica's stream state, avoiding full-ledger clones.
#[derive(Debug, Clone, Copy)]
pub struct StreamUndoPoint {
    receipts_len: usize,
    checkpoints_len: usize,
    quarantined_len: usize,
    stream_state: NodeStreamState,
}

/// Whether a recorded gap in a node's chain is still open or closed by verified spool recovery (`OBS-065..067`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GapStatus {
    /// Unflushed stream end; missing receipts have not yet been recovered.
    Open,
    /// Spool receipts were recovered and verified against both the hash chain and checkpoints (`OBS-067`).
    ClosedByVerifiedSpool {
        /// Last sequence number recovered when closing the gap.
        recovered_through_seq: u64,
        /// Timestamp when the gap was closed.
        closed_at: UnixMillis,
    },
}

/// Record of an unflushed stream disconnect in a node replica's receipt chain (`OBS-065`, `OBS-066`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainGap {
    /// Node workload whose stream ended without a graceful flush.
    pub node_id: SpiffeId,
    /// Attested pod UID of the replica whose stream dropped, when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// Last contiguous sequence number the ledger held when the stream dropped (`0` if none).
    pub after_seq: u64,
    /// Timestamp when the unflushed disconnect was detected.
    pub detected_at: UnixMillis,
    /// Current status of the gap (`Open` or `ClosedByVerifiedSpool`).
    pub status: GapStatus,
}

impl ChainGap {
    /// Returns the [`NodeInstanceId`] (`(node_id, pod_uid)`) of this gap.
    #[must_use]
    pub fn instance_id(&self) -> NodeInstanceId {
        NodeInstanceId {
            node_id: self.node_id.clone(),
            pod_uid: self.pod_uid.clone(),
        }
    }
}

/// Alert raised when a node replica's checkpoint lag exceeds [`CHECKPOINT_LAG_ALERT`] (`30 s`, `OBS-086`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LagAlert {
    /// Lagging node workload identity.
    pub node_id: SpiffeId,
    /// Attested pod UID of the lagging replica, when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// Measured lag in milliseconds since the last checkpoint (or enrolment if none arrived yet).
    pub lag_ms: u64,
    /// Highest contiguous receipt sequence held for this replica.
    pub highest_receipt_seq: u64,
}

impl LagAlert {
    /// Returns the [`NodeInstanceId`] (`(node_id, pod_uid)`) of the lagging stream.
    #[must_use]
    pub fn instance_id(&self) -> NodeInstanceId {
        NodeInstanceId {
            node_id: self.node_id.clone(),
            pod_uid: self.pod_uid.clone(),
        }
    }
}

/// Exportable evidence pack for a time window (`OBS-066`), keyed losslessly per [`NodeInstanceId`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidencePack {
    /// Start of the export window (inclusive).
    pub window_start: UnixMillis,
    /// End of the export window (inclusive).
    pub window_end: UnixMillis,
    /// Verified receipts per `(node_id, pod_uid)` replica whose decision timestamp lies inside `[window_start, window_end]`.
    pub receipts_by_instance: BTreeMap<NodeInstanceId, Vec<ReceiptEnvelopePayload>>,
    /// Checkpoints per `(node_id, pod_uid)` replica received inside `[window_start, window_end]`.
    pub checkpoints_by_instance: BTreeMap<NodeInstanceId, Vec<CountersignedCheckpoint>>,
    /// Every [`ChainGap`] recorded for any replica up through `window_end` (`OBS-066`).
    pub gaps: Vec<ChainGap>,
    /// Every checkpoint an operator set aside, for any replica, up through `window_end`
    /// (`CCA-050`). Empty in packs exported before any quarantine.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub quarantined_checkpoints: Vec<QuarantinedCheckpoint>,
}

/// A node-signed checkpoint an operator set aside because the receipts it claims never arrived
/// or never verified (`CCA-050`).
///
/// The ledger keeps it as evidence: the node signed a claim about receipts
/// `chain_len_at_quarantine + 1..=tree_size` that the ledger could not check. It no longer
/// pins the chain, so the receipts the node sends after it are judged on the hash chain alone,
/// and it is never countersigned. The ledger signs a [`LedgerQuarantinePayload`] naming the
/// checkpoint, the operator and the instant, so the action is attributable and a holder of the
/// record cannot move it to another checkpoint, another operator or another time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QuarantinedCheckpoint {
    /// The checkpoint as the ledger stored it, still
    /// [`CheckpointStatus::PendingReceiptVerification`].
    pub checkpoint: CountersignedCheckpoint,
    /// Receipts the ledger held for the replica when the checkpoint was set aside.
    pub chain_len_at_quarantine: u64,
    /// The operator who set it aside, as the caller authenticated them. The ledger records the
    /// identity it is given; authenticating the operator is the caller's duty.
    pub operator: SpiffeId,
    /// When the operator set it aside. Never earlier than the checkpoint's `received_at`.
    pub quarantined_at: UnixMillis,
    /// DSSE envelope of type [`LEDGER_QUARANTINE_PAYLOAD_TYPE`], signed by
    /// `RootKeyClass::LedgerCheckpoint` over a canonical [`LedgerQuarantinePayload`].
    pub ledger_statement: Envelope,
}

impl QuarantinedCheckpoint {
    /// Returns the [`NodeInstanceId`] of the replica whose checkpoint was set aside.
    #[must_use]
    pub fn instance_id(&self) -> NodeInstanceId {
        self.checkpoint.payload.instance_id()
    }

    /// Verifies the ledger's statement that this checkpoint was set aside, against `roots`.
    ///
    /// The statement is accepted only when its signed [`LedgerQuarantinePayload`] names this
    /// exact node checkpoint and node signature, this replica and `checkpoint_seq`, and agrees
    /// with the record's `chain_len_at_quarantine`, `operator`, `quarantined_at` and the
    /// checkpoint's `received_at`; when `quarantined_at` is no earlier than `received_at`; and
    /// when the ledger root that verified was in force at the *signed* `quarantined_at`. The
    /// unsigned fields of the record therefore cannot be rewritten by whoever holds it.
    ///
    /// # Errors
    /// Returns [`LedgerError::InvalidQuarantineStatement`] when the statement does not bind this
    /// record, and the signature or canonical-form errors of [`CountersignedCheckpoint`] for the
    /// envelope itself.
    pub fn verify_statement(&self, roots: &TrustRoots) -> Result<(), LedgerError> {
        if self.ledger_statement.payload_type != LEDGER_QUARANTINE_PAYLOAD_TYPE {
            return Err(LedgerError::WrongPayloadType);
        }
        let resolve_root = |id: &KeyId| {
            roots
                .roots()
                .iter()
                .filter(|r| r.class == RootKeyClass::LedgerCheckpoint)
                .find(|r| r.key.key_id() == *id)
                .map(|r| r.key.clone())
        };
        let verified = dsse::verify(
            &self.ledger_statement,
            &resolve_root,
            MAX_AUDIT_ENVELOPE_BYTES,
        )
        .map_err(|e| LedgerError::InvalidQuarantineStatement(e.to_string()))?;
        let body: LedgerQuarantinePayload = parse_as(verified.payload(), &JSON_LIMITS)
            .map_err(|_| LedgerError::NonCanonicalPayload)?;
        let body_canonical =
            canonical_bytes_of(&body).map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        if body_canonical != verified.payload() {
            return Err(LedgerError::NonCanonicalPayload);
        }
        if body.schema != LEDGER_QUARANTINE_SCHEMA {
            return Err(LedgerError::InvalidSchema);
        }
        let checkpoint = &self.checkpoint;
        let canonical = canonical_bytes_of(&checkpoint.payload)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        if body.node_payload_digest != sha256(&canonical) {
            return Err(quarantine_mismatch(
                "statement names a different checkpoint payload",
            ));
        }
        let node_signature = single_node_signature(&checkpoint.node_envelope)?;
        if body.node_key_id != node_signature.keyid
            || body.node_signature_digest != sha256(&node_signature.sig)
        {
            return Err(quarantine_mismatch(
                "statement names a different node signature",
            ));
        }
        if body.node_id != checkpoint.payload.node_id
            || body.pod_uid != checkpoint.payload.pod_uid
            || body.checkpoint_seq != checkpoint.payload.checkpoint_seq
            || body.tree_size != checkpoint.payload.tree_size
        {
            return Err(quarantine_mismatch(
                "statement names a different replica or checkpoint",
            ));
        }
        if body.received_at != checkpoint.received_at {
            return Err(quarantine_mismatch(
                "received_at differs from the signed received_at",
            ));
        }
        if body.chain_len_at_quarantine != self.chain_len_at_quarantine {
            return Err(quarantine_mismatch(
                "chain_len_at_quarantine differs from the signed value",
            ));
        }
        if body.operator != self.operator {
            return Err(quarantine_mismatch(
                "operator differs from the signed operator",
            ));
        }
        if body.quarantined_at != self.quarantined_at {
            return Err(quarantine_mismatch(
                "quarantined_at differs from the signed quarantined_at",
            ));
        }
        if body.quarantined_at < body.received_at {
            return Err(quarantine_mismatch("quarantined_at precedes received_at"));
        }
        if !verified.is_signed_by(&body.ledger_key_id) {
            return Err(quarantine_mismatch(
                "statement was not made by the ledger key it names",
            ));
        }
        let root_in_force = roots
            .roots_for(RootKeyClass::LedgerCheckpoint, body.quarantined_at)
            .any(|r| r.key.key_id() == body.ledger_key_id);
        if !root_in_force {
            return Err(quarantine_mismatch(
                "ledger root was not in force when the ledger signed",
            ));
        }
        Ok(())
    }
}

fn quarantine_mismatch(what: &str) -> LedgerError {
    LedgerError::InvalidQuarantineStatement(what.to_owned())
}

/// What the Audit Ledger attests when an operator sets a checkpoint aside (`CCA-050`).
///
/// Everything the action rests on is inside the signed body: which node checkpoint under which
/// node signature, for which replica and sequence number, how many receipts the ledger held,
/// who ordered it and when. [`QuarantinedCheckpoint::verify_statement`] reads those facts from
/// this body only and compares them with the record around it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LedgerQuarantinePayload {
    /// Always [`LEDGER_QUARANTINE_SCHEMA`].
    pub schema: String,
    /// The Audit Ledger that signed.
    pub ledger_id: SpiffeId,
    /// Identifier of the [`RootKeyClass::LedgerCheckpoint`] key that signed this statement.
    pub ledger_key_id: KeyId,
    /// Workload SPIFFE ID of the node whose checkpoint was set aside.
    pub node_id: SpiffeId,
    /// Attested pod instance UID of that replica, when bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pod_uid: Option<PodUid>,
    /// The node's sequence number of the checkpoint.
    pub checkpoint_seq: u64,
    /// The `tree_size` the checkpoint claimed.
    pub tree_size: u64,
    /// SHA-256 of the canonical [`CheckpointPayload`] bytes the node signed.
    pub node_payload_digest: Sha256Digest,
    /// Identifier of the node audit key whose signature the ledger verified at arrival.
    pub node_key_id: KeyId,
    /// SHA-256 of the node's signature bytes, so the statement names one node envelope.
    pub node_signature_digest: Sha256Digest,
    /// When the ledger received the checkpoint.
    pub received_at: UnixMillis,
    /// Receipts the ledger held for the replica when the checkpoint was set aside.
    pub chain_len_at_quarantine: u64,
    /// The operator who ordered it, as the caller authenticated them.
    pub operator: SpiffeId,
    /// When the operator ordered it. Never earlier than `received_at`.
    pub quarantined_at: UnixMillis,
}

/// Bounds on what the ledger holds for one `(node_id, pod_uid)` replica (`CCA-050`).
///
/// A node's own signatures admit its receipts and checkpoints, so without a bound one replica
/// could grow the ledger without end, and a checkpoint that claims receipts the ledger has not
/// seen could run arbitrarily far ahead of the chain and block every smaller checkpoint after it.
/// Each limit is compared before anything is stored; a refused record leaves the chain as it was.
///
/// The two capacities are counts of records, not bytes: a stored receipt is about a kilobyte of
/// payload and a checkpoint less, so the defaults bound one replica at about sixteen gigabytes
/// of receipts. They are the end of a replica's life, not a working limit. At capacity the
/// replica refuses every further receipt ([`LedgerError::ReceiptCapacityExhausted`]) or
/// checkpoint ([`LedgerError::CheckpointCapacityExhausted`]) for good: nothing stored is evicted,
/// the chain stays verifiable and exportable, and the node continues under a new
/// `(node_id, pod_uid)` replica, which is what a new pod is. Setting a checkpoint aside with
/// [`AuditLedger::quarantine_checkpoints`] frees the chain, never capacity: the record is kept
/// as evidence and still counts. A deployment whose replicas live longer than the defaults allow,
/// or whose receipts are larger, sizes its own limits with [`Self::new`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReplicaLimits {
    max_receipts: usize,
    max_checkpoints: usize,
    max_pending_checkpoints: usize,
    max_pending_distance: u64,
}

impl ReplicaLimits {
    /// The limits [`AuditLedger::new`] applies.
    ///
    /// - 16,777,216 receipts and 1,048,576 checkpoints per replica: at one checkpoint per
    ///   [`CHECKPOINT_INTERVAL`] that is 121 days of checkpoints, longer than any pod lives.
    /// - Three checkpoints awaiting receipts: one per interval inside [`CHECKPOINT_LAG_ALERT`];
    ///   more means the receipts are further behind their checkpoints than the lag alert allows.
    /// - A checkpoint may claim at most 65,536 receipts the ledger has not stored: receipts and
    ///   checkpoints leave a node in order, so a legitimate checkpoint runs ahead only by what is
    ///   in flight or spooled.
    pub const DEFAULT: Self = Self {
        max_receipts: 1 << 24,
        max_checkpoints: 1 << 20,
        max_pending_checkpoints: 3,
        max_pending_distance: 1 << 16,
    };

    /// Builds limits for a deployment with other sizes.
    ///
    /// # Errors
    /// Returns [`LedgerError::InvalidReplicaLimits`] if `max_receipts` or `max_checkpoints` is
    /// zero, which would refuse every record. `max_pending_checkpoints` may be zero: the ledger
    /// then refuses every checkpoint until the receipts it covers have arrived.
    pub const fn new(
        max_receipts: usize,
        max_checkpoints: usize,
        max_pending_checkpoints: usize,
        max_pending_distance: u64,
    ) -> Result<Self, LedgerError> {
        if max_receipts == 0 || max_checkpoints == 0 {
            return Err(LedgerError::InvalidReplicaLimits);
        }
        Ok(Self {
            max_receipts,
            max_checkpoints,
            max_pending_checkpoints,
            max_pending_distance,
        })
    }

    /// Receipts the ledger stores for one replica before it refuses more.
    #[must_use]
    pub const fn max_receipts(&self) -> usize {
        self.max_receipts
    }

    /// Checkpoints, stored and quarantined together, the ledger holds for one replica.
    #[must_use]
    pub const fn max_checkpoints(&self) -> usize {
        self.max_checkpoints
    }

    /// Checkpoints that may await receipts the ledger has not stored, at one time.
    #[must_use]
    pub const fn max_pending_checkpoints(&self) -> usize {
        self.max_pending_checkpoints
    }

    /// Receipts a checkpoint's `tree_size` may exceed the stored chain by.
    #[must_use]
    pub const fn max_pending_distance(&self) -> u64 {
        self.max_pending_distance
    }
}

impl Default for ReplicaLimits {
    fn default() -> Self {
        Self::DEFAULT
    }
}

const _: () = assert!(ReplicaLimits::DEFAULT.max_receipts > 0);
const _: () = assert!(ReplicaLimits::DEFAULT.max_checkpoints > 0);
const _: () = assert!(
    ReplicaLimits::DEFAULT.max_pending_checkpoints as u128
        == CHECKPOINT_LAG_ALERT.as_millis() / CHECKPOINT_INTERVAL.as_millis()
);

/// Why the ledger refused to set a named checkpoint aside (`CCA-050`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuarantineRefusal {
    /// No stored checkpoint of the replica carries this sequence number.
    NotStored,
    /// The checkpoint was set aside already.
    AlreadySetAside,
    /// The checkpoint is verified or countersigned; only a checkpoint awaiting receipts can be
    /// set aside.
    Verified,
    /// The ledger holds every receipt the checkpoint claims, so it can be verified: run
    /// [`AuditLedger::countersign_pending_checkpoints`] instead of setting it aside.
    ReceiptsHeld,
    /// The order's `quarantined_at` precedes the checkpoint's `received_at`.
    PrecedesReceipt,
}

impl fmt::Display for QuarantineRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NotStored => "no stored checkpoint carries that sequence number",
            Self::AlreadySetAside => "it was set aside already",
            Self::Verified => {
                "it is verified, and only a checkpoint awaiting receipts is set aside"
            }
            Self::ReceiptsHeld => {
                "the ledger holds every receipt it claims, so it is verified rather than set aside"
            }
            Self::PrecedesReceipt => "the order precedes the checkpoint's arrival",
        })
    }
}

/// Errors returned by [`AuditLedger`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// Unknown or unenrolled node SPIFFE ID / replica (`OBS-074`, `OBS-087`).
    #[error("node `{0}` has no enrolled audit key in the Audit Ledger")]
    UnenrolledNode(SpiffeId),
    /// Multiple pod replicas share `SpiffeId`, so the caller must pass an explicit [`NodeInstanceId`].
    #[error(
        "multiple pod replicas are enrolled for `{0}`; specify NodeInstanceId (SpiffeId + PodUid)"
    )]
    AmbiguousNodeInstance(SpiffeId),
    /// Node certificate chain failed verification against `TrustRoots`.
    #[error("node certificate chain failed verification: {0}")]
    InvalidNodeChain(#[from] CertificateError),
    /// Certified key has the wrong `WorkingKeyClass` or non-Ed25519 algorithm.
    #[error("node audit key must be WorkingKeyClass::NodeAudit with Ed25519")]
    WrongKeyAlgorithm,
    /// An audit key rotation reused an enrolled key or failed to advance the issuer timestamp.
    #[error("audit key rotation must use a new key with a later certificate issuance")]
    InvalidKeyRotation,
    /// DSSE payload type does not match `RECEIPT` or `CHECKPOINT`.
    #[error("unexpected DSSE payload type")]
    WrongPayloadType,
    /// Envelope does not carry a single valid signature from the replica's enrolled audit key (`OBS-068`, `OBS-087`).
    #[error("signature verification failed: {0}")]
    InvalidSignature(String),
    /// Ledger checkpoint countersignature failed verification or `AccessDenied` in `KeyManager`.
    #[error("ledger checkpoint countersignature failed: {0}")]
    InvalidCountersignature(String),
    /// Key manager refused access (`AccessDenied` or `Failed`, distinct from transient `Unavailable`).
    #[error("key manager error while countersigning checkpoint: {0}")]
    KeyManager(KeyManagerError),
    /// Payload JSON is malformed or not byte-for-byte RFC 8785 canonical JSON.
    #[error("payload is not valid RFC 8785 canonical JSON")]
    NonCanonicalPayload,
    /// Canonical JSON encoding failed.
    #[error("canonical JSON encoding failed: {0}")]
    CanonicalEncoding(String),
    /// Unknown `schema` field in receipt or checkpoint.
    #[error("unknown receipt or checkpoint schema version")]
    InvalidSchema,
    /// A cooperative receipt omitted the required lower-assurance label (`THR-068`, `OBS-044`).
    #[error("receipt at {instance} seq {seq} in {} mode must set lower_assurance", .mode.as_str())]
    MissingLowerAssurance {
        /// Workload and optional pod named by the receipt.
        instance: NodeInstanceId,
        /// Cooperative mode declared by the receipt.
        mode: EnforcementMode,
        /// Sequence number of the rejected receipt.
        seq: u64,
    },
    /// `receipt_hash` does not match `SHA-256(JCS(body))` (`OBS-039`).
    #[error("receipt_hash does not match canonical ReceiptBody digest at `{node_id}` seq {seq}")]
    ReceiptHashMismatch {
        /// Node identity.
        node_id: SpiffeId,
        /// Offending sequence number.
        seq: u64,
    },
    /// Receipt sequence number is out of order or leaves an unexplained hole (`OBS-037`, `OBS-074`).
    #[error("receipt sequence gap or replay: expected {expected}, got {got}")]
    InvalidSequence {
        /// Next contiguous sequence number expected.
        expected: u64,
        /// Sequence number received.
        got: u64,
    },
    /// `prev_receipt_hash` does not match the preceding receipt (`OBS-038`, `OBS-074`).
    #[error("broken prev_receipt_hash link at `{node_id}` seq {seq}")]
    BrokenHashChain {
        /// Node identity.
        node_id: SpiffeId,
        /// Sequence number whose `prev_receipt_hash` failed.
        seq: u64,
    },
    /// Replica has an open unflushed gap (`OBS-065`) that must be resolved via `recover_spool_gap` before appending further live receipts.
    #[error("node `{0}` has an open chain gap awaiting spool recovery")]
    OpenGapBlocksLiveAppend(SpiffeId),
    /// No open chain gap exists for the replica.
    #[error("node `{0}` has no open chain gap to recover")]
    NoOpenGap(SpiffeId),
    /// Checkpoint sequence number is not strictly contiguous.
    #[error("invalid checkpoint_seq: expected {expected}, got {got}")]
    InvalidCheckpointSequence {
        /// Expected next `checkpoint_seq`.
        expected: u64,
        /// Received `checkpoint_seq`.
        got: u64,
    },
    /// Checkpoint `merkle_root` or `last_receipt_link_hash` disagrees with the replica's verified chain (`OBS-073`, `OBS-067`).
    #[error("checkpoint root mismatch for `{node_id}` at tree_size {tree_size}")]
    CheckpointRootMismatch {
        /// Node identity.
        node_id: SpiffeId,
        /// Tree size claimed by the checkpoint.
        tree_size: u64,
    },
    /// Split-view / equivocation detected: two checkpoints disagree on the same prefix or fail RFC 6962 consistency.
    #[error("split-view equivocation detected for `{node_id}` at tree_size {tree_size}")]
    SplitViewDetected {
        /// Equivocating node identity.
        node_id: SpiffeId,
        /// Tree size where equivocation was caught.
        tree_size: u64,
    },
    /// Replica stream is closed after clean flush and refuses further live appends or checkpoints (`OBS-064`).
    #[error("node `{0}` stream is closed after flush")]
    StreamClosed(SpiffeId),
    /// The replica holds as many receipts as the ledger keeps for one replica (`CCA-050`).
    #[error(
        "replica `{node_id}` holds {capacity} receipts, the most the ledger keeps for one replica"
    )]
    ReceiptCapacityExhausted {
        /// Node identity.
        node_id: SpiffeId,
        /// The limit that was reached.
        capacity: usize,
    },
    /// The replica holds as many checkpoints, stored and quarantined, as the ledger keeps for one
    /// replica (`CCA-050`).
    #[error(
        "replica `{node_id}` holds {capacity} checkpoints, the most the ledger keeps for one replica"
    )]
    CheckpointCapacityExhausted {
        /// Node identity.
        node_id: SpiffeId,
        /// The limit that was reached.
        capacity: usize,
    },
    /// A checkpoint claims more receipts beyond the stored chain than the ledger holds unverified
    /// (`CCA-050`). The node resends it once those receipts have arrived.
    #[error(
        "checkpoint for `{node_id}` claims tree_size {tree_size} while the ledger holds {chain_len} receipts; at most {max_ahead} may be outstanding"
    )]
    CheckpointTooFarAhead {
        /// Node identity.
        node_id: SpiffeId,
        /// Tree size claimed by the checkpoint.
        tree_size: u64,
        /// Receipts the ledger holds for the replica.
        chain_len: u64,
        /// The most a checkpoint may run ahead of them.
        max_ahead: u64,
    },
    /// The replica already has as many checkpoints awaiting receipts as the ledger holds at one
    /// time (`CCA-050`). The node resends it once those receipts have arrived.
    #[error(
        "replica `{node_id}` has {pending} checkpoints awaiting receipts, the most the ledger holds unverified"
    )]
    TooManyPendingCheckpoints {
        /// Node identity.
        node_id: SpiffeId,
        /// Checkpoints awaiting receipts.
        pending: usize,
    },
    /// [`ReplicaLimits::new`] was given a zero receipt or checkpoint capacity.
    #[error("replica limits must keep at least one receipt and one checkpoint")]
    InvalidReplicaLimits,
    /// An operator named a checkpoint the ledger will not set aside (`CCA-050`). Nothing was
    /// changed by the order that carried it.
    #[error("checkpoint {checkpoint_seq} of `{node_id}` cannot be set aside: {reason}")]
    CheckpointNotQuarantinable {
        /// Node identity.
        node_id: SpiffeId,
        /// The node's sequence number of the checkpoint named.
        checkpoint_seq: u64,
        /// Why the ledger refused.
        reason: QuarantineRefusal,
    },
    /// An order to set checkpoints aside named none (`CCA-050`).
    #[error("an order to set checkpoints aside must name at least one checkpoint")]
    EmptyQuarantineOrder,
    /// The ledger's signed statement that a checkpoint was set aside does not bind the record it
    /// sits in (`CCA-050`).
    #[error("invalid quarantine statement: {0}")]
    InvalidQuarantineStatement(String),
    /// Underlying RFC 6962 Merkle proof error.
    #[error(transparent)]
    Merkle(#[from] MerkleError),
}

#[derive(Debug, Clone)]
struct EnrolledKeyEntry {
    chain: NodeChain,
    activated_at: UnixMillis,
    retired_at: Option<UnixMillis>,
}

impl EnrolledKeyEntry {
    fn is_valid_at(&self, at: UnixMillis) -> bool {
        at.0 >= self.activated_at.0 && self.retired_at.is_none_or(|r| at.0 < r.0)
    }
}

#[derive(Debug, Clone)]
struct VerifiedStoredReceipt {
    writer: tatarus_wal::Writer,
    signer_key_id: KeyId,
    payload: ReceiptEnvelopePayload,
    canonical_payload_bytes: Vec<u8>,
    link_hash: Sha256Digest,
}

/// Projects a verified stored receipt to the sealed integrity entry.
///
/// Sequences are 1-based. [`SignedReceipt::sign`] and append both reject
/// `seq == 0`, and this path must too: a hand-built payload signed by the
/// enrolled key is otherwise accepted. The zero check comes first.
/// `(seq == 1) != prev_receipt_hash.is_none()` holds for `seq == 0` only
/// when `prev` is absent, so a zero sequence that carries a previous hash
/// would pass it and become a [`VerifiedEntry`]. A non-zero sequence whose
/// `prev_receipt_hash` presence disagrees with `seq == 1` is a broken link.
fn verified_entry_of(receipt: &VerifiedStoredReceipt) -> Result<VerifiedEntry, LedgerError> {
    let body = &receipt.payload.body;
    if body.seq == 0 {
        return Err(LedgerError::InvalidSequence {
            expected: 1,
            got: 0,
        });
    }
    if (body.seq == 1) != receipt.payload.prev_receipt_hash.is_none() {
        return Err(LedgerError::BrokenHashChain {
            node_id: body.node_id.clone(),
            seq: body.seq,
        });
    }
    Ok(VerifiedEntry::from_verified_parts(
        body.node_id.clone(),
        body.pod_uid.clone(),
        body.seq,
        body.timestamp.0,
        *receipt.link_hash.as_bytes(),
        receipt
            .payload
            .prev_receipt_hash
            .map(|hash| *hash.as_bytes()),
    ))
}

#[derive(Debug, Clone)]
struct NodeLedgerState {
    enrolled_at: UnixMillis,
    active_key_id: KeyId,
    active_issued_at: UnixMillis,
    /// Preserves both the active `NodeChain` and every historical rotated `NodeChain` for this
    /// exact `(node_id, pod_uid)` instance together with its active/retired window so retired keys
    /// cannot backdate live or post-rotation spooled records (`AG-AUD-016`).
    chains_by_kid: BTreeMap<KeyId, EnrolledKeyEntry>,
    stream_state: NodeStreamState,
    receipts: Vec<VerifiedStoredReceipt>,
    merkle: MerkleTree,
    checkpoints: Vec<CountersignedCheckpoint>,
    quarantined_checkpoints: Vec<QuarantinedCheckpoint>,
    gaps: Vec<ChainGap>,
}

impl NodeLedgerState {
    /// Checkpoints the replica has presented, stored and quarantined together: the node's next
    /// `checkpoint_seq` is one past this.
    fn checkpoints_presented(&self) -> usize {
        self.checkpoints
            .len()
            .saturating_add(self.quarantined_checkpoints.len())
    }

    /// Checkpoints that await receipts the ledger has not stored: the pending ones whose
    /// `tree_size` runs ahead of the chain. A pending checkpoint whose receipts have all arrived
    /// waits for nothing but the next [`AuditLedger::countersign_pending_checkpoints`], so it
    /// neither counts against [`ReplicaLimits::max_pending_checkpoints`] nor can be set aside.
    fn checkpoints_awaiting_receipts(&self) -> usize {
        let chain_len = self.chain_len();
        self.checkpoints
            .iter()
            .filter(|cp| awaits_receipts(cp, chain_len))
            .count()
    }

    fn chain_len(&self) -> u64 {
        u64::try_from(self.receipts.len()).unwrap_or(u64::MAX)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyUsageMode {
    /// Live receipt or checkpoint arrival: must be signed by this replica's currently active key
    /// and valid at `as_of`.
    LiveActiveOnly,
    /// Spool recovery or historical verification: may be signed by either the active key or a
    /// previously enrolled historical key of this exact `(node_id, pod_uid)` replica, verified at
    /// the record's signed timestamp (bounded by `<= as_of`).
    AllowHistoricalRotation,
    /// Historical receipt-stream replay (`tatarusctl reconcile-wal`): accepts active or rotated
    /// historical keys of this `(node_id, pod_uid)` replica at `body.timestamp.min(now)` while
    /// permitting up to [`MAX_RECEIPT_CLOCK_SKEW`] ahead of `now`.
    HistoricalStream { now: UnixMillis },
}

/// Stateful, fail-closed Audit Ledger (`RMP-036`, `OBS-037..040`, `OBS-064..075`, `OBS-084..087`).
#[derive(Debug, Clone)]
pub struct AuditLedger {
    ledger_identity: SpiffeId,
    nodes: BTreeMap<NodeInstanceId, NodeLedgerState>,
    limits: ReplicaLimits,
}

impl AuditLedger {
    /// Creates an empty [`AuditLedger`] running under `ledger_identity` (used as the caller for
    /// [`RootKeyClass::LedgerCheckpoint`] in [`KeyManager`]), holding each replica to
    /// [`ReplicaLimits::DEFAULT`].
    #[must_use]
    pub fn new(ledger_identity: SpiffeId) -> Self {
        Self::with_limits(ledger_identity, ReplicaLimits::DEFAULT)
    }

    /// Creates an empty [`AuditLedger`] that holds each replica to `limits` (`CCA-050`).
    #[must_use]
    pub fn with_limits(ledger_identity: SpiffeId, limits: ReplicaLimits) -> Self {
        Self {
            ledger_identity,
            nodes: BTreeMap::new(),
            limits,
        }
    }

    /// The bounds this ledger holds each replica to.
    #[must_use]
    pub const fn limits(&self) -> ReplicaLimits {
        self.limits
    }

    /// Registers an initial [`NodeChain`] for a `(SpiffeId, Option<PodUid>)` replica, or rotates
    /// the active Ed25519 audit key for that exact replica while preserving all historical
    /// verification keys, receipts, checkpoints, Merkle leaves, and gap records.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `chain` fails [`verify_node_chain`] against `roots` at `as_of`
    /// or is not an Ed25519 `NodeAudit` key. An exact retry of the active chain is idempotent.
    /// A rotation must present a new key with a strictly later issuer-certified issue time.
    pub fn register_node_chain(
        &mut self,
        chain: NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<CertifiedKey, LedgerError> {
        let (certified, _undo) = self.register_node_chain_undoable(chain, roots, as_of)?;
        Ok(certified)
    }

    /// Like [`Self::register_node_chain`], returning an O(1) rollback token so callers can undo
    /// uncommitted registrations without cloning the entire ledger.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `chain` fails verification or rotation checks.
    pub fn register_node_chain_undoable(
        &mut self,
        chain: NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<(CertifiedKey, NodeRegistrationUndo), LedgerError> {
        let certified = verify_node_chain(&chain, roots, as_of)?;
        if certified.class() != WorkingKeyClass::NodeAudit
            || certified.public_key().algorithm() != SignatureAlgorithm::Ed25519
        {
            return Err(LedgerError::WrongKeyAlgorithm);
        }
        let instance = NodeInstanceId {
            node_id: certified.subject().clone(),
            pod_uid: certified.pod_uid().cloned(),
        };
        let kid = certified.key_id();

        let undo = match self.nodes.get_mut(&instance) {
            Some(existing) => {
                if let Some(previous) = existing.chains_by_kid.get(&kid) {
                    if kid == existing.active_key_id && previous.chain == chain {
                        return Ok((certified, NodeRegistrationUndo::NoChange));
                    }
                    return Err(LedgerError::InvalidKeyRotation);
                }
                if certified.issued_at() <= existing.active_issued_at {
                    return Err(LedgerError::InvalidKeyRotation);
                }
                let prev_active_key_id = existing.active_key_id.clone();
                let prev_active_issued_at = existing.active_issued_at;
                let prev_stream_state = existing.stream_state;
                let rotation_at = certified.issued_at();
                let activated_at = rotation_at.max(certified.not_before());
                let prev_retired_at = existing
                    .chains_by_kid
                    .get_mut(&existing.active_key_id)
                    .map(|prev_entry| {
                        let old = prev_entry.retired_at;
                        prev_entry.retired_at = Some(rotation_at);
                        old
                    })
                    .unwrap_or(None);
                existing.active_issued_at = rotation_at;
                existing.active_key_id = kid.clone();
                existing.chains_by_kid.insert(
                    kid.clone(),
                    EnrolledKeyEntry {
                        chain,
                        activated_at,
                        retired_at: None,
                    },
                );
                if existing.stream_state == NodeStreamState::FlushedClosed {
                    existing.stream_state = NodeStreamState::Connected;
                }
                NodeRegistrationUndo::Rotated {
                    instance,
                    prev_active_key_id,
                    prev_active_issued_at,
                    prev_retired_at,
                    prev_stream_state,
                    inserted_key_id: kid,
                }
            }
            None => {
                let mut chains_by_kid = BTreeMap::new();
                chains_by_kid.insert(
                    kid.clone(),
                    EnrolledKeyEntry {
                        chain,
                        activated_at: certified.not_before().min(certified.issued_at()),
                        retired_at: None,
                    },
                );
                self.nodes.insert(
                    instance.clone(),
                    NodeLedgerState {
                        enrolled_at: as_of,
                        active_key_id: kid,
                        active_issued_at: certified.issued_at(),
                        chains_by_kid,
                        stream_state: NodeStreamState::Connected,
                        receipts: Vec::new(),
                        merkle: MerkleTree::new(),
                        checkpoints: Vec::new(),
                        quarantined_checkpoints: Vec::new(),
                        gaps: Vec::new(),
                    },
                );
                NodeRegistrationUndo::Inserted(instance)
            }
        };
        Ok((certified, undo))
    }

    /// Reverts a single [`Self::register_node_chain_undoable`] mutation in reverse order.
    pub fn rollback_node_registration(&mut self, undo: NodeRegistrationUndo) {
        match undo {
            NodeRegistrationUndo::NoChange => {}
            NodeRegistrationUndo::Inserted(instance) => {
                self.nodes.remove(&instance);
            }
            NodeRegistrationUndo::Rotated {
                instance,
                prev_active_key_id,
                prev_active_issued_at,
                prev_retired_at,
                prev_stream_state,
                inserted_key_id,
            } => {
                if let Some(existing) = self.nodes.get_mut(&instance) {
                    existing.chains_by_kid.remove(&inserted_key_id);
                    if let Some(prev_entry) = existing.chains_by_kid.get_mut(&prev_active_key_id) {
                        prev_entry.retired_at = prev_retired_at;
                    }
                    existing.active_key_id = prev_active_key_id;
                    existing.active_issued_at = prev_active_issued_at;
                    existing.stream_state = prev_stream_state;
                }
            }
        }
    }

    /// Registers a [`NodeChain`] from a recorded receipt stream during offline/historical
    /// reconciliation at `now`, verifying the chain against `roots` at its signed issuance
    /// instant (bounded by `now + MAX_RECEIPT_CLOCK_SKEW`) so rotated historical certificates
    /// remain verifiable after their live working window ends.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if the certificate payload is non-canonical, issued beyond
    /// `now + MAX_RECEIPT_CLOCK_SKEW`, fails [`verify_node_chain`] at its issuance time, or
    /// violates [`Self::register_node_chain`] rotation rules.
    pub fn register_historical_node_chain(
        &mut self,
        chain: NodeChain,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<CertifiedKey, LedgerError> {
        let cert_doc: tatarus_trust::KeyCertificate =
            parse_as(&chain.node_certificate.payload, &JSON_LIMITS)
                .map_err(|_| LedgerError::NonCanonicalPayload)?;
        let skew_ceiling = now.plus(MAX_RECEIPT_CLOCK_SKEW);
        if cert_doc.issued_at > skew_ceiling {
            return Err(LedgerError::InvalidNodeChain(
                CertificateError::IssuedInFuture,
            ));
        }
        if cert_doc.not_before > skew_ceiling {
            return Err(LedgerError::InvalidNodeChain(CertificateError::NotYetValid));
        }
        let check_at = cert_doc.issued_at.max(cert_doc.not_before);
        self.register_node_chain(chain, roots, check_at)
    }

    fn resolve_single_instance(&self, node_id: &SpiffeId) -> Result<NodeInstanceId, LedgerError> {
        let mut iter = self.nodes.keys().filter(|k| &k.node_id == node_id);
        let Some(first) = iter.next() else {
            return Err(LedgerError::UnenrolledNode(node_id.clone()));
        };
        if iter.next().is_some() {
            return Err(LedgerError::AmbiguousNodeInstance(node_id.clone()));
        }
        Ok(first.clone())
    }

    /// Verifies and appends one [`SignedReceipt`] to its `(node_id, pod_uid)` replica's chain
    /// (`OBS-037..039`, `OBS-068`, `OBS-074`, `OBS-087`).
    ///
    /// Runs in $O(1)$ amortized time on ordinary receipt appends (single leaf hash + push, zero
    /// leaf-vector clones); computes a full Merkle root only when a pre-existing checkpoint at
    /// `tree_size == body.seq` requires immediate root verification, rolling back the leaf if it
    /// disagrees.
    ///
    /// # Errors
    /// Returns [`LedgerError`] and mutates nothing if the replica is unenrolled, has an open gap,
    /// uses another replica's or node's key, breaks `seq` or `prev_receipt_hash`, or fails
    /// canonical/hash checks.
    pub fn append_receipt(
        &mut self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<(u64, Sha256Digest), LedgerError> {
        self.append_receipt_with_mode(signed, roots, as_of, KeyUsageMode::LiveActiveOnly)
    }

    /// Verifies and appends one [`SignedReceipt`] from a historical receipt stream at `now`,
    /// accepting active or previously rotated keys enrolled for that `(node_id, pod_uid)` replica.
    /// A receipt may lead `now` by up to [`MAX_RECEIPT_CLOCK_SKEW`]. Verify the chain at
    /// the earlier of its signed timestamp and `now`, and check the key window at signing.
    ///
    /// # Errors
    /// Returns [`LedgerError`] on unenrolled replica, future timestamp beyond skew, key window
    /// violation, sequence or hash-chain mismatch, or checkpoint root disagreement.
    pub fn append_historical_receipt(
        &mut self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<(u64, Sha256Digest), LedgerError> {
        self.append_receipt_with_mode(signed, roots, now, KeyUsageMode::HistoricalStream { now })
    }

    fn append_receipt_with_mode(
        &mut self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        as_of: UnixMillis,
        mode: KeyUsageMode,
    ) -> Result<(u64, Sha256Digest), LedgerError> {
        let parsed = self.verify_receipt_against_enrolled_instance(signed, roots, as_of, mode)?;
        let instance = parsed.payload.body.instance_id();
        let node_id = instance.node_id.clone();
        let limits = self.limits;

        let state = self
            .nodes
            .get_mut(&instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;

        if state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open))
        {
            return Err(LedgerError::OpenGapBlocksLiveAppend(node_id));
        }
        if state.receipts.len() >= limits.max_receipts {
            return Err(LedgerError::ReceiptCapacityExhausted {
                node_id,
                capacity: limits.max_receipts,
            });
        }

        let expected_seq = state.chain_len().saturating_add(1);
        if parsed.payload.body.seq != expected_seq {
            return Err(LedgerError::InvalidSequence {
                expected: expected_seq,
                got: parsed.payload.body.seq,
            });
        }

        let expected_prev = state.receipts.last().map(|r| r.link_hash);
        if parsed.payload.prev_receipt_hash != expected_prev {
            return Err(LedgerError::BrokenHashChain {
                node_id,
                seq: expected_seq,
            });
        }

        if matches!(mode, KeyUsageMode::HistoricalStream { .. })
            && let Some(last) = state.receipts.last()
        {
            check_no_key_reversion(
                &state.chains_by_kid,
                &last.signer_key_id,
                &parsed.signer_key_id,
            )?;
        }

        // Checkpoints have nondecreasing sizes. Equal sizes commit to the same
        // root and link hash, so a delayed receipt needs only one matching record.
        let checkpoint = state.checkpoints.last().and_then(|last| {
            if last.payload.tree_size < expected_seq {
                return None;
            }
            let index = state
                .checkpoints
                .binary_search_by_key(&expected_seq, |cp| cp.payload.tree_size)
                .ok()?;
            state.checkpoints.get(index).map(|cp| &cp.payload)
        });
        state.merkle.push_leaf(&parsed.canonical_payload_bytes);
        if let Some(cp) = checkpoint
            && (cp.merkle_root != state.merkle.root()
                || cp.last_receipt_link_hash != Some(parsed.link_hash))
        {
            state.merkle.pop_leaf();
            return Err(LedgerError::CheckpointRootMismatch {
                node_id,
                tree_size: expected_seq,
            });
        }

        let link_hash = parsed.link_hash;
        state.receipts.push(parsed);
        state.stream_state = NodeStreamState::Connected;
        Ok((expected_seq, link_hash))
    }

    /// Verifies one signed receipt against its replica's enrolled audit key
    /// and projects it to a sealed [`VerifiedEntry`] for offline integrity
    /// verification ([`crate::integrity`]).
    ///
    /// This is the only public construction path for a [`VerifiedEntry`]
    /// from a receipt that has not been appended: the DSSE signature is
    /// checked against the enrolled key (historical rotation allowed, as
    /// for spool recovery), the payload must be byte-for-byte canonical,
    /// and `receipt_hash` is recomputed from the body and must match, so
    /// an altered receipt carrying its stale stored hash is refused, as is
    /// a chain rewritten under an unenrolled key. Sequence contiguity and
    /// `prev_receipt_hash` linkage across a range are
    /// [`crate::integrity::verify_append_only`]'s job; this method does
    /// not append anything and does not consult the stored chain beyond
    /// enrolment.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if the replica is unenrolled, the signature,
    /// canonical form, key validity window, or recomputed hash fails, the
    /// sequence is 0, or `prev_receipt_hash` presence disagrees with
    /// `seq == 1`.
    pub fn verify_receipt_entry(
        &self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<VerifiedEntry, LedgerError> {
        let parsed = self.verify_receipt_against_enrolled_instance(
            signed,
            roots,
            as_of,
            KeyUsageMode::AllowHistoricalRotation,
        )?;
        verified_entry_of(&parsed)
    }

    /// Sealed [`VerifiedEntry`] projections of every receipt stored for
    /// `instance`, in sequence order.
    ///
    /// An unenrolled instance yields an empty vector. A stored receipt that
    /// cannot be projected is returned as [`Err`]: dropping it would shorten
    /// the chain and show up later as an unexplained gap.
    ///
    /// # Errors
    /// Returns [`LedgerError`] when a stored receipt has sequence 0 or a
    /// `prev_receipt_hash` whose presence disagrees with `seq == 1`.
    pub fn verified_entries_for_instance(
        &self,
        instance: &NodeInstanceId,
    ) -> Result<Vec<VerifiedEntry>, LedgerError> {
        let Some(state) = self.nodes.get(instance) else {
            return Ok(Vec::new());
        };
        state.receipts.iter().map(verified_entry_of).collect()
    }

    /// Sealed [`VerifiedEntry`] projections of the stored chain when a
    /// single replica of `node_id` is enrolled (empty if unenrolled or
    /// ambiguous; use [`Self::verified_entries_for_instance`] for
    /// multi-replica workloads).
    ///
    /// # Errors
    /// Returns [`LedgerError`] when a stored receipt cannot be projected.
    /// An unenrolled or ambiguous `node_id` is an empty vector, not an error.
    pub fn verified_entries(&self, node_id: &SpiffeId) -> Result<Vec<VerifiedEntry>, LedgerError> {
        let Ok(inst) = self.resolve_single_instance(node_id) else {
            return Ok(Vec::new());
        };
        self.verified_entries_for_instance(&inst)
    }

    fn verify_receipt_against_enrolled_instance(
        &self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        as_of: UnixMillis,
        mode: KeyUsageMode,
    ) -> Result<VerifiedStoredReceipt, LedgerError> {
        if signed.envelope.payload_type != payload_type::RECEIPT {
            return Err(LedgerError::WrongPayloadType);
        }
        let [only_sig] = signed.envelope.signatures.as_slice() else {
            return Err(LedgerError::InvalidSignature(
                "receipt envelope must carry exactly 1 signature".to_owned(),
            ));
        };

        // Parse strictly first only to locate the claimed `(node_id, pod_uid)`, then verify
        // cryptographic signature BEFORE trusting any field.
        let untrusted_payload: ReceiptEnvelopePayload =
            parse_as(&signed.envelope.payload, &JSON_LIMITS)
                .map_err(|_| LedgerError::NonCanonicalPayload)?;
        let instance = untrusted_payload.body.instance_id();

        let state = self
            .nodes
            .get(&instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;

        if matches!(
            mode,
            KeyUsageMode::LiveActiveOnly | KeyUsageMode::HistoricalStream { .. }
        ) && state.stream_state == NodeStreamState::FlushedClosed
        {
            return Err(LedgerError::StreamClosed(instance.node_id.clone()));
        }

        if matches!(mode, KeyUsageMode::LiveActiveOnly) {
            if only_sig.keyid != state.active_key_id {
                return Err(LedgerError::InvalidSignature(
                    "receipt keyid does not match replica's active enrolled audit key".to_owned(),
                ));
            }
            if untrusted_payload.body.timestamp > as_of.plus(MAX_RECEIPT_CLOCK_SKEW) {
                return Err(LedgerError::InvalidNodeChain(
                    CertificateError::IssuedInFuture,
                ));
            }
        }

        let entry = state.chains_by_kid.get(&only_sig.keyid).ok_or_else(|| {
            LedgerError::InvalidSignature(
                "receipt keyid is not enrolled for this (node_id, pod_uid) replica".to_owned(),
            )
        })?;

        let check_at = match mode {
            KeyUsageMode::LiveActiveOnly => as_of,
            KeyUsageMode::AllowHistoricalRotation => {
                if untrusted_payload.body.timestamp > as_of {
                    return Err(LedgerError::InvalidNodeChain(
                        CertificateError::IssuedInFuture,
                    ));
                }
                untrusted_payload.body.timestamp
            }
            KeyUsageMode::HistoricalStream { now } => {
                if untrusted_payload.body.timestamp > now.plus(MAX_RECEIPT_CLOCK_SKEW) {
                    return Err(LedgerError::InvalidNodeChain(
                        CertificateError::IssuedInFuture,
                    ));
                }
                untrusted_payload.body.timestamp.min(now)
            }
        };

        let certified = verify_node_chain(&entry.chain, roots, check_at)?;
        if certified.subject() != &instance.node_id
            || certified.pod_uid() != instance.pod_uid.as_ref()
        {
            return Err(LedgerError::InvalidSignature(
                "node chain (subject, pod_uid) binding mismatch".to_owned(),
            ));
        }

        let expected_kid = certified.key_id();
        let resolve = |id: &KeyId| (*id == expected_kid).then(|| certified.public_key().clone());
        let verified = dsse::verify(&signed.envelope, &resolve, MAX_AUDIT_ENVELOPE_BYTES)
            .map_err(|e| LedgerError::InvalidSignature(e.to_string()))?;

        let reencoded = canonical_bytes_of(&untrusted_payload)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        if verified.payload() != reencoded {
            return Err(LedgerError::NonCanonicalPayload);
        }

        if !entry.is_valid_at(untrusted_payload.body.timestamp)
            || !certified.is_valid_at(untrusted_payload.body.timestamp)
        {
            return Err(LedgerError::InvalidSignature(
                "receipt timestamp is outside key active validity window".to_owned(),
            ));
        }

        let recomputed_body_hash = untrusted_payload.body.canonical_hash()?;
        if untrusted_payload.receipt_hash != recomputed_body_hash {
            return Err(LedgerError::ReceiptHashMismatch {
                node_id: instance.node_id,
                seq: untrusted_payload.body.seq,
            });
        }

        let link_hash = sha256(&reencoded);
        Ok(VerifiedStoredReceipt {
            writer: tatarus_wal::Writer::of_certified(&certified),
            signer_key_id: expected_kid,
            payload: untrusted_payload,
            canonical_payload_bytes: reencoded,
            link_hash,
        })
    }

    /// Verifies a node-signed RFC 6962 Merkle checkpoint for its `(node_id, pod_uid)` replica,
    /// checks consistency against prior checkpoints and stored receipts, marks late arrival
    /// (`OBS-085`), and countersigns with [`RootKeyClass::LedgerCheckpoint`] via `key_manager`
    /// (`OBS-072..075`).
    ///
    /// # Errors
    /// Returns [`LedgerError`] on invalid signature, non-canonical JSON, split-view equivocation,
    /// root mismatch, or `KeyManagerError::AccessDenied` / `Failed`.
    pub fn submit_checkpoint(
        &mut self,
        checkpoint: &SignedCheckpoint,
        roots: &TrustRoots,
        key_manager: &dyn KeyManager,
        received_at: UnixMillis,
    ) -> Result<CountersignedCheckpoint, LedgerError> {
        self.submit_with(checkpoint, roots, received_at, |id, input| {
            try_countersign(id, key_manager, input)
        })
    }

    // The journal replays the recorded countersignature without calling the Key Manager.
    fn submit_with(
        &mut self,
        checkpoint: &SignedCheckpoint,
        roots: &TrustRoots,
        received_at: UnixMillis,
        sign: impl FnOnce(&SpiffeId, &CountersignInput<'_>) -> Result<CheckpointStatus, LedgerError>,
    ) -> Result<CountersignedCheckpoint, LedgerError> {
        if checkpoint.envelope.payload_type != payload_type::CHECKPOINT {
            return Err(LedgerError::WrongPayloadType);
        }
        let [only_sig] = checkpoint.envelope.signatures.as_slice() else {
            return Err(LedgerError::InvalidSignature(
                "checkpoint envelope must carry exactly 1 node signature".to_owned(),
            ));
        };

        let parsed: CheckpointPayload = parse_as(&checkpoint.envelope.payload, &JSON_LIMITS)
            .map_err(|_| LedgerError::NonCanonicalPayload)?;
        if parsed.schema != CHECKPOINT_SCHEMA {
            return Err(LedgerError::InvalidSchema);
        }
        let instance = parsed.instance_id();
        let node_id = instance.node_id.clone();
        let limits = self.limits;

        let state = self
            .nodes
            .get(&instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;

        if state.stream_state == NodeStreamState::FlushedClosed {
            return Err(LedgerError::StreamClosed(node_id));
        }

        if only_sig.keyid != state.active_key_id {
            return Err(LedgerError::InvalidSignature(
                "checkpoint keyid does not match replica's active enrolled audit key".to_owned(),
            ));
        }
        let entry = state.chains_by_kid.get(&only_sig.keyid).ok_or_else(|| {
            LedgerError::InvalidSignature(
                "checkpoint keyid is not enrolled for this replica".to_owned(),
            )
        })?;

        let certified = verify_node_chain(&entry.chain, roots, received_at)?;
        if certified.subject() != &instance.node_id
            || certified.pod_uid() != instance.pod_uid.as_ref()
        {
            return Err(LedgerError::InvalidSignature(
                "checkpoint certificate (subject, pod_uid) mismatch".to_owned(),
            ));
        }

        let expected_kid = certified.key_id();
        let resolve = |id: &KeyId| (*id == expected_kid).then(|| certified.public_key().clone());
        let verified = dsse::verify(&checkpoint.envelope, &resolve, MAX_AUDIT_ENVELOPE_BYTES)
            .map_err(|e| LedgerError::InvalidSignature(e.to_string()))?;

        let canonical = canonical_bytes_of(&parsed)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        if verified.payload() != canonical {
            return Err(LedgerError::NonCanonicalPayload);
        }

        if parsed.signed_at > received_at.plus(MAX_RECEIPT_CLOCK_SKEW) {
            return Err(LedgerError::InvalidNodeChain(
                CertificateError::IssuedInFuture,
            ));
        }
        if !entry.is_valid_at(parsed.signed_at) {
            return Err(LedgerError::InvalidSignature(
                "checkpoint signed_at is outside key active validity window".to_owned(),
            ));
        }
        let _ = verify_node_chain(&entry.chain, roots, parsed.signed_at)?;

        // A quarantined checkpoint keeps its place in the node's numbering (`CCA-050`).
        let presented = state.checkpoints_presented();
        let expected_cp_seq = u64::try_from(presented)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if parsed.checkpoint_seq != expected_cp_seq {
            return Err(LedgerError::InvalidCheckpointSequence {
                expected: expected_cp_seq,
                got: parsed.checkpoint_seq,
            });
        }
        if presented >= limits.max_checkpoints {
            return Err(LedgerError::CheckpointCapacityExhausted {
                node_id,
                capacity: limits.max_checkpoints,
            });
        }

        // Split-view & monotonic tree_size / signed_at checks against prior checkpoints of this replica.
        if let Some(prev_cp) = state.checkpoints.last() {
            if parsed.tree_size < prev_cp.payload.tree_size {
                return Err(LedgerError::SplitViewDetected {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
            if parsed.tree_size == prev_cp.payload.tree_size
                && (parsed.merkle_root != prev_cp.payload.merkle_root
                    || parsed.last_receipt_link_hash != prev_cp.payload.last_receipt_link_hash)
            {
                return Err(LedgerError::SplitViewDetected {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
            if parsed.signed_at < prev_cp.payload.signed_at {
                return Err(LedgerError::SplitViewDetected {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
        }

        let prev_time = state
            .checkpoints
            .last()
            .map_or(state.enrolled_at, |cp| cp.received_at);
        let next_due = prev_time
            .plus(CHECKPOINT_INTERVAL)
            .plus(CHECKPOINT_INTERVAL);
        let arrived_late = received_at >= next_due;

        let status = if parsed.tree_size <= state.merkle.len() {
            parsed.verify_prefix(
                &state.merkle,
                receipt_link_at(parsed.tree_size, &state.receipts, &[]),
                state.checkpoints.last().map(|cp| &cp.payload),
            )?;
            sign(
                &self.ledger_identity,
                &CountersignInput {
                    canonical_payload: &canonical,
                    node_signature: only_sig,
                    received_at,
                    arrived_late,
                    countersigned_at: received_at,
                },
            )?
        } else if parsed.last_receipt_link_hash.is_none() {
            return Err(LedgerError::CheckpointRootMismatch {
                node_id,
                tree_size: parsed.tree_size,
            });
        } else {
            // The checkpoint claims receipts the ledger has not stored. Until they arrive it can
            // be neither verified nor refuted, yet it pins the receipts at its size and no later
            // checkpoint may be smaller, so the ledger holds only so many, only so far ahead
            // (`CCA-050`). A refused checkpoint is resent once the receipts have landed.
            let chain_len = state.chain_len();
            let ahead = parsed.tree_size.saturating_sub(chain_len);
            if ahead > limits.max_pending_distance {
                return Err(LedgerError::CheckpointTooFarAhead {
                    node_id,
                    tree_size: parsed.tree_size,
                    chain_len,
                    max_ahead: limits.max_pending_distance,
                });
            }
            let pending = state.checkpoints_awaiting_receipts();
            if pending >= limits.max_pending_checkpoints {
                return Err(LedgerError::TooManyPendingCheckpoints { node_id, pending });
            }
            CheckpointStatus::PendingReceiptVerification
        };

        let record = CountersignedCheckpoint {
            payload: parsed,
            node_envelope: checkpoint.envelope.clone(),
            received_at,
            arrived_late,
            status,
        };

        let state_mut = self
            .nodes
            .get_mut(&instance)
            .ok_or(LedgerError::UnenrolledNode(node_id))?;
        state_mut.checkpoints.push(record.clone());
        Ok(record)
    }

    /// Re-verifies a stored checkpoint (including checkpoints signed by historical rotated keys on
    /// `instance`) against `roots` and its preserved `NodeChain`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `instance` or `checkpoint_seq` is missing or any signature fails.
    pub fn verify_stored_checkpoint(
        &self,
        instance: &NodeInstanceId,
        checkpoint_seq: u64,
        roots: &TrustRoots,
    ) -> Result<(), LedgerError> {
        let state = self
            .nodes
            .get(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        if checkpoint_seq == 0 {
            return Err(LedgerError::InvalidCheckpointSequence {
                expected: 1,
                got: 0,
            });
        }
        // Stored checkpoints keep increasing `checkpoint_seq`, with holes where the operator
        // quarantined one, so the sequence number is looked up rather than used as an index.
        let cp = state
            .checkpoints
            .binary_search_by_key(&checkpoint_seq, |cp| cp.payload.checkpoint_seq)
            .ok()
            .and_then(|idx| state.checkpoints.get(idx))
            .ok_or(LedgerError::InvalidCheckpointSequence {
                expected: u64::try_from(state.checkpoints_presented()).unwrap_or(u64::MAX),
                got: checkpoint_seq,
            })?;
        let [only_sig] = cp.node_envelope.signatures.as_slice() else {
            return Err(LedgerError::InvalidSignature(
                "stored checkpoint missing node signature".to_owned(),
            ));
        };
        let entry = state.chains_by_kid.get(&only_sig.keyid).ok_or_else(|| {
            LedgerError::InvalidSignature(
                "stored checkpoint keyid missing from replica key history".to_owned(),
            )
        })?;
        if !entry.is_valid_at(cp.payload.signed_at) {
            return Err(LedgerError::InvalidSignature(
                "stored checkpoint signed_at is outside key active validity window".to_owned(),
            ));
        }
        let certified = verify_node_chain(&entry.chain, roots, cp.payload.signed_at)?;
        cp.verify_signatures(certified.public_key(), roots)
    }

    /// Verify deferred checkpoints once their receipts arrive and retry countersigning
    /// after a Key Manager outage (`OBS-075`). Returns the number newly countersigned.
    /// Isolates failures per node so a corrupt node does not block healthy nodes (`AG-AUD-071`).
    ///
    /// # Errors
    /// Returns the first [`LedgerError`] encountered after processing all other replicas cleanly.
    pub fn countersign_pending_checkpoints(
        &mut self,
        key_manager: &dyn KeyManager,
        as_of: UnixMillis,
    ) -> Result<usize, LedgerError> {
        self.retry_with(as_of, None, |id, _, input| {
            try_countersign(id, key_manager, input)
        })
    }

    fn retry_with(
        &mut self,
        as_of: UnixMillis,
        batch: Option<(&NodeInstanceId, std::ops::Range<usize>)>,
        mut sign: impl FnMut(
            &SpiffeId,
            &CheckpointPayload,
            &CountersignInput<'_>,
        ) -> Result<CheckpointStatus, LedgerError>,
    ) -> Result<usize, LedgerError> {
        let mut count: usize = 0;
        let mut first_error: Option<LedgerError> = None;
        let (nodes, bounds) = match batch {
            Some((id, range)) => (self.nodes.range_mut::<NodeInstanceId, _>(id..=id), range),
            None => (self.nodes.range_mut::<NodeInstanceId, _>(..), 0..usize::MAX),
        };
        for (_, state) in nodes {
            // A resumed batch still checks the first prefix against its predecessor.
            // Active checkpoints stay sorted but can have holes after quarantine.
            let mut remaining = state.checkpoints.iter_mut();
            let mut previous = bounds
                .start
                .checked_sub(1)
                .and_then(|index| remaining.nth(index))
                .map(|cp| &cp.payload);
            for cp in remaining.take(bounds.len()) {
                if cp.status == CheckpointStatus::PendingReceiptVerification {
                    if cp.payload.tree_size > state.merkle.len() {
                        // Checkpoint sizes are nondecreasing on each replica.
                        break;
                    }
                    if let Err(err) = cp.payload.verify_prefix(
                        &state.merkle,
                        receipt_link_at(cp.payload.tree_size, &state.receipts, &[]),
                        previous,
                    ) {
                        if first_error.is_none() {
                            first_error = Some(err);
                        }
                        break;
                    }
                    cp.status = CheckpointStatus::PendingCountersignature;
                }
                if matches!(cp.status, CheckpointStatus::PendingCountersignature) {
                    if as_of < cp.received_at {
                        // A countersignature dated before the arrival it attests would never
                        // verify; refuse rather than record an unverifiable statement.
                        if first_error.is_none() {
                            first_error = Some(countersignature_mismatch(
                                "countersigning instant precedes the checkpoint's received_at",
                            ));
                        }
                        break;
                    }
                    let canonical = match canonical_bytes_of(&cp.payload) {
                        Ok(bytes) => bytes,
                        Err(err) => {
                            if first_error.is_none() {
                                first_error = Some(LedgerError::CanonicalEncoding(err.to_string()));
                            }
                            break;
                        }
                    };
                    let node_signature = match single_node_signature(&cp.node_envelope) {
                        Ok(sig) => sig,
                        Err(err) => {
                            if first_error.is_none() {
                                first_error = Some(err);
                            }
                            break;
                        }
                    };
                    let new_status = match sign(
                        &self.ledger_identity,
                        &cp.payload,
                        &CountersignInput {
                            canonical_payload: &canonical,
                            node_signature,
                            received_at: cp.received_at,
                            arrived_late: cp.arrived_late,
                            countersigned_at: as_of,
                        },
                    ) {
                        Ok(status) => status,
                        Err(err) => {
                            if first_error.is_none() {
                                first_error = Some(err);
                            }
                            break;
                        }
                    };
                    if matches!(new_status, CheckpointStatus::Countersigned { .. }) {
                        cp.status = new_status;
                        count = count.saturating_add(1);
                    }
                }
                previous = Some(&cp.payload);
            }
        }
        if let Some(err) = first_error {
            return Err(err);
        }
        Ok(count)
    }

    /// Marks `instance`'s stream as cleanly flushed and closed (`OBS-064`). Records zero gaps.
    ///
    /// # Errors
    /// Returns [`LedgerError::UnenrolledNode`] if `instance` is unknown, or
    /// [`LedgerError::OpenGapBlocksLiveAppend`] if an open gap already exists.
    pub fn close_stream_flushed_instance(
        &mut self,
        instance: &NodeInstanceId,
    ) -> Result<(), LedgerError> {
        let state = self
            .nodes
            .get_mut(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        if state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open))
        {
            return Err(LedgerError::OpenGapBlocksLiveAppend(
                instance.node_id.clone(),
            ));
        }
        state.stream_state = NodeStreamState::FlushedClosed;
        Ok(())
    }

    /// Returns the current [`NodeStreamState`] for an enrolled replica, if present.
    #[must_use]
    pub fn stream_state_for_instance(&self, instance: &NodeInstanceId) -> Option<NodeStreamState> {
        self.nodes.get(instance).map(|state| state.stream_state)
    }

    /// Returns `true` if `instance` is enrolled and has an open [`ChainGap`].
    #[must_use]
    pub fn has_open_gap_for_instance(&self, instance: &NodeInstanceId) -> bool {
        self.nodes.get(instance).is_some_and(|state| {
            state
                .gaps
                .iter()
                .any(|gap| matches!(gap.status, GapStatus::Open))
        })
    }

    /// Reopens a cleanly flushed-closed replica stream upon authenticated restart with the same
    /// enrolled audit key. Refuses unknown nodes and streams with an open gap.
    ///
    /// # Errors
    /// Returns [`LedgerError::UnenrolledNode`] if `instance` is unknown, or
    /// [`LedgerError::OpenGapBlocksLiveAppend`] if an open gap exists.
    pub fn reopen_stream_instance(&mut self, instance: &NodeInstanceId) -> Result<(), LedgerError> {
        let state = self
            .nodes
            .get_mut(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        if state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open))
        {
            return Err(LedgerError::OpenGapBlocksLiveAppend(
                instance.node_id.clone(),
            ));
        }
        state.stream_state = NodeStreamState::Connected;
        Ok(())
    }

    /// Captures an O(1) rollback snapshot for `instance` before applying a delivery batch.
    #[must_use]
    pub fn stream_undo_point(&self, instance: &NodeInstanceId) -> Option<StreamUndoPoint> {
        self.nodes.get(instance).map(|state| StreamUndoPoint {
            receipts_len: state.receipts.len(),
            checkpoints_len: state.checkpoints.len(),
            quarantined_len: state.quarantined_checkpoints.len(),
            stream_state: state.stream_state,
        })
    }

    /// Reverts uncommitted receipt, checkpoint, Merkle-leaf, and stream-state mutations back to
    /// `point` in O(batch_size) without cloning the ledger.
    pub fn rollback_stream_to(&mut self, instance: &NodeInstanceId, point: StreamUndoPoint) {
        if let Some(state) = self.nodes.get_mut(instance) {
            state.receipts.truncate(point.receipts_len);
            state.merkle.truncate(point.receipts_len);
            state.checkpoints.truncate(point.checkpoints_len);
            state
                .quarantined_checkpoints
                .truncate(point.quarantined_len);
            state.stream_state = point.stream_state;
        }
    }

    /// Convenience wrapper for [`Self::close_stream_flushed_instance`] when a single replica of
    /// `node_id` is enrolled. Fails closed with [`LedgerError::AmbiguousNodeInstance`] if multiple
    /// pod replicas share `node_id`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] on unknown, ambiguous, or open-gap node streams.
    pub fn close_stream_flushed(&mut self, node_id: &SpiffeId) -> Result<(), LedgerError> {
        let instance = self.resolve_single_instance(node_id)?;
        self.close_stream_flushed_instance(&instance)
    }

    /// Marks `instance`'s stream as ended without a flush, recording an open [`ChainGap`] after its
    /// last received receipt (`OBS-065`). Idempotent when an `Open` gap already exists at the same
    /// `after_seq`.
    ///
    /// # Errors
    /// Returns [`LedgerError::UnenrolledNode`] if `instance` is unknown.
    pub fn mark_unflushed_disconnect_instance(
        &mut self,
        instance: &NodeInstanceId,
        detected_at: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        let state = self
            .nodes
            .get_mut(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        let after_seq = u64::try_from(state.receipts.len()).unwrap_or(u64::MAX);
        state.stream_state = NodeStreamState::DisconnectedWithGap;

        if let Some(existing) = state
            .gaps
            .iter()
            .rev()
            .find(|g| matches!(g.status, GapStatus::Open) && g.after_seq == after_seq)
        {
            return Ok(existing.clone());
        }

        let gap = ChainGap {
            node_id: instance.node_id.clone(),
            pod_uid: instance.pod_uid.clone(),
            after_seq,
            detected_at,
            status: GapStatus::Open,
        };
        state.gaps.push(gap.clone());
        Ok(gap)
    }

    /// Convenience wrapper for [`Self::mark_unflushed_disconnect_instance`] when a single replica
    /// of `node_id` is enrolled. Fails closed with [`LedgerError::AmbiguousNodeInstance`] when
    /// multiple pod replicas share `node_id`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `node_id` is unknown or ambiguous.
    pub fn mark_unflushed_disconnect(
        &mut self,
        node_id: &SpiffeId,
        detected_at: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        let instance = self.resolve_single_instance(node_id)?;
        self.mark_unflushed_disconnect_instance(&instance, detected_at)
    }

    /// Closes open [`ChainGap`]s on `instance` using receipts recovered from the replica's local
    /// spool **only** if every receipt verifies against `instance`'s enrolled active or historical
    /// rotated keys, continues `seq` and `prev_receipt_hash` without holes, AND matches every
    /// stored checkpoint on `instance` (`OBS-067`).
    ///
    /// Atomic: if any receipt or checkpoint root check fails, the replica's chain and open gaps
    /// remain completely unchanged.
    ///
    /// A historical spool containing a cooperative receipt without the required label
    /// leaves the gap open. Preserve the signed spool and checkpoints for investigation.
    /// Editing the label changes the committed hash and invalidates the original evidence.
    ///
    /// # Errors
    /// Returns [`LedgerError`] on missing open gap, signature/hash/sequence failure, or checkpoint
    /// root mismatch.
    pub fn recover_spool_gap_instance(
        &mut self,
        instance: &NodeInstanceId,
        recovered_receipts: &[SignedReceipt],
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        if recovered_receipts.is_empty() {
            return Err(LedgerError::InvalidSequence {
                expected: 1,
                got: 0,
            });
        }

        let limits = self.limits;
        let mut verified_batch = Vec::with_capacity(recovered_receipts.len());
        for signed in recovered_receipts {
            let parsed = self.verify_receipt_against_enrolled_instance(
                signed,
                roots,
                as_of,
                KeyUsageMode::AllowHistoricalRotation,
            )?;
            if &parsed.payload.body.instance_id() != instance {
                return Err(LedgerError::InvalidSignature(
                    "recovered receipt belongs to a different (node_id, pod_uid) replica"
                        .to_owned(),
                ));
            }
            verified_batch.push(parsed);
        }

        let state = self
            .nodes
            .get_mut(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;

        let has_open_gap = state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open));
        if !has_open_gap {
            return Err(LedgerError::NoOpenGap(instance.node_id.clone()));
        }

        if state.receipts.len().saturating_add(verified_batch.len()) > limits.max_receipts {
            return Err(LedgerError::ReceiptCapacityExhausted {
                node_id: instance.node_id.clone(),
                capacity: limits.max_receipts,
            });
        }

        let mut next_seq = state.chain_len().saturating_add(1);
        let mut prev_link = state.receipts.last().map(|r| r.link_hash);
        let mut prev_signer_key_id = state.receipts.last().map(|r| &r.signer_key_id);
        let mut candidate_tree = state.merkle.clone();

        for item in &verified_batch {
            if item.payload.body.seq != next_seq {
                return Err(LedgerError::InvalidSequence {
                    expected: next_seq,
                    got: item.payload.body.seq,
                });
            }
            if item.payload.prev_receipt_hash != prev_link {
                return Err(LedgerError::BrokenHashChain {
                    node_id: instance.node_id.clone(),
                    seq: next_seq,
                });
            }
            if let Some(prev_kid) = prev_signer_key_id {
                check_no_key_reversion(&state.chains_by_kid, prev_kid, &item.signer_key_id)?;
            }
            candidate_tree.push_leaf(&item.canonical_payload_bytes);
            prev_link = Some(item.link_hash);
            prev_signer_key_id = Some(&item.signer_key_id);
            next_seq = next_seq.saturating_add(1);
        }

        let new_total = candidate_tree.len();
        let mut previous = None;
        for cp in &state.checkpoints {
            cp.payload.verify_prefix(
                &candidate_tree,
                receipt_link_at(cp.payload.tree_size, &state.receipts, &verified_batch),
                previous,
            )?;
            previous = Some(&cp.payload);
        }

        state.merkle = candidate_tree;
        state.receipts.extend(verified_batch);
        state.stream_state = NodeStreamState::Connected;

        let recovered_through_seq = new_total;
        let mut last_closed = None;
        for gap in &mut state.gaps {
            if matches!(gap.status, GapStatus::Open) && gap.after_seq <= recovered_through_seq {
                gap.status = GapStatus::ClosedByVerifiedSpool {
                    recovered_through_seq,
                    closed_at: as_of,
                };
                last_closed = Some(gap.clone());
            }
        }
        last_closed.ok_or_else(|| LedgerError::NoOpenGap(instance.node_id.clone()))
    }

    /// Convenience wrapper for [`Self::recover_spool_gap_instance`] when a single replica of
    /// `node_id` is enrolled. Fails closed with [`LedgerError::AmbiguousNodeInstance`] if multiple
    /// pod replicas share `node_id`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] on unknown/ambiguous node or failed recovery verification.
    pub fn recover_spool_gap(
        &mut self,
        node_id: &SpiffeId,
        recovered_receipts: &[SignedReceipt],
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        let instance = self.resolve_single_instance(node_id)?;
        self.recover_spool_gap_instance(&instance, recovered_receipts, roots, as_of)
    }

    /// Evaluates checkpoint lag across all enrolled `(node_id, pod_uid)` replicas (`OBS-084`,
    /// `OBS-086`, `AG-AUD-038`, `NTG-SWARM-031`), emitting a [`LagAlert`] for every active replica
    /// whose last receipt-verified checkpoint (or enrolment time) lags `now` by strictly more than
    /// [`CHECKPOINT_LAG_ALERT`] (`30 s`). Cleanly flushed-closed replicas without pending
    /// unverified checkpoints are skipped; unverified `PendingReceiptVerification` checkpoints do
    /// not reset the lag clock.
    #[must_use]
    pub fn evaluate_checkpoint_lag(&self, now: UnixMillis) -> Vec<LagAlert> {
        let threshold_ms = u64::try_from(CHECKPOINT_LAG_ALERT.as_millis()).unwrap_or(30_000);
        let mut alerts = Vec::new();
        for (instance, state) in &self.nodes {
            let has_pending_verification = state
                .checkpoints
                .iter()
                .any(|cp| cp.status == CheckpointStatus::PendingReceiptVerification);
            if state.stream_state == NodeStreamState::FlushedClosed && !has_pending_verification {
                continue;
            }
            let last_cp_time = state
                .checkpoints
                .iter()
                .rev()
                .find(|cp| cp.status != CheckpointStatus::PendingReceiptVerification)
                .map_or(state.enrolled_at, |cp| cp.received_at);
            let lag_dur = now.since(last_cp_time);
            let lag_ms = u64::try_from(lag_dur.as_millis()).unwrap_or(u64::MAX);
            if lag_ms > threshold_ms {
                alerts.push(LagAlert {
                    node_id: instance.node_id.clone(),
                    pod_uid: instance.pod_uid.clone(),
                    lag_ms,
                    highest_receipt_seq: u64::try_from(state.receipts.len()).unwrap_or(u64::MAX),
                });
            }
        }
        alerts
    }

    /// Builds an RFC 6962 [`InclusionProof`] for 1-based receipt `seq` of `instance` at `tree_size`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `instance` is unknown or `seq` / `tree_size` is out of bounds.
    pub fn receipt_inclusion_proof_for_instance(
        &self,
        instance: &NodeInstanceId,
        seq: u64,
        tree_size: u64,
    ) -> Result<(InclusionProof, Vec<u8>), LedgerError> {
        let state = self
            .nodes
            .get(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        if seq == 0 {
            return Err(LedgerError::Merkle(MerkleError::LeafOutOfBounds {
                leaf_index: 0,
                tree_size,
            }));
        }
        let leaf_idx = seq.saturating_sub(1);
        let proof = state.merkle.inclusion_proof(leaf_idx, tree_size)?;
        let vec_idx = usize::try_from(leaf_idx).map_err(|_| {
            LedgerError::Merkle(MerkleError::LeafOutOfBounds {
                leaf_index: leaf_idx,
                tree_size,
            })
        })?;
        let leaf_bytes = state
            .receipts
            .get(vec_idx)
            .map(|r| r.canonical_payload_bytes.clone())
            .ok_or(LedgerError::Merkle(MerkleError::LeafOutOfBounds {
                leaf_index: leaf_idx,
                tree_size,
            }))?;
        Ok((proof, leaf_bytes))
    }

    /// Convenience wrapper for [`Self::receipt_inclusion_proof_for_instance`] when a single replica
    /// of `node_id` is enrolled.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `node_id` is unknown/ambiguous or `seq` / `tree_size` is out of bounds.
    pub fn receipt_inclusion_proof(
        &self,
        node_id: &SpiffeId,
        seq: u64,
        tree_size: u64,
    ) -> Result<(InclusionProof, Vec<u8>), LedgerError> {
        let instance = self.resolve_single_instance(node_id)?;
        self.receipt_inclusion_proof_for_instance(&instance, seq, tree_size)
    }

    /// Builds an RFC 6962 [`ConsistencyProof`] between `first_size` and `second_size` for `instance`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `instance` is unknown or sizes are out of range.
    pub fn checkpoint_consistency_proof_for_instance(
        &self,
        instance: &NodeInstanceId,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, LedgerError> {
        let state = self
            .nodes
            .get(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        Ok(state.merkle.consistency_proof(first_size, second_size)?)
    }

    /// Convenience wrapper for [`Self::checkpoint_consistency_proof_for_instance`] when a single
    /// replica of `node_id` is enrolled.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `node_id` is unknown/ambiguous or sizes are out of range.
    pub fn checkpoint_consistency_proof(
        &self,
        node_id: &SpiffeId,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, LedgerError> {
        let instance = self.resolve_single_instance(node_id)?;
        self.checkpoint_consistency_proof_for_instance(&instance, first_size, second_size)
    }

    /// Exports an [`EvidencePack`] covering `[window_start, window_end]`, including every recorded
    /// [`ChainGap`] (`OBS-066`) keyed losslessly per [`NodeInstanceId`].
    #[must_use]
    pub fn export_evidence_pack(
        &self,
        window_start: UnixMillis,
        window_end: UnixMillis,
    ) -> EvidencePack {
        let mut receipts_by_instance = BTreeMap::new();
        let mut checkpoints_by_instance = BTreeMap::new();
        let mut gaps = Vec::new();
        let mut quarantined_checkpoints = Vec::new();

        for (instance, state) in &self.nodes {
            let matching_receipts: Vec<ReceiptEnvelopePayload> = state
                .receipts
                .iter()
                .filter(|r| {
                    window_start <= r.payload.body.timestamp
                        && r.payload.body.timestamp <= window_end
                })
                .map(|r| r.payload.clone())
                .collect();
            if !matching_receipts.is_empty() {
                receipts_by_instance.insert(instance.clone(), matching_receipts);
            }

            let matching_cps: Vec<CountersignedCheckpoint> = state
                .checkpoints
                .iter()
                .filter(|cp| window_start <= cp.received_at && cp.received_at <= window_end)
                .cloned()
                .collect();
            if !matching_cps.is_empty() {
                checkpoints_by_instance.insert(instance.clone(), matching_cps);
            }

            for gap in &state.gaps {
                if gap.detected_at <= window_end {
                    gaps.push(gap.clone());
                }
            }
            // Listed by the rule stored checkpoints follow, the instant the ledger received
            // them, so a checkpoint that was in the window when it arrived stays in the window
            // after it is set aside, whatever instant the order carried (`CCA-050`).
            for set_aside in &state.quarantined_checkpoints {
                let received_at = set_aside.checkpoint.received_at;
                if window_start <= received_at && received_at <= window_end {
                    quarantined_checkpoints.push(set_aside.clone());
                }
            }
        }

        EvidencePack {
            window_start,
            window_end,
            receipts_by_instance,
            checkpoints_by_instance,
            gaps,
            quarantined_checkpoints,
        }
    }

    /// Returns the number of verified contiguous receipts currently stored for `instance`.
    #[must_use]
    pub fn chain_len_for_instance(&self, instance: &NodeInstanceId) -> u64 {
        self.nodes
            .get(instance)
            .map_or(0, |s| u64::try_from(s.receipts.len()).unwrap_or(u64::MAX))
    }

    /// Returns the number of verified contiguous receipts when a single replica of `node_id` is
    /// enrolled (`0` if unenrolled or ambiguous; use [`Self::chain_len_for_instance`] for multi-replica workloads).
    #[must_use]
    pub fn chain_len(&self, node_id: &SpiffeId) -> u64 {
        self.resolve_single_instance(node_id)
            .map_or(0, |inst| self.chain_len_for_instance(&inst))
    }

    /// Computes the current RFC 6962 Merkle root of `instance`'s stored receipt chain.
    #[must_use]
    pub fn current_merkle_root_for_instance(
        &self,
        instance: &NodeInstanceId,
    ) -> Option<Sha256Digest> {
        self.nodes.get(instance).map(|s| s.merkle.root())
    }

    /// Computes the current RFC 6962 Merkle root when a single replica of `node_id` is enrolled.
    #[must_use]
    pub fn current_merkle_root(&self, node_id: &SpiffeId) -> Option<Sha256Digest> {
        self.resolve_single_instance(node_id)
            .ok()
            .and_then(|inst| self.current_merkle_root_for_instance(&inst))
    }

    /// Returns all [`OperationId`]s referenced by verified receipts across all replicas.
    #[must_use]
    pub fn recorded_operation_ids(&self) -> BTreeSet<OperationId> {
        let mut out = BTreeSet::new();
        for state in self.nodes.values() {
            for r in &state.receipts {
                if let Some(op_id) = &r.payload.body.operation_id {
                    out.insert(op_id.clone());
                }
            }
        }
        out
    }

    /// Returns all minted token [`Jti`]s recorded in verified receipts across all replicas.
    #[must_use]
    pub fn recorded_minted_jtis(&self) -> BTreeSet<Jti> {
        let mut out = BTreeSet::new();
        for state in self.nodes.values() {
            for r in &state.receipts {
                if let Some(jti) = &r.payload.body.minted_jti {
                    out.insert(jti.clone());
                }
            }
        }
        out
    }

    /// Returns all `(issuing_instance, operation_id)` pairs referenced by verified receipts (`TG-AUD-064`).
    #[must_use]
    pub fn recorded_operation_ids_by_instance(&self) -> BTreeSet<(NodeInstanceId, OperationId)> {
        let mut out = BTreeSet::new();
        for (inst, state) in &self.nodes {
            for r in &state.receipts {
                if let Some(op_id) = &r.payload.body.operation_id {
                    out.insert((inst.clone(), op_id.clone()));
                }
            }
        }
        out
    }

    /// Returns all `(issuing_instance, minted_jti)` pairs recorded in verified receipts (`TG-AUD-064`).
    #[must_use]
    pub fn recorded_minted_jtis_by_instance(&self) -> BTreeSet<(NodeInstanceId, Jti)> {
        let mut out = BTreeSet::new();
        for (inst, state) in &self.nodes {
            for r in &state.receipts {
                if let Some(jti) = &r.payload.body.minted_jti {
                    out.insert((inst.clone(), jti.clone()));
                }
            }
        }
        out
    }

    pub(crate) fn iter_verified_receipts(
        &self,
    ) -> impl Iterator<Item = (&NodeInstanceId, &ReceiptBody)> {
        self.nodes.iter().flat_map(|(instance, state)| {
            state
                .receipts
                .iter()
                .map(move |receipt| (instance, &receipt.payload.body))
        })
    }

    pub(crate) fn verified_receipts_with_writer(
        &self,
    ) -> impl Iterator<Item = (&tatarus_wal::Writer, &ReceiptBody)> {
        self.nodes.values().flat_map(|state| {
            state
                .receipts
                .iter()
                .map(|receipt| (&receipt.writer, &receipt.payload.body))
        })
    }

    pub(crate) fn enrolled_audit_keys(
        &self,
        instances: &BTreeSet<NodeInstanceId>,
    ) -> BTreeSet<&KeyId> {
        instances
            .iter()
            .filter_map(|instance| self.nodes.get(instance))
            .flat_map(|state| state.chains_by_kid.keys())
            .collect()
    }

    /// Returns all stored checkpoints for `instance`.
    #[must_use]
    pub fn checkpoints_for_instance(
        &self,
        instance: &NodeInstanceId,
    ) -> &[CountersignedCheckpoint] {
        self.nodes
            .get(instance)
            .map_or(&[], |s| s.checkpoints.as_slice())
    }

    /// Returns all stored checkpoints when a single replica of `node_id` is enrolled.
    #[must_use]
    pub fn checkpoints(&self, node_id: &SpiffeId) -> &[CountersignedCheckpoint] {
        match self.resolve_single_instance(node_id) {
            Ok(inst) => self.checkpoints_for_instance(&inst),
            Err(_) => &[],
        }
    }

    /// Returns every checkpoint of `instance` an operator set aside, oldest first (`CCA-050`).
    #[must_use]
    pub fn quarantined_checkpoints_for_instance(
        &self,
        instance: &NodeInstanceId,
    ) -> &[QuarantinedCheckpoint] {
        self.nodes
            .get(instance)
            .map_or(&[], |s| s.quarantined_checkpoints.as_slice())
    }

    /// Sets aside the checkpoints of `instance` named by `checkpoint_seqs`, each of which must
    /// still await receipts the ledger has not stored (`CCA-050`), and returns them oldest first.
    ///
    /// A node-signed checkpoint whose `tree_size` runs ahead of the chain pins the receipts at
    /// that size until they arrive. When the receipt that arrives disagrees with it, the ledger
    /// refuses the receipt ([`LedgerError::CheckpointRootMismatch`]), as it must: the checkpoint
    /// left the node first, so it is the receipt that may have been altered inside the tamper
    /// window. The ledger cannot tell which of the two node-signed records is the lie, so it
    /// decides nothing by itself; the operator, having looked, names the checkpoints to let the
    /// chain take the receipts the node now sends. The set-aside checkpoints stay as evidence, in
    /// [`Self::quarantined_checkpoints_for_instance`] and in every [`EvidencePack`] whose window
    /// holds their arrival, and keep their place in the node's `checkpoint_seq` numbering. They
    /// are never countersigned and no longer constrain later checkpoints. They still count
    /// against [`ReplicaLimits::max_checkpoints`]: this frees the chain, not capacity.
    ///
    /// The order is explicit and attributable. It names each checkpoint by `checkpoint_seq`, so
    /// one call cannot sweep a replica; it carries the `operator` the caller authenticated; and
    /// the ledger signs a [`LedgerQuarantinePayload`] for each checkpoint with
    /// `RootKeyClass::LedgerCheckpoint` before it moves anything, so an order the Key Manager
    /// cannot attest does not happen. Every named checkpoint is checked before any is moved: a
    /// refused order changes nothing.
    ///
    /// # Errors
    /// Returns [`LedgerError::EmptyQuarantineOrder`] when `checkpoint_seqs` is empty,
    /// [`LedgerError::UnenrolledNode`] if `instance` is unknown, and
    /// [`LedgerError::CheckpointNotQuarantinable`] naming the first checkpoint that is not stored,
    /// was set aside already, is verified or countersigned, claims no receipt the ledger lacks
    /// (run [`Self::countersign_pending_checkpoints`] instead), or arrived after `quarantined_at`.
    /// Returns [`LedgerError::KeyManager`] when the ledger cannot sign the statement.
    pub fn quarantine_checkpoints(
        &mut self,
        instance: &NodeInstanceId,
        checkpoint_seqs: &[u64],
        operator: &SpiffeId,
        key_manager: &dyn KeyManager,
        quarantined_at: UnixMillis,
    ) -> Result<Vec<QuarantinedCheckpoint>, LedgerError> {
        self.quarantine_with(
            instance,
            checkpoint_seqs,
            operator,
            quarantined_at,
            |id, input| sign_quarantine_statement(id, key_manager, input),
        )
    }

    fn quarantine_with(
        &mut self,
        instance: &NodeInstanceId,
        checkpoint_seqs: &[u64],
        operator: &SpiffeId,
        quarantined_at: UnixMillis,
        mut sign: impl FnMut(&SpiffeId, &QuarantineInput<'_>) -> Result<Envelope, LedgerError>,
    ) -> Result<Vec<QuarantinedCheckpoint>, LedgerError> {
        if checkpoint_seqs.is_empty() {
            return Err(LedgerError::EmptyQuarantineOrder);
        }
        let state = self
            .nodes
            .get(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        let chain_len_at_quarantine = state.chain_len();
        let refusal = |checkpoint_seq: u64, reason: QuarantineRefusal| {
            LedgerError::CheckpointNotQuarantinable {
                node_id: instance.node_id.clone(),
                checkpoint_seq,
                reason,
            }
        };
        let named_seqs: BTreeSet<u64> = checkpoint_seqs.iter().copied().collect();
        let mut named: Vec<&CountersignedCheckpoint> = Vec::with_capacity(named_seqs.len());
        for &seq in &named_seqs {
            let Some(cp) = state
                .checkpoints
                .iter()
                .find(|cp| cp.payload.checkpoint_seq == seq)
            else {
                let already = state
                    .quarantined_checkpoints
                    .iter()
                    .any(|q| q.checkpoint.payload.checkpoint_seq == seq);
                return Err(refusal(
                    seq,
                    if already {
                        QuarantineRefusal::AlreadySetAside
                    } else {
                        QuarantineRefusal::NotStored
                    },
                ));
            };
            if cp.status != CheckpointStatus::PendingReceiptVerification {
                return Err(refusal(seq, QuarantineRefusal::Verified));
            }
            if !awaits_receipts(cp, chain_len_at_quarantine) {
                return Err(refusal(seq, QuarantineRefusal::ReceiptsHeld));
            }
            if quarantined_at < cp.received_at {
                return Err(refusal(seq, QuarantineRefusal::PrecedesReceipt));
            }
            named.push(cp);
        }

        let mut set_aside = Vec::with_capacity(named.len());
        for checkpoint in named {
            let ledger_statement = sign(
                &self.ledger_identity,
                &QuarantineInput {
                    checkpoint,
                    chain_len_at_quarantine,
                    operator,
                    quarantined_at,
                },
            )?;
            set_aside.push(QuarantinedCheckpoint {
                checkpoint: checkpoint.clone(),
                chain_len_at_quarantine,
                operator: operator.clone(),
                quarantined_at,
                ledger_statement,
            });
        }

        let state = self
            .nodes
            .get_mut(instance)
            .ok_or_else(|| LedgerError::UnenrolledNode(instance.node_id.clone()))?;
        state
            .checkpoints
            .retain(|cp| !named_seqs.contains(&cp.payload.checkpoint_seq));
        state
            .quarantined_checkpoints
            .extend(set_aside.iter().cloned());
        Ok(set_aside)
    }

    /// Returns all recorded gaps for `instance`.
    #[must_use]
    pub fn gaps_for_instance(&self, instance: &NodeInstanceId) -> &[ChainGap] {
        self.nodes.get(instance).map_or(&[], |s| s.gaps.as_slice())
    }

    /// Returns all recorded gaps when a single replica of `node_id` is enrolled.
    #[must_use]
    pub fn gaps(&self, node_id: &SpiffeId) -> &[ChainGap] {
        match self.resolve_single_instance(node_id) {
            Ok(inst) => self.gaps_for_instance(&inst),
            Err(_) => &[],
        }
    }
}

fn check_no_key_reversion(
    chains_by_kid: &BTreeMap<KeyId, EnrolledKeyEntry>,
    prev_kid: &KeyId,
    curr_kid: &KeyId,
) -> Result<(), LedgerError> {
    if prev_kid != curr_kid
        && let (Some(prev_entry), Some(curr_entry)) =
            (chains_by_kid.get(prev_kid), chains_by_kid.get(curr_kid))
        && curr_entry
            .retired_at
            .is_some_and(|retired| retired <= prev_entry.activated_at)
    {
        return Err(LedgerError::InvalidSignature(
            "historical receipt cannot revert to a key retired before the previous receipt's key"
                .to_owned(),
        ));
    }
    Ok(())
}

fn receipt_link_at(
    tree_size: u64,
    stored: &[VerifiedStoredReceipt],
    recovering: &[VerifiedStoredReceipt],
) -> Option<Sha256Digest> {
    let index = usize::try_from(tree_size.checked_sub(1)?).ok()?;
    stored
        .get(index)
        .or_else(|| recovering.get(index.checked_sub(stored.len())?))
        .map(|receipt| receipt.link_hash)
}

/// What the Audit Ledger binds into one countersignature.
struct CountersignInput<'a> {
    /// Canonical bytes of the node's [`CheckpointPayload`].
    canonical_payload: &'a [u8],
    /// The node's one signature over those bytes.
    node_signature: &'a EnvelopeSignature,
    /// When the ledger received the checkpoint.
    received_at: UnixMillis,
    /// Whether it arrived late (`OBS-085`).
    arrived_late: bool,
    /// When the ledger signs; `received_at` on the live path, later for a deferred countersignature.
    countersigned_at: UnixMillis,
}

/// Whether `cp` still claims receipts beyond the `chain_len` the ledger has stored (`CCA-050`).
fn awaits_receipts(cp: &CountersignedCheckpoint, chain_len: u64) -> bool {
    cp.status == CheckpointStatus::PendingReceiptVerification && cp.payload.tree_size > chain_len
}

/// What the ledger signs when an operator sets one checkpoint aside (`CCA-050`).
struct QuarantineInput<'a> {
    checkpoint: &'a CountersignedCheckpoint,
    chain_len_at_quarantine: u64,
    operator: &'a SpiffeId,
    quarantined_at: UnixMillis,
}

/// Signs a [`LedgerQuarantinePayload`] with `RootKeyClass::LedgerCheckpoint`. Unlike a
/// countersignature, which may be deferred, an operator's order that the ledger cannot attest
/// fails closed: a Key Manager outage is returned, nothing is set aside, and the operator retries.
fn sign_quarantine_statement(
    ledger_identity: &SpiffeId,
    key_manager: &dyn KeyManager,
    input: &QuarantineInput<'_>,
) -> Result<Envelope, LedgerError> {
    let root_signer = RootSigner::new(key_manager, RootKeyClass::LedgerCheckpoint, ledger_identity)
        .map_err(LedgerError::KeyManager)?;
    let checkpoint = input.checkpoint;
    let canonical = canonical_bytes_of(&checkpoint.payload)
        .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
    let node_signature = single_node_signature(&checkpoint.node_envelope)?;
    let body = LedgerQuarantinePayload {
        schema: LEDGER_QUARANTINE_SCHEMA.to_owned(),
        ledger_id: ledger_identity.clone(),
        ledger_key_id: root_signer.key_id(),
        node_id: checkpoint.payload.node_id.clone(),
        pod_uid: checkpoint.payload.pod_uid.clone(),
        checkpoint_seq: checkpoint.payload.checkpoint_seq,
        tree_size: checkpoint.payload.tree_size,
        node_payload_digest: sha256(&canonical),
        node_key_id: node_signature.keyid.clone(),
        node_signature_digest: sha256(&node_signature.sig),
        received_at: checkpoint.received_at,
        chain_len_at_quarantine: input.chain_len_at_quarantine,
        operator: input.operator.clone(),
        quarantined_at: input.quarantined_at,
    };
    let body_bytes =
        canonical_bytes_of(&body).map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
    match dsse::sign(LEDGER_QUARANTINE_PAYLOAD_TYPE, &body_bytes, &[&root_signer]) {
        Ok(statement) => Ok(statement),
        Err(dsse::DsseError::Sign(tatarus_crypto::SignError::Unavailable)) => {
            Err(LedgerError::KeyManager(KeyManagerError::Unavailable))
        }
        Err(dsse::DsseError::Sign(tatarus_crypto::SignError::Denied)) => {
            Err(LedgerError::KeyManager(KeyManagerError::AccessDenied))
        }
        Err(e) => Err(LedgerError::InvalidQuarantineStatement(e.to_string())),
    }
}

fn try_countersign(
    ledger_identity: &SpiffeId,
    key_manager: &dyn KeyManager,
    input: &CountersignInput<'_>,
) -> Result<CheckpointStatus, LedgerError> {
    let root_signer =
        match RootSigner::new(key_manager, RootKeyClass::LedgerCheckpoint, ledger_identity) {
            Ok(s) => s,
            Err(KeyManagerError::Unavailable) => {
                return Ok(CheckpointStatus::PendingCountersignature);
            }
            Err(other) => return Err(LedgerError::KeyManager(other)),
        };

    let body = LedgerCountersignaturePayload {
        schema: LEDGER_COUNTERSIGNATURE_SCHEMA.to_owned(),
        ledger_id: ledger_identity.clone(),
        ledger_key_id: root_signer.key_id(),
        node_payload_digest: sha256(input.canonical_payload),
        node_key_id: input.node_signature.keyid.clone(),
        node_signature_digest: sha256(&input.node_signature.sig),
        received_at: input.received_at,
        arrived_late: input.arrived_late,
        countersigned_at: input.countersigned_at,
    };
    let body_bytes =
        canonical_bytes_of(&body).map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;

    match dsse::sign(
        LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE,
        &body_bytes,
        &[&root_signer],
    ) {
        Ok(ledger_countersignature) => Ok(CheckpointStatus::Countersigned {
            ledger_countersignature,
            countersigned_at: input.countersigned_at,
        }),
        Err(dsse::DsseError::Sign(tatarus_crypto::SignError::Unavailable)) => {
            Ok(CheckpointStatus::PendingCountersignature)
        }
        Err(dsse::DsseError::Sign(tatarus_crypto::SignError::Denied)) => {
            Err(LedgerError::KeyManager(KeyManagerError::AccessDenied))
        }
        Err(e) => Err(LedgerError::InvalidCountersignature(e.to_string())),
    }
}
