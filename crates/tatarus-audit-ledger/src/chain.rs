//! Per-node receipt chains, RFC 6962 Merkle checkpoints, Key-Manager countersigning,
//! stream gap tracking, spool recovery, and evidence-pack export (`RMP-036`, `OBS-037..040`,
//! `OBS-064..068`, `OBS-072..075`, `OBS-084..087`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::limits::audit::{CHECKPOINT_INTERVAL, CHECKPOINT_LAG_ALERT};
use tatarus_core::{
    BackendName, EnforcementMode, Jti, KeyId, OperationId, Outcome, Reason, RuleId, Sha256Digest,
    SpiffeId, Subject, ToolName, TraceId, Txn, UnixMillis,
};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{
    KeyManager, KeyManagerError, PublicKey, RootKeyClass, RootSigner, SignatureAlgorithm, Signer,
    sha256,
};
use tatarus_trust::{
    CertificateError, CertifiedKey, NodeChain, TrustRoots, WorkingKeyClass, payload_type,
    verify_node_chain,
};

use crate::merkle::{
    ConsistencyProof, InclusionProof, MerkleError, MerkleTree, verify_consistency_proof,
};

/// Schema identifier compatible with `nexus-symbiote/runtime-receipt/v1` (`OBS-040`).
pub const RUNTIME_RECEIPT_SCHEMA: &str = "nexus-symbiote/runtime-receipt/v1";

/// Schema identifier for a node-signed RFC 6962 Merkle checkpoint (`OBS-072`, `OBS-073`).
pub const CHECKPOINT_SCHEMA: &str = "tatarusgate/audit-checkpoint/v1";

/// Maximum serialized DSSE receipt or checkpoint envelope size (`64 KiB`).
pub const MAX_AUDIT_ENVELOPE_BYTES: usize = 64 * 1024;

const JSON_LIMITS: Limits = Limits::new(MAX_AUDIT_ENVELOPE_BYTES, 12, 2048);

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
    /// Enforcement point or Engine node that produced the receipt (`OBS-068`).
    pub node_id: SpiffeId,
    /// Strictly increasing 1-based sequence number within `node_id`'s chain (`OBS-037`).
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
    /// Enforcement mode (`OBS-017`).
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
    /// Computes the SHA-256 digest of this receipt body's RFC 8785 canonical JSON (`OBS-039`).
    ///
    /// # Errors
    /// Returns [`LedgerError::CanonicalEncoding`] if serialization fails.
    pub fn canonical_hash(&self) -> Result<Sha256Digest, LedgerError> {
        if self.schema != RUNTIME_RECEIPT_SCHEMA {
            return Err(LedgerError::InvalidSchema);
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
    /// Signs `body` as the next receipt in a node's chain (`prev_receipt_hash` is `None` iff `body.seq == 1`).
    ///
    /// Returns `(SignedReceipt, chain_link_hash)` where `chain_link_hash` is `SHA-256(envelope.payload)`
    /// (the value the next receipt records in `prev_receipt_hash`, and the leaf bytes hashed with
    /// `0x00` into the node's RFC 6962 Merkle tree).
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `seq == 0`, `prev_receipt_hash` disagrees with `seq`, or signing fails.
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
    /// Node whose receipt chain this checkpoint covers.
    pub node_id: SpiffeId,
    /// Monotonically increasing 1-based checkpoint sequence number for this node.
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

/// Whether a verified checkpoint has been countersigned by the Key Manager (`OBS-075`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckpointStatus {
    /// Countersigned by [`RootKeyClass::LedgerCheckpoint`] inside the Key Manager.
    Countersigned {
        /// DSSE envelope signed by `RootKeyClass::LedgerCheckpoint` over the canonical `CheckpointPayload`.
        ledger_countersignature: Envelope,
        /// Timestamp when the ledger countersigned the checkpoint.
        countersigned_at: UnixMillis,
    },
    /// Verified against the node's audit key while the Key Manager was temporarily unavailable (`OBS-075` note).
    PendingCountersignature,
}

/// Stored checkpoint record inside the Audit Ledger (`OBS-072..075`, `OBS-085`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CountersignedCheckpoint {
    /// Parsed and verified [`CheckpointPayload`].
    pub payload: CheckpointPayload,
    /// Original node-signed DSSE envelope.
    pub node_envelope: Envelope,
    /// Timestamp when the Audit Ledger received this checkpoint.
    pub received_at: UnixMillis,
    /// `OBS-085`: Set to `true` when `received_at` is strictly after the next checkpoint was due
    /// (`> previous_expected_at + CHECKPOINT_INTERVAL`).
    pub arrived_late: bool,
    /// Countersignature status (`Countersigned` or `PendingCountersignature`).
    pub status: CheckpointStatus,
}

impl CountersignedCheckpoint {
    /// Verifies both the node's signature (against `node_key`) and, when countersigned, the
    /// Audit Ledger's `RootKeyClass::LedgerCheckpoint` signature (against `roots`).
    ///
    /// # Errors
    /// Returns [`LedgerError`] if either cryptographic signature or canonical payload check fails.
    pub fn verify_signatures(
        &self,
        node_key: &PublicKey,
        roots: &TrustRoots,
    ) -> Result<(), LedgerError> {
        if self.node_envelope.payload_type != payload_type::CHECKPOINT {
            return Err(LedgerError::WrongPayloadType);
        }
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
            if ledger_countersignature.payload_type != payload_type::CHECKPOINT {
                return Err(LedgerError::WrongPayloadType);
            }
            let resolve_root = |id: &KeyId| {
                roots
                    .roots_for(RootKeyClass::LedgerCheckpoint, *countersigned_at)
                    .find(|r| r.key.key_id() == *id)
                    .map(|r| r.key.clone())
            };
            let verified_ledger = dsse::verify(
                ledger_countersignature,
                &resolve_root,
                MAX_AUDIT_ENVELOPE_BYTES,
            )
            .map_err(|e| LedgerError::InvalidCountersignature(e.to_string()))?;
            if verified_ledger.payload() != canonical {
                return Err(LedgerError::NonCanonicalPayload);
            }
        }
        Ok(())
    }
}

/// Lifecycle state of a node's stream to the Audit Ledger (`OBS-064`, `OBS-065`).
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

/// Record of an unflushed stream disconnect in a node's receipt chain (`OBS-065`, `OBS-066`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainGap {
    /// Node whose stream ended without a graceful flush.
    pub node_id: SpiffeId,
    /// Last contiguous sequence number the ledger held when the stream dropped (`0` if none).
    pub after_seq: u64,
    /// Timestamp when the unflushed disconnect was detected.
    pub detected_at: UnixMillis,
    /// Current status of the gap (`Open` or `ClosedByVerifiedSpool`).
    pub status: GapStatus,
}

/// Alert raised when a node's checkpoint lag exceeds [`CHECKPOINT_LAG_ALERT`] (`30 s`, `OBS-086`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LagAlert {
    /// Lagging node identity.
    pub node_id: SpiffeId,
    /// Measured lag in milliseconds since the last checkpoint (or enrolment if none arrived yet).
    pub lag_ms: u64,
    /// Highest contiguous receipt sequence held for `node_id`.
    pub highest_receipt_seq: u64,
}

/// Exportable evidence pack for a time window (`OBS-066`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidencePack {
    /// Start of the export window (inclusive).
    pub window_start: UnixMillis,
    /// End of the export window (inclusive).
    pub window_end: UnixMillis,
    /// Verified receipts per node whose decision timestamp lies inside `[window_start, window_end]`.
    pub receipts_by_node: BTreeMap<SpiffeId, Vec<ReceiptEnvelopePayload>>,
    /// Checkpoints per node received or signed inside `[window_start, window_end]`.
    pub checkpoints_by_node: BTreeMap<SpiffeId, Vec<CountersignedCheckpoint>>,
    /// Every [`ChainGap`] recorded for any node up through `window_end` (`OBS-066`).
    pub gaps: Vec<ChainGap>,
}

/// Errors returned by [`AuditLedger`] operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LedgerError {
    /// Unknown or unenrolled node SPIFFE ID (`OBS-074`, `OBS-087`).
    #[error("node `{0}` has no enrolled audit key in the Audit Ledger")]
    UnenrolledNode(SpiffeId),
    /// Node certificate chain failed verification against `TrustRoots`.
    #[error("node certificate chain failed verification: {0}")]
    InvalidNodeChain(#[from] CertificateError),
    /// Certified key has the wrong `WorkingKeyClass` or non-Ed25519 algorithm.
    #[error("node audit key must be WorkingKeyClass::NodeAudit with Ed25519")]
    WrongKeyAlgorithm,
    /// DSSE payload type does not match `RECEIPT` or `CHECKPOINT`.
    #[error("unexpected DSSE payload type")]
    WrongPayloadType,
    /// Envelope does not carry a single valid signature from the node's enrolled audit key (`OBS-068`, `OBS-087`).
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
    /// Node has an open unflushed gap (`OBS-065`) that must be resolved via `recover_spool_gap` before appending further live receipts.
    #[error("node `{0}` has an open chain gap awaiting spool recovery")]
    OpenGapBlocksLiveAppend(SpiffeId),
    /// No open chain gap exists for `node_id`.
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
    /// Checkpoint `merkle_root` or `last_receipt_link_hash` disagrees with the node's verified chain (`OBS-073`, `OBS-067`).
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
    /// Underlying RFC 6962 Merkle proof error.
    #[error(transparent)]
    Merkle(#[from] MerkleError),
}

#[derive(Debug, Clone)]
struct VerifiedStoredReceipt {
    payload: ReceiptEnvelopePayload,
    canonical_payload_bytes: Vec<u8>,
    link_hash: Sha256Digest,
}

#[derive(Debug, Clone)]
struct NodeLedgerState {
    chain: NodeChain,
    enrolled_at: UnixMillis,
    public_key: PublicKey,
    stream_state: NodeStreamState,
    receipts: Vec<VerifiedStoredReceipt>,
    merkle: MerkleTree,
    checkpoints: Vec<CountersignedCheckpoint>,
    gaps: Vec<ChainGap>,
}

/// Stateful, fail-closed Audit Ledger (`RMP-036`, `OBS-037..040`, `OBS-064..075`, `OBS-084..087`).
#[derive(Debug, Clone)]
pub struct AuditLedger {
    ledger_identity: SpiffeId,
    nodes: BTreeMap<SpiffeId, NodeLedgerState>,
}

impl AuditLedger {
    /// Creates an empty [`AuditLedger`] running under `ledger_identity` (used as the caller for
    /// [`RootKeyClass::LedgerCheckpoint`] in [`KeyManager`]).
    #[must_use]
    pub fn new(ledger_identity: SpiffeId) -> Self {
        Self {
            ledger_identity,
            nodes: BTreeMap::new(),
        }
    }

    /// Registers or rotates a node's verified [`NodeChain`] (`WorkingKeyClass::NodeAudit`, Ed25519).
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `chain` fails [`verify_node_chain`] against `roots` at `as_of`
    /// or is not an Ed25519 `NodeAudit` key.
    pub fn register_node_chain(
        &mut self,
        chain: NodeChain,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<CertifiedKey, LedgerError> {
        let certified = verify_node_chain(&chain, roots, as_of)?;
        if certified.class() != WorkingKeyClass::NodeAudit
            || certified.public_key().algorithm() != SignatureAlgorithm::Ed25519
        {
            return Err(LedgerError::WrongKeyAlgorithm);
        }
        let subject = certified.subject().clone();
        let pub_key = certified.public_key().clone();

        match self.nodes.get_mut(&subject) {
            Some(existing) => {
                existing.chain = chain;
                existing.public_key = pub_key;
                if existing.stream_state == NodeStreamState::FlushedClosed {
                    existing.stream_state = NodeStreamState::Connected;
                }
            }
            None => {
                self.nodes.insert(
                    subject,
                    NodeLedgerState {
                        chain,
                        enrolled_at: as_of,
                        public_key: pub_key,
                        stream_state: NodeStreamState::Connected,
                        receipts: Vec::new(),
                        merkle: MerkleTree::new(),
                        checkpoints: Vec::new(),
                        gaps: Vec::new(),
                    },
                );
            }
        }
        Ok(certified)
    }

    /// Verifies and appends one [`SignedReceipt`] to its node's chain (`OBS-037..039`, `OBS-068`, `OBS-074`, `OBS-087`).
    ///
    /// Returns `(seq, link_hash)` on success. Notice that `verify_node_chain` is evaluated as of
    /// `as_of`, which succeeds across 1-hour SVID rotations for the full node-certificate lifetime (`OBS-071`).
    ///
    /// # Errors
    /// Returns [`LedgerError`] and mutates nothing if the node is unenrolled, has an open gap,
    /// uses another node's key, breaks `seq` or `prev_receipt_hash`, or fails canonical/hash checks.
    pub fn append_receipt(
        &mut self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<(u64, Sha256Digest), LedgerError> {
        let parsed = self.verify_receipt_against_enrolled_node(signed, roots, as_of)?;
        let node_id = parsed.payload.body.node_id.clone();

        let state = self
            .nodes
            .get_mut(&node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;

        if state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open))
        {
            return Err(LedgerError::OpenGapBlocksLiveAppend(node_id));
        }

        let expected_seq = u64::try_from(state.receipts.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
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

        // If a checkpoint covering >= expected_seq was already recorded, verify consistency with it!
        let mut candidate_tree = state.merkle.clone();
        candidate_tree.push_leaf(&parsed.canonical_payload_bytes);
        for cp in &state.checkpoints {
            if cp.payload.tree_size == expected_seq
                && (candidate_tree.root() != cp.payload.merkle_root
                    || cp.payload.last_receipt_link_hash != Some(parsed.link_hash))
            {
                return Err(LedgerError::CheckpointRootMismatch {
                    node_id,
                    tree_size: expected_seq,
                });
            }
        }

        let link_hash = parsed.link_hash;
        state.merkle = candidate_tree;
        state.receipts.push(parsed);
        state.stream_state = NodeStreamState::Connected;
        Ok((expected_seq, link_hash))
    }

    fn verify_receipt_against_enrolled_node(
        &self,
        signed: &SignedReceipt,
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<VerifiedStoredReceipt, LedgerError> {
        if signed.envelope.payload_type != payload_type::RECEIPT {
            return Err(LedgerError::WrongPayloadType);
        }
        if signed.envelope.signatures.len() != 1 {
            return Err(LedgerError::InvalidSignature(
                "receipt envelope must carry exactly 1 signature".to_owned(),
            ));
        }

        // Parse strictly first only to locate the claimed `node_id`, then verify signature BEFORE trusting any field.
        let untrusted_payload: ReceiptEnvelopePayload =
            parse_as(&signed.envelope.payload, &JSON_LIMITS)
                .map_err(|_| LedgerError::NonCanonicalPayload)?;
        let node_id = &untrusted_payload.body.node_id;

        let state = self
            .nodes
            .get(node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;

        let certified = verify_node_chain(&state.chain, roots, as_of)?;
        if certified.subject() != node_id {
            return Err(LedgerError::InvalidSignature(
                "node chain subject mismatch".to_owned(),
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

        let recomputed_body_hash = untrusted_payload.body.canonical_hash()?;
        if untrusted_payload.receipt_hash != recomputed_body_hash {
            return Err(LedgerError::ReceiptHashMismatch {
                node_id: node_id.clone(),
                seq: untrusted_payload.body.seq,
            });
        }

        let link_hash = sha256(&reencoded);
        Ok(VerifiedStoredReceipt {
            payload: untrusted_payload,
            canonical_payload_bytes: reencoded,
            link_hash,
        })
    }

    /// Verifies a node-signed RFC 6962 Merkle checkpoint, checks consistency against prior
    /// checkpoints and stored receipts, marks late arrival (`OBS-085`), and countersigns with
    /// [`RootKeyClass::LedgerCheckpoint`] via `key_manager` (`OBS-072..075`).
    ///
    /// If `key_manager` returns [`KeyManagerError::Unavailable`], the verified checkpoint is stored
    /// as [`CheckpointStatus::PendingCountersignature`] and can be countersigned when the Key
    /// Manager recovers via [`Self::countersign_pending_checkpoints`] (`OBS-075` note).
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
        if checkpoint.envelope.payload_type != payload_type::CHECKPOINT {
            return Err(LedgerError::WrongPayloadType);
        }
        if checkpoint.envelope.signatures.len() != 1 {
            return Err(LedgerError::InvalidSignature(
                "checkpoint envelope must carry exactly 1 node signature".to_owned(),
            ));
        }

        let parsed: CheckpointPayload = parse_as(&checkpoint.envelope.payload, &JSON_LIMITS)
            .map_err(|_| LedgerError::NonCanonicalPayload)?;
        if parsed.schema != CHECKPOINT_SCHEMA {
            return Err(LedgerError::InvalidSchema);
        }
        let node_id = parsed.node_id.clone();

        let state = self
            .nodes
            .get(&node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;

        let certified = verify_node_chain(&state.chain, roots, received_at)?;
        let expected_kid = certified.key_id();
        let resolve = |id: &KeyId| (*id == expected_kid).then(|| certified.public_key().clone());
        let verified = dsse::verify(&checkpoint.envelope, &resolve, MAX_AUDIT_ENVELOPE_BYTES)
            .map_err(|e| LedgerError::InvalidSignature(e.to_string()))?;

        let canonical = canonical_bytes_of(&parsed)
            .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
        if verified.payload() != canonical {
            return Err(LedgerError::NonCanonicalPayload);
        }

        let expected_cp_seq = u64::try_from(state.checkpoints.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        if parsed.checkpoint_seq != expected_cp_seq {
            return Err(LedgerError::InvalidCheckpointSequence {
                expected: expected_cp_seq,
                got: parsed.checkpoint_seq,
            });
        }

        // Split-view & monotonic tree_size check against prior checkpoints.
        if let Some(prev_cp) = state.checkpoints.last() {
            if parsed.tree_size < prev_cp.payload.tree_size {
                return Err(LedgerError::SplitViewDetected {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
            if parsed.tree_size == prev_cp.payload.tree_size
                && parsed.merkle_root != prev_cp.payload.merkle_root
            {
                return Err(LedgerError::SplitViewDetected {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
        }

        // Verify against our local Merkle tree whenever the ledger already holds `>= tree_size` receipts!
        let current_len = state.merkle.len();
        if parsed.tree_size <= current_len {
            let expected_root = state.merkle.root_at(parsed.tree_size)?;
            if parsed.merkle_root != expected_root {
                return Err(LedgerError::CheckpointRootMismatch {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
            let expected_link = if parsed.tree_size == 0 {
                None
            } else {
                let idx = usize::try_from(parsed.tree_size.saturating_sub(1)).unwrap_or(usize::MAX);
                state.receipts.get(idx).map(|r| r.link_hash)
            };
            if parsed.last_receipt_link_hash != expected_link {
                return Err(LedgerError::CheckpointRootMismatch {
                    node_id,
                    tree_size: parsed.tree_size,
                });
            }
            // Also verify RFC 6962 consistency proof from previous checkpoint when both <= current_len!
            if let Some(prev_cp) = state.checkpoints.last()
                && prev_cp.payload.tree_size <= parsed.tree_size
            {
                let cproof = state
                    .merkle
                    .consistency_proof(prev_cp.payload.tree_size, parsed.tree_size)?;
                verify_consistency_proof(
                    &cproof,
                    &prev_cp.payload.merkle_root,
                    &parsed.merkle_root,
                )
                .map_err(|_| LedgerError::SplitViewDetected {
                    node_id: node_id.clone(),
                    tree_size: parsed.tree_size,
                })?;
            }
        }

        // `OBS-085`: A checkpoint is late when `received_at` arrives after the NEXT checkpoint was due
        // (`reference_time + 2 * CHECKPOINT_INTERVAL` for the first checkpoint after enrolment, or
        // `prev_cp.signed_at + 2 * CHECKPOINT_INTERVAL`, i.e., strictly after `due + CHECKPOINT_INTERVAL`).
        let prev_time = state
            .checkpoints
            .last()
            .map_or(state.enrolled_at, |cp| cp.payload.signed_at);
        let next_due = prev_time
            .plus(CHECKPOINT_INTERVAL)
            .plus(CHECKPOINT_INTERVAL);
        let arrived_late = received_at >= next_due;

        let status =
            try_countersign_bytes(&self.ledger_identity, key_manager, &canonical, received_at)?;

        let record = CountersignedCheckpoint {
            payload: parsed,
            node_envelope: checkpoint.envelope.clone(),
            received_at,
            arrived_late,
            status,
        };

        let state_mut = self
            .nodes
            .get_mut(&node_id)
            .ok_or(LedgerError::UnenrolledNode(node_id))?;
        state_mut.checkpoints.push(record.clone());
        Ok(record)
    }

    /// Retries countersigning any checkpoints in [`CheckpointStatus::PendingCountersignature`] once
    /// the Key Manager returns (`OBS-075`). Returns the number of newly countersigned checkpoints.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if the Key Manager refuses access or fails.
    pub fn countersign_pending_checkpoints(
        &mut self,
        key_manager: &dyn KeyManager,
        as_of: UnixMillis,
    ) -> Result<usize, LedgerError> {
        let mut count: usize = 0;
        for state in self.nodes.values_mut() {
            for cp in &mut state.checkpoints {
                if matches!(cp.status, CheckpointStatus::PendingCountersignature) {
                    let canonical = canonical_bytes_of(&cp.payload)
                        .map_err(|e| LedgerError::CanonicalEncoding(e.to_string()))?;
                    let new_status = try_countersign_bytes(
                        &self.ledger_identity,
                        key_manager,
                        &canonical,
                        as_of,
                    )?;
                    if matches!(new_status, CheckpointStatus::Countersigned { .. }) {
                        cp.status = new_status;
                        count = count.saturating_add(1);
                    }
                }
            }
        }
        Ok(count)
    }

    /// Marks a node's stream as cleanly flushed and closed (`OBS-064`). Records zero gaps.
    ///
    /// # Errors
    /// Returns [`LedgerError::UnenrolledNode`] if `node_id` is unknown, or
    /// [`LedgerError::OpenGapBlocksLiveAppend`] if an open gap already exists.
    pub fn close_stream_flushed(&mut self, node_id: &SpiffeId) -> Result<(), LedgerError> {
        let state = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;
        if state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open))
        {
            return Err(LedgerError::OpenGapBlocksLiveAppend(node_id.clone()));
        }
        state.stream_state = NodeStreamState::FlushedClosed;
        Ok(())
    }

    /// Marks a node's stream as ended without a flush, recording an open [`ChainGap`] after its
    /// last received receipt (`OBS-065`).
    ///
    /// # Errors
    /// Returns [`LedgerError::UnenrolledNode`] if `node_id` is unknown.
    pub fn mark_unflushed_disconnect(
        &mut self,
        node_id: &SpiffeId,
        detected_at: UnixMillis,
    ) -> Result<ChainGap, LedgerError> {
        let state = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;
        let after_seq = u64::try_from(state.receipts.len()).unwrap_or(u64::MAX);
        let gap = ChainGap {
            node_id: node_id.clone(),
            after_seq,
            detected_at,
            status: GapStatus::Open,
        };
        state.stream_state = NodeStreamState::DisconnectedWithGap;
        state.gaps.push(gap.clone());
        Ok(gap)
    }

    /// Closes an open [`ChainGap`] using receipts recovered from the node's local spool **only**
    /// if every receipt verifies against the node's enrolled key, continues `seq` and
    /// `prev_receipt_hash` without holes, AND matches every stored node checkpoint (`OBS-067`).
    ///
    /// Atomic: if any receipt or checkpoint root check fails, the ledger's chain and open gap
    /// remain completely unchanged.
    ///
    /// # Errors
    /// Returns [`LedgerError`] on missing open gap, signature/hash/sequence failure, or checkpoint
    /// root mismatch.
    pub fn recover_spool_gap(
        &mut self,
        node_id: &SpiffeId,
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

        // Verify all recovered receipts first without mutating state.
        let mut verified_batch = Vec::with_capacity(recovered_receipts.len());
        for signed in recovered_receipts {
            let parsed = self.verify_receipt_against_enrolled_node(signed, roots, as_of)?;
            if &parsed.payload.body.node_id != node_id {
                return Err(LedgerError::InvalidSignature(
                    "recovered receipt belongs to a different node".to_owned(),
                ));
            }
            verified_batch.push(parsed);
        }

        let state = self
            .nodes
            .get_mut(node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;

        let has_open_gap = state
            .gaps
            .iter()
            .any(|g| matches!(g.status, GapStatus::Open));
        if !has_open_gap {
            return Err(LedgerError::NoOpenGap(node_id.clone()));
        }

        let mut next_seq = u64::try_from(state.receipts.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut prev_link = state.receipts.last().map(|r| r.link_hash);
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
                    node_id: node_id.clone(),
                    seq: next_seq,
                });
            }
            candidate_tree.push_leaf(&item.canonical_payload_bytes);
            prev_link = Some(item.link_hash);
            next_seq = next_seq.saturating_add(1);
        }

        // Check every checkpoint covered by the recovered prefix (`OBS-067`)!
        let new_total = candidate_tree.len();
        for cp in &state.checkpoints {
            if cp.payload.tree_size <= new_total {
                let root_at_cp = candidate_tree.root_at(cp.payload.tree_size)?;
                if root_at_cp != cp.payload.merkle_root {
                    return Err(LedgerError::CheckpointRootMismatch {
                        node_id: node_id.clone(),
                        tree_size: cp.payload.tree_size,
                    });
                }
            } else {
                // Recovered spool stopped short of a checkpoint the node already signed!
                return Err(LedgerError::CheckpointRootMismatch {
                    node_id: node_id.clone(),
                    tree_size: cp.payload.tree_size,
                });
            }
        }

        // Commit atomically!
        state.merkle = candidate_tree;
        state.receipts.extend(verified_batch);
        state.stream_state = NodeStreamState::Connected;

        let recovered_through_seq = new_total;
        let mut closed_gap = None;
        for gap in state.gaps.iter_mut().rev() {
            if matches!(gap.status, GapStatus::Open) {
                gap.status = GapStatus::ClosedByVerifiedSpool {
                    recovered_through_seq,
                    closed_at: as_of,
                };
                closed_gap = Some(gap.clone());
                break;
            }
        }
        closed_gap.ok_or_else(|| LedgerError::NoOpenGap(node_id.clone()))
    }

    /// Evaluates checkpoint lag across all enrolled nodes (`OBS-084`, `OBS-086`), emitting a
    /// [`LagAlert`] for every node whose lag since its last checkpoint (or enrolment) strictly
    /// exceeds [`CHECKPOINT_LAG_ALERT`] (`30 s`).
    #[must_use]
    pub fn evaluate_checkpoint_lag(&self, now: UnixMillis) -> Vec<LagAlert> {
        let threshold_ms = u64::try_from(CHECKPOINT_LAG_ALERT.as_millis()).unwrap_or(30_000);
        let mut alerts = Vec::new();
        for (node_id, state) in &self.nodes {
            let last_cp_time = state
                .checkpoints
                .last()
                .map_or(state.enrolled_at, |cp| cp.received_at);
            let lag_dur = now.since(last_cp_time);
            let lag_ms = u64::try_from(lag_dur.as_millis()).unwrap_or(u64::MAX);
            if lag_ms > threshold_ms {
                alerts.push(LagAlert {
                    node_id: node_id.clone(),
                    lag_ms,
                    highest_receipt_seq: u64::try_from(state.receipts.len()).unwrap_or(u64::MAX),
                });
            }
        }
        alerts
    }

    /// Builds an RFC 6962 [`InclusionProof`] for 1-based receipt `seq` of `node_id` at `tree_size`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `node_id` is unknown or `seq` / `tree_size` is out of bounds.
    pub fn receipt_inclusion_proof(
        &self,
        node_id: &SpiffeId,
        seq: u64,
        tree_size: u64,
    ) -> Result<(InclusionProof, Vec<u8>), LedgerError> {
        let state = self
            .nodes
            .get(node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;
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

    /// Builds an RFC 6962 [`ConsistencyProof`] between `first_size` and `second_size` for `node_id`.
    ///
    /// # Errors
    /// Returns [`LedgerError`] if `node_id` is unknown or sizes are out of range.
    pub fn checkpoint_consistency_proof(
        &self,
        node_id: &SpiffeId,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, LedgerError> {
        let state = self
            .nodes
            .get(node_id)
            .ok_or_else(|| LedgerError::UnenrolledNode(node_id.clone()))?;
        Ok(state.merkle.consistency_proof(first_size, second_size)?)
    }

    /// Exports an [`EvidencePack`] covering `[window_start, window_end]`, including every recorded
    /// [`ChainGap`] (`OBS-066`).
    #[must_use]
    pub fn export_evidence_pack(
        &self,
        window_start: UnixMillis,
        window_end: UnixMillis,
    ) -> EvidencePack {
        let mut receipts_by_node = BTreeMap::new();
        let mut checkpoints_by_node = BTreeMap::new();
        let mut gaps = Vec::new();

        for (node_id, state) in &self.nodes {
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
                receipts_by_node.insert(node_id.clone(), matching_receipts);
            }

            let matching_cps: Vec<CountersignedCheckpoint> = state
                .checkpoints
                .iter()
                .filter(|cp| window_start <= cp.received_at && cp.received_at <= window_end)
                .cloned()
                .collect();
            if !matching_cps.is_empty() {
                checkpoints_by_node.insert(node_id.clone(), matching_cps);
            }

            for gap in &state.gaps {
                if gap.detected_at <= window_end {
                    gaps.push(gap.clone());
                }
            }
        }

        EvidencePack {
            window_start,
            window_end,
            receipts_by_node,
            checkpoints_by_node,
            gaps,
        }
    }

    /// Returns the number of verified contiguous receipts currently stored for `node_id`.
    #[must_use]
    pub fn chain_len(&self, node_id: &SpiffeId) -> u64 {
        self.nodes
            .get(node_id)
            .map_or(0, |s| u64::try_from(s.receipts.len()).unwrap_or(u64::MAX))
    }

    /// Computes the current RFC 6962 Merkle root of `node_id`'s stored receipt chain.
    #[must_use]
    pub fn current_merkle_root(&self, node_id: &SpiffeId) -> Option<Sha256Digest> {
        self.nodes.get(node_id).map(|s| s.merkle.root())
    }

    /// Returns all [`OperationId`]s referenced by verified receipts across all nodes.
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

    /// Returns all minted token [`Jti`]s recorded in verified receipts across all nodes.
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

    /// Returns all stored checkpoints for `node_id`.
    #[must_use]
    pub fn checkpoints(&self, node_id: &SpiffeId) -> &[CountersignedCheckpoint] {
        self.nodes
            .get(node_id)
            .map_or(&[], |s| s.checkpoints.as_slice())
    }

    /// Returns all recorded gaps for `node_id`.
    #[must_use]
    pub fn gaps(&self, node_id: &SpiffeId) -> &[ChainGap] {
        self.nodes.get(node_id).map_or(&[], |s| s.gaps.as_slice())
    }
}

fn try_countersign_bytes(
    ledger_identity: &SpiffeId,
    key_manager: &dyn KeyManager,
    canonical_payload: &[u8],
    countersigned_at: UnixMillis,
) -> Result<CheckpointStatus, LedgerError> {
    let root_signer =
        match RootSigner::new(key_manager, RootKeyClass::LedgerCheckpoint, ledger_identity) {
            Ok(s) => s,
            Err(KeyManagerError::Unavailable) => {
                return Ok(CheckpointStatus::PendingCountersignature);
            }
            Err(other) => return Err(LedgerError::KeyManager(other)),
        };

    match dsse::sign(payload_type::CHECKPOINT, canonical_payload, &[&root_signer]) {
        Ok(ledger_countersignature) => Ok(CheckpointStatus::Countersigned {
            ledger_countersignature,
            countersigned_at,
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
