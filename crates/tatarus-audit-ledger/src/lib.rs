//! The Audit Ledger of Nexus TatarusGate (`RMP-036`, `OBS-037..040`, `OBS-051`, `OBS-065..087`).
//!
//! Every enforcement point and Engine node maintains an append-only, Ed25519-signed chain of
//! decision receipts and signs an RFC 6962 Merkle checkpoint over its chain every 10 seconds
//! ([`tatarus_core::limits::audit::CHECKPOINT_INTERVAL`]). The Audit Ledger:
//!
//! 1. **Enrols per-node Ed25519 audit keys attested by the node's SVID** ([`enrolment`],
//!    `OBS-068..071`), refusing non-Ed25519 keys, expired or mismatched workload SVIDs, and any
//!    attempt to reuse the short-lived SVID key itself as the receipt signing key.
//! 2. **Verifies each node's RFC 8785 canonical receipt hash chain in strict isolation**
//!    ([`chain`], `OBS-037..040`, `OBS-068`, `OBS-074`, `OBS-087`), ensuring contiguous sequence
//!    numbers, `prev_receipt_hash` linkage, timestamps that never decrease along a stream, audit
//!    keys used in rotation order so a retired key cannot sign behind its successor (`T-017`),
//!    and cross-node confinement (Node A's key can never append, replace, or truncate in Node
//!    B's chain).
//! 3. **Computes RFC 6962 Merkle trees (`0x00` leaf / `0x01` inner domain separation), inclusion
//!    proofs, and consistency proofs** ([`merkle`], `OBS-073`), detecting split-view equivocation,
//!    marking late checkpoints (`OBS-085`), raising lag alerts past 30 seconds (`OBS-086`), and
//!    countersigning verified checkpoints with [`tatarus_crypto::RootKeyClass::LedgerCheckpoint`]
//!    inside the Key Manager (`OBS-075`) while queueing pending checkpoints cleanly if the Key
//!    Manager is temporarily unavailable. The countersignature is a statement of the ledger's own
//!    ([`LedgerCountersignaturePayload`]) that binds the node's checkpoint and signature together
//!    with the arrival time, the late-arrival mark and the signing instant, so the stored record
//!    and the exported evidence pack carry tamper-evident arrival evidence.
//! 4. **Records unflushed stream disconnects as explicit chain gaps** (`OBS-065`), lists every gap
//!    in exported evidence packs (`OBS-066`), and closes gaps from recovered spool receipts **only**
//!    when they verify against both the node's hash chain and its signed Merkle checkpoints
//!    (`OBS-067`).
//! 5. **Reconciles Audit Ledger receipts against the Token Service mint log and Receipt WAL
//!    dispatch intents** ([`reconcile_bridge`], `OBS-051`, `OBS-076..081`), delegating operation
//!    joins to [`tatarus_wal::reconcile()`] and raising structured alerts for unexplained tokens,
//!    unreceipted requests, unclosed intents, and unverified records.
//! 6. **Bounds what one replica may hold** ([`ReplicaLimits`], `CCA-050`): receipts and
//!    checkpoints are counted per replica, a checkpoint may run only so far ahead of the receipts
//!    the ledger has stored and only so many may wait for them, and an operator can set aside
//!    ([`AuditLedger::quarantine_checkpoints`]) named checkpoints whose receipts never verified,
//!    under a ledger-signed statement that records who ordered it and when, keeping them as
//!    evidence in the [`EvidencePack`] while the chain goes on.
//!
//! # Receipt producer contract (`T-017`)
//!
//! The ledger holds every `(node_id, pod_uid)` stream to two rules, on live and spooled receipts
//! alike:
//!
//! - a receipt's timestamp is never earlier than the timestamp of the receipt before it
//!   ([`LedgerError::ReceiptTimestampRegression`]); equal timestamps are accepted;
//! - once a key brought in by a rotation has signed a receipt, no key enrolled before it signs a
//!   later one ([`LedgerError::RetiredKeyAfterSuccessor`]).
//!
//! A receipt is signed before the ledger sees it, so the producer that signs a replica's
//! receipts (its receipt signer and spooler) **must**:
//!
//! 1. **Stamp at sequencing time.** When a receipt takes its `seq`, stamp it `max(now, last)`:
//!    `now` is the producer's clock reading for the decision the receipt records, and `last` is
//!    the timestamp of the receipt sequenced just before it in the same stream. A decision
//!    stamped when it is made and sequenced later goes back in time whenever two decisions are
//!    sequenced in the other order. [`ReceiptBody::timestamp`] therefore holds
//!    `max(decision time, previous timestamp)` (`OBS-012`).
//! 2. **Persist `last`.** Keep it durably with the spool and read it back after a restart, so a
//!    clock that stepped back in the meantime cannot regress the stream.
//! 3. **Switch keys at a single stream position.** From the first receipt a new key signs, sign
//!    every later receipt of the stream with that key or a newer one. Never sign with an older
//!    key afterwards, not even for a decision made before the rotation.
//! 4. **Sign with the successor once its time has come.** A retired key's validity window ends at
//!    its successor's `issued_at`. Once the stamp from rule 1 is at or after that instant, sign
//!    with the successor. A clock running ahead, by up to [`MAX_RECEIPT_CLOCK_SKEW`] on the live
//!    path, can get there before the wall clock does.
//! 5. **Never re-stamp a spooled receipt.** Spool replay sends the signed bytes as they are.
//!
//! **Recovery from a refusal.** The ledger cannot skip a position, so a refused receipt holds up
//! its stream until the producer replaces it:
//!
//! - **Live.** A refused live receipt can be re-signed at the same `seq` with a conforming
//!   timestamp and key. If a checkpoint the node already sent pins that position, an operator
//!   must first set it aside with [`AuditLedger::quarantine_checkpoints`].
//! - **Spooled.** A refused spooled receipt can never be recovered as signed. The receipts before
//!   it can be recovered as they are. The producer re-signs the refused receipt and every
//!   receipt after it in the spool (their links change too), after an operator has set aside any
//!   checkpoint that pinned the originals.
//!
//! Breaking rule 2 earns the same refusal as rule 1. Re-stamping a signed receipt (rule 5)
//! changes its bytes, so a stored checkpoint over it no longer matches
//! ([`LedgerError::CheckpointRootMismatch`]) and the receipt signed after it no longer links
//! ([`LedgerError::BrokenHashChain`]). `tests/producer_contract.rs` pins the refusals for rules
//! 1, 3 and 4 and the checkpoint mismatch, and walks both recovery paths.
//!
//! # Security Invariants
//!
//! - **No `unsafe`, no panics, no lossy casts.** Enforced by workspace clippy/rust lints.
//! - **No ambient clock or keys.** Every verification and reconciliation function takes explicit
//!   [`tatarus_core::UnixMillis`], pinned [`tatarus_trust::TrustRoots`], and [`tatarus_crypto::KeyManager`].
//! - **Atomic fail-closed state transitions.** Rejected receipts, equivocated checkpoints, and
//!   tampered spool recoveries leave the ledger's stored chain and gap state untouched.

pub mod chain;
pub mod enrolment;
pub mod merkle;
pub mod reconcile_bridge;

pub use chain::{
    AuditLedger, CHECKPOINT_SCHEMA, ChainGap, CheckpointPayload, CheckpointStatus,
    CountersignedCheckpoint, EvidencePack, GapStatus, LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE,
    LEDGER_COUNTERSIGNATURE_SCHEMA, LEDGER_QUARANTINE_PAYLOAD_TYPE, LEDGER_QUARANTINE_SCHEMA,
    LagAlert, LedgerCountersignaturePayload, LedgerError, LedgerQuarantinePayload,
    MAX_RECEIPT_CLOCK_SKEW, NodeInstanceId, NodeStreamState, QuarantineRefusal,
    QuarantinedCheckpoint, ReceiptBody, ReceiptDecision, ReceiptEnvelopePayload, ReplicaLimits,
    SignedCheckpoint, SignedReceipt,
};
pub use enrolment::{
    AuditKeyEnrolmentRequest, EnrolledNodeAuditKey, EnrolmentError, VerifiedSvidAttestation,
    enrol_node_audit_key, sign_enrolment_request,
};
pub use merkle::{
    ConsistencyProof, INNER_DOMAIN_PREFIX, InclusionProof, LEAF_DOMAIN_PREFIX, MerkleError,
    MerkleTree, compute_root, empty_tree_root, hash_inner, hash_leaf, verify_consistency_proof,
    verify_inclusion_proof,
};
pub use reconcile_bridge::{
    AuditAlert, AuditAlertKind, LedgerReconciliationReport, reconcile_ledger_and_wal,
};
