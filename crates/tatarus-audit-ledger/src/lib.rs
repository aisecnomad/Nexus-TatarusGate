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
//!    numbers, `prev_receipt_hash` linkage, and cross-node confinement (Node A's key can never
//!    append, replace, or truncate in Node B's chain).
//! 3. **Computes RFC 6962 Merkle trees (`0x00` leaf / `0x01` inner domain separation), inclusion
//!    proofs, and consistency proofs** ([`merkle`], `OBS-073`), detectar split-view equivocation,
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
//! 6. **Keeps the ledger on disk** ([`store`]): [`PersistentLedger`] journals every change the
//!    ledger admits on [`tatarus_wal::FramedLog`] and acknowledges it only once `fdatasync` has
//!    returned; opening the directory again replays the journal through the same admission
//!    paths, repairs one torn trailing record and refuses any other damage, as the Receipt WAL
//!    does. [`export`] defines the wire form of one replica's chain, [`ChainExport`], that the
//!    Go controller verifies with the same rules (ADR 0009, amendment of 2026-12-09).
//! 7. **Bounds what one replica may hold** ([`ReplicaLimits`], `CCA-050`): receipts and
//!    checkpoints are counted per replica, a checkpoint may run only so far ahead of the receipts
//!    the ledger has stored and only so many may wait for them, and an operator can set aside
//!    ([`AuditLedger::quarantine_checkpoints`]) named checkpoints whose receipts never verified,
//!    under a ledger-signed statement that records who ordered it and when, keeping them as
//!    evidence in the [`EvidencePack`] while the chain goes on.
//!
//! # Security Invariants
//!
//! - **No `unsafe`, no panics, no lossy casts.** Enforced by workspace clippy/rust lints.
//! - **No ambient clock or keys.** Every verification and reconciliation function takes explicit
//!   [`tatarus_core::UnixMillis`] and pinned [`tatarus_trust::TrustRoots`]. The ledger signs only
//!   through the [`tatarus_crypto::KeyHandle`] it was built with ([`AuditLedger::new`],
//!   [`PersistentLedger::open`]), bound to the ledger's workload when the process is assembled;
//!   no method takes a key manager or names a caller.
//! - **Atomic fail-closed state transitions.** Rejected receipts, equivocated checkpoints, and
//!   tampered spool recoveries leave the ledger's stored chain and gap state untouched.

pub mod chain;
pub mod enrolment;
pub mod export;
pub mod merkle;
pub mod reconcile_bridge;
pub mod store;

pub use chain::{
    AuditLedger, CHECKPOINT_SCHEMA, ChainGap, CheckpointPayload, CheckpointStatus,
    CountersignedCheckpoint, EvidencePack, GapStatus, LEDGER_COUNTERSIGNATURE_PAYLOAD_TYPE,
    LEDGER_COUNTERSIGNATURE_SCHEMA, LEDGER_QUARANTINE_PAYLOAD_TYPE, LEDGER_QUARANTINE_SCHEMA,
    LagAlert, LedgerCountersignaturePayload, LedgerError, LedgerQuarantinePayload,
    MAX_RECEIPT_CLOCK_SKEW, NodeInstanceId, NodeStreamState, QuarantineRefusal,
    QuarantinedCheckpoint, RECEIPT_SCHEMA, ReceiptBody, ReceiptDecision, ReceiptEnvelopePayload,
    ReplicaLimits, SignedCheckpoint, SignedReceipt,
};
pub use enrolment::{
    AuditKeyEnrolmentRequest, EnrolledNodeAuditKey, EnrolmentError, VerifiedSvidAttestation,
    enrol_node_audit_key, sign_enrolment_request,
};
pub use export::{
    CHAIN_EXPORT_SCHEMA, ChainExport, ChainSummary, receipt_link_hash, verify_chain_export,
};
pub use merkle::{
    ConsistencyProof, INNER_DOMAIN_PREFIX, InclusionProof, LEAF_DOMAIN_PREFIX, MerkleError,
    MerkleTree, compute_root, empty_tree_root, hash_inner, hash_leaf, verify_consistency_proof,
    verify_inclusion_proof,
};
pub use reconcile_bridge::{
    AuditAlert, AuditAlertKind, LedgerReconciliationReport, reconcile_ledger_and_wal,
};
pub use store::{PersistentLedger, default_journal_options};
