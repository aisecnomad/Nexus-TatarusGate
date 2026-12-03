//! Signed, hash-chained receipts, Merkle checkpoints and dispatch records
//! (spec: *Observability and audit*; *Request lifecycle*, gate 7 and 8).
//!
//! Every decision produces a receipt. A node chains its receipts (each body
//! names the hash of the previous one), signs each with its Ed25519 audit key,
//! and commits to the chain with a signed Merkle checkpoint every 10 seconds.
//! The construction is Nexus-Symbiote's `runtime-receipt/v1` construction
//! (RFC 8785 body, `sha256:` hash, signing prefix `schema\n`, RFC 6962 Merkle
//! prefixes, genesis of 64 zeros) under the schema id
//! `tatarusgate/receipt/v1`; [`v1::V1Projector`] writes a parallel chain that
//! Symbiote's own verifier accepts.

mod body;
mod chain;
mod checkpoint;
mod dispatch;
mod merkle;
mod time;
mod v1;

use std::fmt;

pub use body::{
    ApprovalMode, Assurance, EnforcementMode, Event, GENESIS_HASH, InspectionDepth, Outcome,
    ReceiptFields, SCHEMA_VERSION,
};
pub use chain::{
    ChainReport, ChainStart, ChainWriter, KeyRing, MAX_RECEIPT_LINE_BYTES, SignedReceipt,
    body_field_count, verify_chain,
};
pub use checkpoint::{
    CHECKPOINT_INTERVAL_MS, CHECKPOINT_SCHEMA, Checkpoint, chain_matches_checkpoint,
    sign_checkpoint, verify_checkpoint,
};
pub use dispatch::{
    CloseError, DispatchIntent, Finding, MintHold, MintRecord, OpenOperations, RECONCILE_GRACE_MS,
    Resolution, reconcile,
};
pub use merkle::{MerkleFrontier, empty_root, leaf_hash, merkle_root};
pub use time::rfc3339_millis;
pub use v1::{V1_SCHEMA, V1Projector};

/// A receipt could not be produced or verified.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReceiptError {
    /// A field value has no canonical encoding.
    Encoding,
    /// Shape or field-set violation.
    Malformed(&'static str),
    /// A signature did not verify or its key is not trusted.
    BadSignature,
}

impl fmt::Display for ReceiptError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Encoding => f.write_str("receipt value cannot be encoded"),
            Self::Malformed(why) => write!(f, "malformed receipt: {why}"),
            Self::BadSignature => f.write_str("receipt signature did not verify"),
        }
    }
}

impl std::error::Error for ReceiptError {}
