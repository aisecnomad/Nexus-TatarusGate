//! The Audit Ledger of Nexus TatarusGate: an append-only Merkle hash tree
//! with signed checkpoints, inclusion proofs and consistency proofs.
//!
//! The architecture requires that every decision receipt is independently
//! verifiable and that the set of receipts cannot be silently changed after
//! the fact. This crate builds the structure that makes both promises
//! concrete: a Merkle tree whose leaves are receipt digests, whose
//! checkpoints are signed statements, and whose proofs a third party can
//! verify without the full tree.
//!
//! # RFC 6962 hash domain separation
//!
//! Leaf hashes and interior hashes use different domain-separation prefixes
//! so that a proof path computed from one cannot be confused with the other.
//! The convention follows RFC 6962 section 2:
//!
//! * **Leaf**: `SHA-256(0x00 || data)`
//! * **Node**: `SHA-256(0x01 || left || right)`
//!
//! An empty tree has a defined root (the SHA-256 of the empty string).
//!
//! # Proofs
//!
//! An [`InclusionProof`] proves that a specific leaf is at a given index in
//! a tree of a given size. A [`ConsistencyProof`] proves that the tree at
//! one size is a prefix of the tree at a larger size. Both are verified
//! without the full tree.
//!
//! # Checkpoints
//!
//! A [`Checkpoint`] is a signed snapshot of the tree state: the size and
//! the root hash. The signer is the Audit Ledger's key (held in the key
//! manager). A [`VerifiedCheckpoint`] is produced only by verifying a
//! checkpoint under a known public key, so code that holds one cannot have
//! skipped the check.
//!
//! # What this crate does not do
//!
//! It does not open sockets, talk to replicas, read the clock, or touch the
//! filesystem. The tree is in memory. Persistence and replication are the
//! caller's concern. It does not verify receipt signatures; it takes leaf
//! data as opaque bytes and hashes them.

mod checkpoint;
mod ledger;
mod merkle;
mod proof;

pub use checkpoint::{Checkpoint, CheckpointError, VerifiedCheckpoint};
pub use ledger::{AuditLedger, LeafIndex};
pub use merkle::MerkleTree;
pub use proof::{ConsistencyProof, InclusionProof, ProofError};
