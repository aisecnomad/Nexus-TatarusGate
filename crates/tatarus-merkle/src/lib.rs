//! Merkle trees over SHA-256, as RFC 9162 section 2.1 defines them: the root of a
//! chain of receipts, a proof that one receipt is in the chain, and a proof that
//! a later chain extends an earlier one.
//!
//! A node signs a checkpoint every ten seconds that holds the length of its
//! chain and a root over the receipt hashes (ADR 0009). This crate computes that
//! root and the proofs. The checkpoint, its signature and the receipts are
//! elsewhere; there is no I/O, no clock and no randomness here.
//!
//! - [`leaf_hash`], [`node_hash`] and [`empty_root`] are the hash functions. A
//!   leaf and an interior node are hashed under different prefixes, so a node
//!   cannot be taken for a leaf.
//! - [`Tree`] holds the leaves in memory and makes roots and proofs.
//! - [`verify_inclusion`] and [`verify_consistency`] check a proof against roots
//!   the caller already trusts. They need no tree and no secret, so an auditor
//!   can run them offline.
//!
//! # What a proof does not do
//!
//! A proof shows that some hashes lead to a root. It does not show that the root
//! is the node's. The size and the root given to a verifier have to come together
//! from one checkpoint whose signature was checked against the node's enrolled
//! key: a proof is not bound to the size it was made for, and a root is bound to
//! a size by nothing but the checkpoint. The leaf hash has to be computed by the
//! verifier from the data it is checking. The functions say so where it matters.
//!
//! Hashes here are public values and are compared with `==`.

mod error;
mod hash;
mod proof;
mod tree;

pub use error::{ProofError, TreeFull};
pub use hash::{empty_root, leaf_hash, node_hash};
pub use proof::{verify_consistency, verify_inclusion};
pub use tree::Tree;

/// The largest number of leaves a tree may hold, and the largest size or index a
/// proof may name: 2^53 − 1.
///
/// This is the largest integer that canonical JSON (RFC 8785) carries exactly, so
/// a size that a verifier accepts is a size that a signed checkpoint can state.
pub const MAX_TREE_SIZE: u64 = (1 << 53) - 1;

/// The most hashes a proof may hold.
///
/// A proof for a tree of at most [`MAX_TREE_SIZE`] leaves has at most 54: one for
/// each level of the tree, and one more for a consistency proof. The bound is
/// 64, the number of bits of a size, so that a caller that parses proofs from
/// the wire can refuse a long one before it allocates.
pub const MAX_PROOF_LEN: usize = 64;
