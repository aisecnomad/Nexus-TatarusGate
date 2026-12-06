//! The audit ledger: a Merkle tree with checkpoint signing and proof generation.
//!
//! [`AuditLedger`] is the entry point. It wraps a [`MerkleTree`], appends
//! receipt digests as leaves, signs checkpoints, and generates inclusion and
//! consistency proofs. It has no I/O: persistence and replication are the
//! caller's concern.

use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;

use crate::checkpoint::{Checkpoint, CheckpointError};
use crate::merkle::MerkleTree;
use crate::proof::{ConsistencyProof, InclusionProof};

/// A zero-based leaf index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LeafIndex(pub u64);

impl LeafIndex {
    /// The raw index.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }
}

impl From<u64> for LeafIndex {
    fn from(v: u64) -> Self {
        Self(v)
    }
}

/// The audit ledger: an append-only Merkle tree with signed checkpoints and
/// proof generation.
///
/// Leaves are receipt data (opaque bytes hashed by the tree with RFC 6962
/// domain separation). The ledger produces:
///
/// * **Inclusion proofs** that a leaf is at a given index in the tree.
/// * **Consistency proofs** that the tree at an earlier size is a prefix of
///   the current tree.
/// * **Signed checkpoints** that bind the tree's size and root hash to a
///   timestamp and a node's audit key.
#[derive(Debug, Clone)]
pub struct AuditLedger {
    tree: MerkleTree,
}

impl AuditLedger {
    /// An empty ledger.
    #[must_use]
    pub fn new() -> Self {
        Self {
            tree: MerkleTree::new(),
        }
    }

    /// The number of leaves.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.tree.size()
    }

    /// The current root hash.
    #[must_use]
    pub fn root(&self) -> Sha256Digest {
        self.tree.root()
    }

    /// The root hash at a past or current tree size.
    #[must_use]
    pub fn root_at(&self, size: u64) -> Sha256Digest {
        self.tree.root_at(size)
    }

    /// Appends a receipt's raw data as a new leaf and returns its index.
    ///
    /// The data is hashed with RFC 6962 leaf domain separation
    /// (`SHA-256(0x00 || data)`).
    pub fn append(&mut self, data: &[u8]) -> LeafIndex {
        LeafIndex(self.tree.append(data))
    }

    /// Appends a pre-hashed leaf (the RFC 6962 leaf hash).
    pub fn append_hash(&mut self, leaf_hash: Sha256Digest) -> LeafIndex {
        LeafIndex(self.tree.append_hash(leaf_hash))
    }

    /// Generates an inclusion proof for the leaf at `index` in the tree at
    /// its current size.
    ///
    /// Returns `None` if `index` is out of range.
    #[must_use]
    pub fn inclusion_proof(&self, index: LeafIndex) -> Option<InclusionProof> {
        let size = self.tree.size();
        if index.0 >= size {
            return None;
        }
        Some(InclusionProof::generate(&self.tree, index.0, size))
    }

    /// Generates an inclusion proof for the leaf at `index` in the tree at
    /// the given `tree_size`.
    ///
    /// Returns `None` if `index >= tree_size` or `tree_size > self.size()`.
    #[must_use]
    pub fn inclusion_proof_at(
        &self,
        index: LeafIndex,
        tree_size: u64,
    ) -> Option<InclusionProof> {
        if tree_size > self.tree.size() || index.0 >= tree_size {
            return None;
        }
        Some(InclusionProof::generate(&self.tree, index.0, tree_size))
    }

    /// Generates a consistency proof from `old_size` to the current tree size.
    ///
    /// Returns `None` if `old_size > self.size()`.
    #[must_use]
    pub fn consistency_proof(&self, old_size: u64) -> Option<ConsistencyProof> {
        let new_size = self.tree.size();
        if old_size > new_size {
            return None;
        }
        Some(ConsistencyProof::generate(&self.tree, old_size, new_size))
    }

    /// Generates a consistency proof from `old_size` to `new_size`.
    ///
    /// Returns `None` if `old_size > new_size` or `new_size > self.size()`.
    #[must_use]
    pub fn consistency_proof_between(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Option<ConsistencyProof> {
        if old_size > new_size || new_size > self.tree.size() {
            return None;
        }
        Some(ConsistencyProof::generate(&self.tree, old_size, new_size))
    }

    /// Signs a checkpoint of the current tree state.
    ///
    /// # Errors
    /// Returns [`CheckpointError`] when serialization or signing fails.
    pub fn checkpoint(
        &self,
        timestamp: UnixMillis,
        signer: &dyn Signer,
    ) -> Result<Envelope, CheckpointError> {
        let checkpoint = Checkpoint {
            tree_size: self.tree.size(),
            root_hash: self.tree.root(),
            timestamp,
        };
        checkpoint.sign(signer)
    }

    /// A reference to the inner tree, for callers that need direct access.
    #[must_use]
    pub fn tree(&self) -> &MerkleTree {
        &self.tree
    }
}

impl Default for AuditLedger {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use tatarus_crypto::sig::{SignatureAlgorithm, SigningKey};
    use tatarus_crypto::{PublicKey, sha256};

    use super::*;
    use crate::checkpoint::VerifiedCheckpoint;

    fn test_key() -> SigningKey {
        SigningKey::generate(SignatureAlgorithm::Ed25519).expect("key generation")
    }

    fn resolver(key: &SigningKey) -> impl Fn(&tatarus_core::KeyId) -> Option<PublicKey> + use<> {
        let public = key.public_key();
        let kid = key.key_id();
        move |id: &tatarus_core::KeyId| (id == &kid).then(|| public.clone())
    }

    fn leaf_hash(data: &[u8]) -> Sha256Digest {
        let mut buf = vec![0x00];
        buf.extend_from_slice(data);
        sha256(&buf)
    }

    #[test]
    fn empty_ledger() {
        let ledger = AuditLedger::new();
        assert_eq!(ledger.size(), 0);
        assert_eq!(ledger.root(), sha256(b""));
    }

    #[test]
    fn append_and_query() {
        let mut ledger = AuditLedger::new();
        let idx = ledger.append(b"receipt-0");
        assert_eq!(idx, LeafIndex(0));
        assert_eq!(ledger.size(), 1);
        assert_eq!(ledger.root(), leaf_hash(b"receipt-0"));

        let idx1 = ledger.append(b"receipt-1");
        assert_eq!(idx1, LeafIndex(1));
        assert_eq!(ledger.size(), 2);
    }

    #[test]
    fn inclusion_proof_generation_and_verification() {
        let mut ledger = AuditLedger::new();
        for i in 0u8..10 {
            ledger.append(&[i]);
        }
        let root = ledger.root();
        for i in 0u64..10 {
            let proof = ledger.inclusion_proof(LeafIndex(i)).expect("proof exists");
            let lh = leaf_hash(&[u8::try_from(i).expect("test index fits u8")]);
            assert!(proof.verify(&root, &lh).is_ok(), "leaf {i}");
        }
        assert!(ledger.inclusion_proof(LeafIndex(10)).is_none());
    }

    #[test]
    fn inclusion_proof_at_past_size() {
        let mut ledger = AuditLedger::new();
        for i in 0u8..8 {
            ledger.append(&[i]);
        }
        let root_at_4 = ledger.root_at(4);
        for i in 0u64..4 {
            let proof = ledger
                .inclusion_proof_at(LeafIndex(i), 4)
                .expect("proof exists");
            let lh = leaf_hash(&[u8::try_from(i).expect("test index fits u8")]);
            assert!(proof.verify(&root_at_4, &lh).is_ok(), "leaf {i}");
        }
        // Index 4 is out of range for tree_size 4.
        assert!(ledger.inclusion_proof_at(LeafIndex(4), 4).is_none());
        // tree_size > current size is out of range.
        assert!(ledger.inclusion_proof_at(LeafIndex(0), 100).is_none());
    }

    #[test]
    fn consistency_proof_generation_and_verification() {
        let mut ledger = AuditLedger::new();
        for i in 0u8..16 {
            ledger.append(&[i]);
        }
        let new_root = ledger.root();
        for old_size in 0..=16 {
            let proof = ledger.consistency_proof(old_size).expect("proof exists");
            let old_root = ledger.root_at(old_size);
            assert!(
                proof.verify(&old_root, &new_root).is_ok(),
                "consistency from {old_size} to 16"
            );
        }
        assert!(ledger.consistency_proof(17).is_none());
    }

    #[test]
    fn consistency_proof_between() {
        let mut ledger = AuditLedger::new();
        for i in 0u8..10 {
            ledger.append(&[i]);
        }
        for old in 0..=10 {
            for new in old..=10 {
                let proof = ledger
                    .consistency_proof_between(old, new)
                    .expect("proof exists");
                let old_root = ledger.root_at(old);
                let new_root = ledger.root_at(new);
                assert!(
                    proof.verify(&old_root, &new_root).is_ok(),
                    "consistency from {old} to {new}"
                );
            }
        }
        assert!(ledger.consistency_proof_between(5, 11).is_none());
        assert!(ledger.consistency_proof_between(8, 5).is_none());
    }

    #[test]
    fn signed_checkpoint_round_trip() {
        let key = test_key();
        let mut ledger = AuditLedger::new();
        for i in 0u8..5 {
            ledger.append(&[i]);
        }
        let ts = UnixMillis(1_800_000_000_000);
        let envelope = ledger.checkpoint(ts, &key).expect("sign");
        let verified = VerifiedCheckpoint::verify(&envelope, &resolver(&key)).expect("verify");
        assert_eq!(verified.tree_size(), 5);
        assert_eq!(*verified.root_hash(), ledger.root());
        assert_eq!(verified.timestamp(), ts);
    }

    #[test]
    fn checkpoint_at_different_sizes() {
        let key = test_key();
        let mut ledger = AuditLedger::new();
        let mut checkpoints = Vec::new();
        for i in 0u8..8 {
            ledger.append(&[i]);
            let ts = UnixMillis(1_800_000_000_000 + i64::from(i));
            let envelope = ledger.checkpoint(ts, &key).expect("sign");
            checkpoints.push(envelope);
        }
        // Every checkpoint verifies and reports the right size.
        for (i, envelope) in checkpoints.iter().enumerate() {
            let verified =
                VerifiedCheckpoint::verify(envelope, &resolver(&key)).expect("verify");
            let expected_size = u64::try_from(i).expect("small") + 1;
            assert_eq!(verified.tree_size(), expected_size, "checkpoint {i}");
            assert_eq!(
                *verified.root_hash(),
                ledger.root_at(expected_size),
                "checkpoint {i} root"
            );
        }
    }

    #[test]
    fn leaf_index_conversions() {
        let idx = LeafIndex::from(42u64);
        assert_eq!(idx.as_u64(), 42);
        assert_eq!(idx, LeafIndex(42));
    }
}
