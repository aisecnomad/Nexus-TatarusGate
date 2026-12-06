//! Inclusion and consistency proofs over a Merkle tree.
//!
//! An [`InclusionProof`] convinces a verifier that a leaf at a stated index
//! is part of a tree with a known root hash and size. A [`ConsistencyProof`]
//! convinces a verifier that the tree at one size is a prefix of the tree at
//! a later size. Both can be verified without the full tree.

use serde::{Deserialize, Serialize};
use tatarus_core::Sha256Digest;

use crate::merkle::{self, MerkleTree};

/// Why a proof did not verify.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProofError {
    /// The recomputed root does not match the expected root.
    #[error("the recomputed root hash does not match")]
    RootMismatch,
    /// A proof parameter is out of range (index >= size, or old_size > new_size).
    #[error("a proof parameter is out of range")]
    OutOfRange,
    /// The consistency proof nodes do not reconstruct both roots.
    #[error("the consistency proof does not connect the two roots")]
    InconsistentRoots,
}

/// A proof that a leaf is at a given index in a tree of a given size.
///
/// The proof is a list of sibling hashes along the path from the leaf to the
/// root. Each entry records the hash and whether the sibling is to the right
/// of the path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InclusionProof {
    /// The index of the leaf (zero-based).
    pub leaf_index: u64,
    /// The tree size the proof was generated against.
    pub tree_size: u64,
    /// The sibling hashes along the path from the leaf to the root. Each
    /// entry is `(hash, is_right)`: when `is_right` the sibling is to the
    /// right of the verifier's path.
    pub path: Vec<(Sha256Digest, bool)>,
}

impl InclusionProof {
    /// Generates a proof for the leaf at `leaf_index` in a tree of `tree_size`
    /// leaves.
    ///
    /// # Panics
    /// Panics if `leaf_index >= tree_size` or `tree_size > tree.size()`.
    #[must_use]
    pub(crate) fn generate(tree: &MerkleTree, leaf_index: u64, tree_size: u64) -> Self {
        Self {
            leaf_index,
            tree_size,
            path: merkle::inclusion_path(&tree.levels, tree_size, leaf_index),
        }
    }

    /// Verifies this proof against a known root and a known leaf hash.
    ///
    /// # Errors
    /// Returns [`ProofError::OutOfRange`] when the index is not inside the
    /// tree, or [`ProofError::RootMismatch`] when the recomputed root does
    /// not match.
    pub fn verify(
        &self,
        expected_root: &Sha256Digest,
        leaf_hash: &Sha256Digest,
    ) -> Result<(), ProofError> {
        if self.tree_size == 0 || self.leaf_index >= self.tree_size {
            return Err(ProofError::OutOfRange);
        }
        let computed = merkle::root_from_inclusion(leaf_hash, &self.path);
        if computed != *expected_root {
            return Err(ProofError::RootMismatch);
        }
        Ok(())
    }
}

/// A proof that the tree at `old_size` is a prefix of the tree at `new_size`.
///
/// A verifier who already trusts the root at `old_size` can check this proof
/// to accept `new_size`'s root without downloading the whole tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsistencyProof {
    /// The earlier tree size.
    pub old_size: u64,
    /// The later tree size.
    pub new_size: u64,
    /// The hashes that connect the old root to the new root.
    pub nodes: Vec<(Sha256Digest, bool)>,
}

impl ConsistencyProof {
    /// Generates a consistency proof between `old_size` and `new_size`.
    ///
    /// When `old_size == new_size` and the roots match, the proof is empty
    /// (trivially consistent). When `old_size == 0`, consistency is also
    /// trivial.
    #[must_use]
    pub(crate) fn generate(tree: &MerkleTree, old_size: u64, new_size: u64) -> Self {
        if old_size == 0 || old_size == new_size {
            return Self {
                old_size,
                new_size,
                nodes: Vec::new(),
            };
        }
        // The consistency proof decomposes the old tree into its right-edge
        // sub-trees, then for each shows that the same sub-tree exists in the
        // new tree. We collect the path from the old tree's topmost sub-tree
        // root to the new tree's root.
        let nodes = consistency_siblings(&tree.levels, old_size, new_size);
        Self {
            old_size,
            new_size,
            nodes,
        }
    }

    /// Verifies that the tree grew consistently from `old_root` to `new_root`.
    ///
    /// Uses the RFC 6962 §2.1.2 algorithm: maintains two hash accumulators
    /// (`fr` for the old root, `sr` for the new root) and walks the proof
    /// nodes, applying each to the appropriate accumulator, so that at the
    /// end both reconstructed roots can be checked.
    ///
    /// # Errors
    /// Returns [`ProofError::OutOfRange`] when `old_size > new_size`, or
    /// [`ProofError::InconsistentRoots`] when the proof nodes do not
    /// reconstruct both roots.
    #[allow(clippy::arithmetic_side_effects)]
    pub fn verify(
        &self,
        old_root: &Sha256Digest,
        new_root: &Sha256Digest,
    ) -> Result<(), ProofError> {
        if self.old_size > self.new_size {
            return Err(ProofError::OutOfRange);
        }
        if self.old_size == 0 {
            return Ok(());
        }
        if self.old_size == self.new_size {
            return if old_root == new_root {
                Ok(())
            } else {
                Err(ProofError::InconsistentRoots)
            };
        }

        // RFC 6962 §2.1.2 verification. Walk the proof nodes while
        // maintaining two accumulators: fr (first / old root) and sr
        // (second / new root).
        let mut iter = self.nodes.iter();

        // If old_size is a power of two, the old root is itself a
        // subtree seed; otherwise the first proof node is the seed.
        let (mut fr, mut sr) = if self.old_size.is_power_of_two() {
            // The old root is a perfect subtree; nothing to seed.
            let first = match iter.next() {
                Some((h, _)) => *h,
                None => return Err(ProofError::InconsistentRoots),
            };
            // fr = old_root; sr starts from old_root then absorbs the
            // first node (the sibling of the old subtree).
            (*old_root, node_hash(old_root, &first))
        } else {
            // Seed: the first node is the hash of the rightmost subtree
            // of old_size that, combined with the rest of the proof,
            // yields both roots. We start both accumulators from it.
            let seed = match iter.next() {
                Some((h, _)) => *h,
                None => return Err(ProofError::InconsistentRoots),
            };
            (seed, seed)
        };

        // Apply remaining proof nodes. Each `is_right` flag tells us
        // whether the sibling is to the right of the path.
        for (hash, is_right) in iter {
            if *is_right {
                // The sibling is to the right: only sr absorbs it,
                // while fr stays (the old tree did not have this part).
                sr = node_hash(&sr, hash);
            } else {
                // The sibling is to the left: both accumulators absorb it.
                fr = node_hash(hash, &fr);
                sr = node_hash(hash, &sr);
            }
        }

        if fr != *old_root {
            return Err(ProofError::InconsistentRoots);
        }
        if sr != *new_root {
            return Err(ProofError::InconsistentRoots);
        }
        Ok(())
    }
}

/// RFC 6962 §2.1.2 consistency proof generation.
///
/// Produces a path of `(hash, is_right)` nodes. When verified with the
/// dual-accumulator algorithm in [`ConsistencyProof::verify`], the first
/// node seeds both accumulators, left-siblings (`!is_right`) are absorbed
/// by both, and right-siblings (`is_right`) are absorbed only by the new-
/// root accumulator.
fn consistency_siblings(
    levels: &[Vec<Sha256Digest>],
    old_size: u64,
    new_size: u64,
) -> Vec<(Sha256Digest, bool)> {
    let mut path = Vec::new();
    // `sub_proof` is the RFC 6962 SUBPROOF(m, D[0:n], b).
    // `b` is true on the first call, meaning we have not yet output the
    // seed node.
    sub_proof(levels, old_size, new_size, 0, true, &mut path);
    path
}

#[allow(clippy::arithmetic_side_effects)]
fn sub_proof(
    levels: &[Vec<Sha256Digest>],
    m: u64,
    n: u64,
    offset: u64,
    b: bool,
    path: &mut Vec<(Sha256Digest, bool)>,
) {
    if m == n {
        if !b {
            // Output the subtree hash as a left-sibling (absorbed by
            // both accumulators during verification).
            if let Some(hash) = subtree_hash(levels, offset, n) {
                path.push((hash, false));
            }
        }
        return;
    }

    // Largest power of 2 strictly less than n.
    let k = largest_power_of_two_less_than(n);

    if m <= k {
        // The old tree fits entirely in the left half.
        sub_proof(levels, m, k, offset, b, path);
        // The right half is new material → right-sibling.
        if let Some(hash) = subtree_hash(levels, offset + k, n - k) {
            path.push((hash, true));
        }
    } else {
        // The old tree spans both halves. The left half is identical in
        // old and new → left-sibling. Recurse into the right half.
        sub_proof(levels, m - k, n - k, offset + k, false, path);
        if let Some(hash) = subtree_hash(levels, offset, k) {
            path.push((hash, false));
        }
    }
}

/// Hash of the subtree `[offset, offset+count)` from the stored levels.
fn subtree_hash(levels: &[Vec<Sha256Digest>], offset: u64, count: u64) -> Option<Sha256Digest> {
    if count == 0 {
        return None;
    }
    if count == 1 {
        return levels
            .first()
            .and_then(|l| l.get(usize::try_from(offset).ok()?))
            .copied();
    }
    // For a perfect power-of-two subtree, the hash is stored directly in
    // the tree levels.
    if count.is_power_of_two() {
        let level = usize::try_from(count.trailing_zeros()).unwrap_or(usize::MAX);
        let idx = offset >> level;
        return levels
            .get(level)
            .and_then(|l| l.get(usize::try_from(idx).ok()?))
            .copied();
    }
    // For a non-power-of-two subtree, split at the largest power of two.
    let k = largest_power_of_two_less_than(count);
    let left = subtree_hash(levels, offset, k)?;
    let right = subtree_hash(levels, offset.saturating_add(k), count.saturating_sub(k))?;
    Some(node_hash(&left, &right))
}

/// Largest power of 2 strictly less than `n`. Requires `n >= 2`.
fn largest_power_of_two_less_than(n: u64) -> u64 {
    if n <= 1 {
        return 0;
    }
    // The highest bit position in (n-1) gives us the answer.
    1u64 << (63u32.saturating_sub((n.saturating_sub(1)).leading_zeros()))
}

/// `SHA-256(0x01 || left || right)` — the same as `merkle::hash_node`.
fn node_hash(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    let mut buf = [0u8; 1 + 32 + 32];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left.as_bytes());
    buf[33..65].copy_from_slice(right.as_bytes());
    tatarus_crypto::sha256(&buf)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;
    use tatarus_crypto::sha256;

    use super::*;

    fn leaf_hash(data: &[u8]) -> Sha256Digest {
        let mut buf = vec![0x00];
        buf.extend_from_slice(data);
        sha256(&buf)
    }

    fn build_tree(count: u64) -> MerkleTree {
        let mut tree = MerkleTree::new();
        for i in 0..count {
            tree.append(&i.to_le_bytes());
        }
        tree
    }

    #[test]
    fn inclusion_proof_for_a_single_leaf_tree() {
        let tree = build_tree(1);
        let proof = InclusionProof::generate(&tree, 0, 1);
        assert!(proof.path.is_empty());
        let lh = leaf_hash(&0u64.to_le_bytes());
        assert!(proof.verify(&tree.root(), &lh).is_ok());
    }

    #[test]
    fn inclusion_proof_rejects_wrong_root() {
        let tree = build_tree(4);
        let proof = InclusionProof::generate(&tree, 2, 4);
        let lh = leaf_hash(&2u64.to_le_bytes());
        let bad_root = sha256(b"wrong");
        assert_eq!(
            proof.verify(&bad_root, &lh).unwrap_err(),
            ProofError::RootMismatch
        );
    }

    #[test]
    fn inclusion_proof_rejects_wrong_leaf() {
        let tree = build_tree(4);
        let proof = InclusionProof::generate(&tree, 1, 4);
        let wrong = leaf_hash(b"not-the-leaf");
        assert_eq!(
            proof.verify(&tree.root(), &wrong).unwrap_err(),
            ProofError::RootMismatch
        );
    }

    #[test]
    fn inclusion_proof_rejects_out_of_range() {
        let proof = InclusionProof {
            leaf_index: 5,
            tree_size: 4,
            path: Vec::new(),
        };
        let root = sha256(b"r");
        let lh = sha256(b"l");
        assert_eq!(
            proof.verify(&root, &lh).unwrap_err(),
            ProofError::OutOfRange
        );
    }

    #[test]
    fn consistency_proof_trivial_cases() {
        let tree = build_tree(8);
        // Same size: trivially consistent.
        let proof = ConsistencyProof::generate(&tree, 4, 4);
        let root4 = tree.root_at(4);
        assert!(proof.verify(&root4, &root4).is_ok());

        // Old size 0: always consistent.
        let proof = ConsistencyProof::generate(&tree, 0, 8);
        assert!(proof.verify(&sha256(b""), &tree.root()).is_ok());
    }

    #[test]
    fn consistency_proof_same_size_different_roots_fails() {
        let proof = ConsistencyProof {
            old_size: 4,
            new_size: 4,
            nodes: Vec::new(),
        };
        let a = sha256(b"a");
        let b = sha256(b"b");
        assert_eq!(
            proof.verify(&a, &b).unwrap_err(),
            ProofError::InconsistentRoots
        );
    }

    #[test]
    fn consistency_proof_rejects_wrong_new_root() {
        let tree = build_tree(8);
        let proof = ConsistencyProof::generate(&tree, 4, 8);
        let old_root = tree.root_at(4);
        let bad = sha256(b"bad");
        assert_eq!(
            proof.verify(&old_root, &bad).unwrap_err(),
            ProofError::InconsistentRoots
        );
    }

    #[test]
    fn consistency_proof_power_of_two_sizes() {
        let tree = build_tree(8);
        for old in [1, 2, 4] {
            let proof = ConsistencyProof::generate(&tree, old, 8);
            let old_root = tree.root_at(old);
            assert!(
                proof.verify(&old_root, &tree.root()).is_ok(),
                "failed for old_size={old}"
            );
        }
    }

    #[test]
    fn consistency_proof_non_power_of_two_sizes() {
        let tree = build_tree(7);
        for old in 1..7 {
            let proof = ConsistencyProof::generate(&tree, old, 7);
            let old_root = tree.root_at(old);
            assert!(
                proof.verify(&old_root, &tree.root()).is_ok(),
                "failed for old_size={old}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(60))]

        #[test]
        fn inclusion_proofs_verify_for_all_leaves(count in 1u64..33) {
            let tree = build_tree(count);
            let root = tree.root();
            for i in 0..count {
                let proof = InclusionProof::generate(&tree, i, count);
                let lh = leaf_hash(&i.to_le_bytes());
                prop_assert!(proof.verify(&root, &lh).is_ok(),
                    "inclusion failed for leaf {i} in tree of {count}");
            }
        }

        #[test]
        fn consistency_proofs_verify_for_all_prefix_sizes(
            new_size in 2u64..33,
        ) {
            let tree = build_tree(new_size);
            let new_root = tree.root();
            for old_size in 1..new_size {
                let proof = ConsistencyProof::generate(&tree, old_size, new_size);
                let old_root = tree.root_at(old_size);
                prop_assert!(proof.verify(&old_root, &new_root).is_ok(),
                    "consistency failed for {old_size} -> {new_size}");
            }
        }

        #[test]
        fn inclusion_at_past_sizes(count in 2u64..25) {
            let tree = build_tree(count);
            for size in 1..=count {
                let root = tree.root_at(size);
                for i in 0..size {
                    let proof = InclusionProof::generate(&tree, i, size);
                    let lh = leaf_hash(&i.to_le_bytes());
                    prop_assert!(proof.verify(&root, &lh).is_ok(),
                        "inclusion failed for leaf {i} at size {size}");
                }
            }
        }
    }
}
