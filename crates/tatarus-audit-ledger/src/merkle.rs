//! RFC 6962 Certificate Transparency Merkle Tree (`OBS-073`, `RMP-036`).
//!
//! Implements §2.1, §2.1.1, and §2.1.2 of RFC 6962 with strict domain separation:
//! - Empty tree ($n = 0$): `SHA-256("")`.
//! - Leaf hash: `SHA-256(0x00 || leaf_bytes)`.
//! - Interior node hash: `SHA-256(0x01 || left || right)`.
//! - Tree shape: split at the largest power of two $k$ strictly less than $n$ ($k < n \le 2k$);
//!   odd leaves are **never** duplicated (eliminating CVE-2012-2459 duplicate-leaf collisions).

use serde::{Deserialize, Serialize};
use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

/// RFC 6962 §2.1 domain-separation prefix for Merkle leaf hashes (`0x00`).
pub const LEAF_DOMAIN_PREFIX: u8 = 0x00;

/// RFC 6962 §2.1 domain-separation prefix for Merkle interior-node hashes (`0x01`).
pub const INNER_DOMAIN_PREFIX: u8 = 0x01;

/// Upper bound on proof path length ($2^{64}$ leaves requires at most 64 sibling hashes).
pub const MAX_PROOF_HASHES: usize = 64;

/// Errors returned when constructing or verifying RFC 6962 Merkle proofs.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MerkleError {
    /// Leaf index is out of bounds for the given tree size (`leaf_index >= tree_size` or `tree_size == 0`).
    #[error("leaf index {leaf_index} is out of bounds for tree size {tree_size}")]
    LeafOutOfBounds {
        /// Requested 0-based leaf index.
        leaf_index: u64,
        /// Number of leaves in the tree.
        tree_size: u64,
    },
    /// Consistency proof requested for invalid sizes (`first_size > second_size`).
    #[error("invalid consistency range: first_size ({first_size}) > second_size ({second_size})")]
    InvalidConsistencyRange {
        /// Earlier checkpoint tree size.
        first_size: u64,
        /// Later checkpoint tree size.
        second_size: u64,
    },
    /// Proof contains more sibling hashes than any valid 64-bit tree permits.
    #[error("proof path length {len} exceeds maximum {MAX_PROOF_HASHES}")]
    ProofTooLong {
        /// Supplied sibling count.
        len: usize,
    },
    /// Proof has the wrong number of hashes or recomputes a different Merkle root.
    #[error("merkle proof failed cryptographic verification")]
    VerificationFailed,
}

/// Computes the RFC 6962 §2.1 empty-tree root: `SHA-256(b"")`.
#[must_use]
pub fn empty_tree_root() -> Sha256Digest {
    sha256(b"")
}

/// Computes the RFC 6962 §2.1 leaf hash: `SHA-256(0x00 || leaf_bytes)`.
#[must_use]
pub fn hash_leaf(leaf_bytes: &[u8]) -> Sha256Digest {
    let mut buf = Vec::with_capacity(leaf_bytes.len().saturating_add(1));
    buf.push(LEAF_DOMAIN_PREFIX);
    buf.extend_from_slice(leaf_bytes);
    sha256(&buf)
}

/// Computes the RFC 6962 §2.1 interior node hash: `SHA-256(0x01 || left || right)`.
#[must_use]
pub fn hash_inner(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    let mut buf = Vec::with_capacity(65);
    buf.push(INNER_DOMAIN_PREFIX);
    buf.extend_from_slice(left.as_bytes());
    buf.extend_from_slice(right.as_bytes());
    sha256(&buf)
}

/// Largest power of two strictly less than `n` (requires `n >= 2`).
#[must_use]
const fn largest_power_of_two_less_than(n: usize) -> usize {
    // For n >= 2, (n - 1) >= 1. Its highest set bit gives the largest power of two < n.
    let prev = n.saturating_sub(1);
    let shift = (usize::BITS.saturating_sub(1)).saturating_sub(prev.leading_zeros());
    1usize << shift
}

/// Largest power of two strictly less than `n` for `u64` (requires `n >= 2`).
#[must_use]
const fn largest_power_of_two_less_than_u64(n: u64) -> u64 {
    let prev = n.saturating_sub(1);
    let shift = (u64::BITS.saturating_sub(1)).saturating_sub(prev.leading_zeros());
    1u64 << shift
}

/// Computes `MTH(leaf_hashes)` over pre-hashed RFC 6962 leaves (`0x00`-prefixed).
#[must_use]
pub fn compute_root_from_leaf_hashes(leaf_hashes: &[Sha256Digest]) -> Sha256Digest {
    match leaf_hashes {
        [] => empty_tree_root(),
        [single] => *single,
        many => {
            let k = largest_power_of_two_less_than(many.len());
            let (left_slice, right_slice) = many.split_at(k);
            let left = compute_root_from_leaf_hashes(left_slice);
            let right = compute_root_from_leaf_hashes(right_slice);
            hash_inner(&left, &right)
        }
    }
}

/// Computes the RFC 6962 Merkle Tree Hash (`MTH`) over raw leaf byte slices.
#[must_use]
pub fn compute_root<T: AsRef<[u8]>>(leaves: &[T]) -> Sha256Digest {
    let hashed: Vec<Sha256Digest> = leaves.iter().map(|l| hash_leaf(l.as_ref())).collect();
    compute_root_from_leaf_hashes(&hashed)
}

/// An RFC 6962 §2.1.1 audit path proving a leaf at `leaf_index` belongs to a tree of `tree_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InclusionProof {
    /// Zero-based index of the proven leaf (`0 <= leaf_index < tree_size`).
    pub leaf_index: u64,
    /// Total number of leaves covered by the checkpoint.
    pub tree_size: u64,
    /// Sibling hashes from bottom (closest to leaf) to top (closest to root).
    pub audit_path: Vec<Sha256Digest>,
}

/// An RFC 6962 §2.1.2 consistency proof showing a tree of `first_size` is an exact prefix
/// of a tree of `second_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsistencyProof {
    /// Earlier tree size (`first_size <= second_size`).
    pub first_size: u64,
    /// Later tree size.
    pub second_size: u64,
    /// RFC 6962 consistency subproof hashes.
    pub proof_hashes: Vec<Sha256Digest>,
}

/// Append-only RFC 6962 Merkle tree storing `0x00`-prefixed leaf digests.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MerkleTree {
    leaf_hashes: Vec<Sha256Digest>,
}

impl MerkleTree {
    /// Creates an empty RFC 6962 Merkle tree.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            leaf_hashes: Vec::new(),
        }
    }

    /// Appends a raw leaf (`hash_leaf(leaf_bytes)`) and returns its 0-based leaf index and leaf digest.
    pub fn push_leaf(&mut self, leaf_bytes: &[u8]) -> (u64, Sha256Digest) {
        let digest = hash_leaf(leaf_bytes);
        self.push_prehashed_leaf(digest)
    }

    /// Appends an already `0x00`-hashed leaf digest (only for leaves hashed via [`hash_leaf`]).
    pub fn push_prehashed_leaf(&mut self, leaf_hash: Sha256Digest) -> (u64, Sha256Digest) {
        let idx = u64::try_from(self.leaf_hashes.len()).unwrap_or(u64::MAX);
        self.leaf_hashes.push(leaf_hash);
        (idx, leaf_hash)
    }

    /// Removes the last appended leaf when rolling back an uncommitted candidate append.
    pub(crate) fn pop_leaf(&mut self) -> Option<Sha256Digest> {
        self.leaf_hashes.pop()
    }

    /// Shrinks the tree back to `len` leaves when rolling back an uncommitted batch.
    pub(crate) fn truncate(&mut self, len: usize) {
        if len < self.leaf_hashes.len() {
            self.leaf_hashes.truncate(len);
        }
    }

    /// Current number of leaves in the tree.
    #[must_use]
    pub fn len(&self) -> u64 {
        u64::try_from(self.leaf_hashes.len()).unwrap_or(u64::MAX)
    }

    /// Returns `true` when the tree holds zero leaves.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.leaf_hashes.is_empty()
    }

    /// Computes the current Merkle root over all leaves.
    #[must_use]
    pub fn root(&self) -> Sha256Digest {
        compute_root_from_leaf_hashes(&self.leaf_hashes)
    }

    /// Computes the Merkle root of the prefix `0..prefix_size`.
    ///
    /// # Errors
    /// Returns [`MerkleError::InvalidConsistencyRange`] when `prefix_size > self.len()`.
    pub fn root_at(&self, prefix_size: u64) -> Result<Sha256Digest, MerkleError> {
        let current = self.len();
        let end =
            usize::try_from(prefix_size).map_err(|_| MerkleError::InvalidConsistencyRange {
                first_size: prefix_size,
                second_size: current,
            })?;
        let Some(slice) = self.leaf_hashes.get(..end) else {
            return Err(MerkleError::InvalidConsistencyRange {
                first_size: prefix_size,
                second_size: current,
            });
        };
        Ok(compute_root_from_leaf_hashes(slice))
    }

    /// Builds an RFC 6962 §2.1.1 [`InclusionProof`] for `leaf_index` at `tree_size`.
    ///
    /// # Errors
    /// Returns [`MerkleError`] when `leaf_index >= tree_size` or `tree_size > self.len()`.
    pub fn inclusion_proof(
        &self,
        leaf_index: u64,
        tree_size: u64,
    ) -> Result<InclusionProof, MerkleError> {
        if tree_size == 0 || leaf_index >= tree_size {
            return Err(MerkleError::LeafOutOfBounds {
                leaf_index,
                tree_size,
            });
        }
        let end = usize::try_from(tree_size).map_err(|_| MerkleError::LeafOutOfBounds {
            leaf_index,
            tree_size,
        })?;
        let m = usize::try_from(leaf_index).map_err(|_| MerkleError::LeafOutOfBounds {
            leaf_index,
            tree_size,
        })?;
        let Some(slice) = self.leaf_hashes.get(..end) else {
            return Err(MerkleError::LeafOutOfBounds {
                leaf_index,
                tree_size,
            });
        };
        let mut audit_path = Vec::new();
        build_audit_path(m, slice, &mut audit_path);
        Ok(InclusionProof {
            leaf_index,
            tree_size,
            audit_path,
        })
    }

    /// Builds an RFC 6962 §2.1.2 [`ConsistencyProof`] between `first_size` and `second_size`.
    ///
    /// # Errors
    /// Returns [`MerkleError::InvalidConsistencyRange`] when `first_size > second_size` or
    /// `second_size > self.len()`.
    pub fn consistency_proof(
        &self,
        first_size: u64,
        second_size: u64,
    ) -> Result<ConsistencyProof, MerkleError> {
        let current = self.len();
        if first_size > second_size || second_size > current {
            return Err(MerkleError::InvalidConsistencyRange {
                first_size,
                second_size,
            });
        }
        if first_size == 0 || first_size == second_size {
            return Ok(ConsistencyProof {
                first_size,
                second_size,
                proof_hashes: Vec::new(),
            });
        }
        let m = usize::try_from(first_size).map_err(|_| MerkleError::InvalidConsistencyRange {
            first_size,
            second_size,
        })?;
        let n = usize::try_from(second_size).map_err(|_| MerkleError::InvalidConsistencyRange {
            first_size,
            second_size,
        })?;
        let Some(slice) = self.leaf_hashes.get(..n) else {
            return Err(MerkleError::InvalidConsistencyRange {
                first_size,
                second_size,
            });
        };
        let mut proof_hashes = Vec::new();
        build_subproof(m, slice, true, &mut proof_hashes);
        Ok(ConsistencyProof {
            first_size,
            second_size,
            proof_hashes,
        })
    }
}

/// RFC 6962 §2.1.1 `PATH(m, D[n])` ordered bottom-up (leaf's immediate sibling first).
fn build_audit_path(m: usize, leaves: &[Sha256Digest], out: &mut Vec<Sha256Digest>) {
    if leaves.len() <= 1 {
        return;
    }
    let k = largest_power_of_two_less_than(leaves.len());
    let (left, right) = leaves.split_at(k);
    if m < k {
        build_audit_path(m, left, out);
        out.push(compute_root_from_leaf_hashes(right));
    } else {
        build_audit_path(m.saturating_sub(k), right, out);
        out.push(compute_root_from_leaf_hashes(left));
    }
}

/// RFC 6962 §2.1.2 `SUBPROOF(m, D[n], b)`.
fn build_subproof(
    m: usize,
    leaves: &[Sha256Digest],
    is_complete_subtree: bool,
    out: &mut Vec<Sha256Digest>,
) {
    let n = leaves.len();
    if m == n {
        if !is_complete_subtree {
            out.push(compute_root_from_leaf_hashes(leaves));
        }
        return;
    }
    let k = largest_power_of_two_less_than(n);
    let (left, right) = leaves.split_at(k);
    if m <= k {
        build_subproof(m, left, is_complete_subtree, out);
        out.push(compute_root_from_leaf_hashes(right));
    } else {
        build_subproof(m.saturating_sub(k), right, false, out);
        out.push(compute_root_from_leaf_hashes(left));
    }
}

/// Verifies an RFC 6962 §2.1.1 [`InclusionProof`] for raw `leaf_bytes` against `expected_root`.
///
/// # Errors
/// Returns [`MerkleError`] when indices are out of bounds, the path length is wrong, or the
/// recomputed root differs from `expected_root`.
pub fn verify_inclusion_proof(
    proof: &InclusionProof,
    leaf_bytes: &[u8],
    expected_root: &Sha256Digest,
) -> Result<(), MerkleError> {
    verify_inclusion_proof_prehashed(proof, &hash_leaf(leaf_bytes), expected_root)
}

/// Verifies an [`InclusionProof`] for an already `0x00`-prefixed `leaf_hash` (RFC 6962 §2.1.1).
///
/// Uses the standard RFC 9162 / RFC 6962 iterative bit-decomposition verifier so that every
/// sibling hash must be consumed with zero trailing elements.
///
/// # Errors
/// Returns [`MerkleError`] on bounds, excess hashes, or root mismatch.
pub fn verify_inclusion_proof_prehashed(
    proof: &InclusionProof,
    leaf_hash: &Sha256Digest,
    expected_root: &Sha256Digest,
) -> Result<(), MerkleError> {
    if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
        return Err(MerkleError::LeafOutOfBounds {
            leaf_index: proof.leaf_index,
            tree_size: proof.tree_size,
        });
    }
    if proof.audit_path.len() > MAX_PROOF_HASHES {
        return Err(MerkleError::ProofTooLong {
            len: proof.audit_path.len(),
        });
    }

    let mut fn_idx = proof.leaf_index;
    let mut sn = proof.tree_size.saturating_sub(1);
    let mut running = *leaf_hash;

    for sibling in &proof.audit_path {
        if sn == 0 {
            return Err(MerkleError::VerificationFailed);
        }
        if (fn_idx & 1) == 1 || fn_idx == sn {
            running = hash_inner(sibling, &running);
            while (fn_idx & 1) == 0 && fn_idx != 0 {
                fn_idx >>= 1;
                sn >>= 1;
            }
        } else {
            running = hash_inner(&running, sibling);
        }
        fn_idx >>= 1;
        sn >>= 1;
    }

    if sn != 0 || &running != expected_root {
        return Err(MerkleError::VerificationFailed);
    }
    Ok(())
}

/// Verifies an RFC 6962 §2.1.2 [`ConsistencyProof`] between `(first_size, first_root)` and
/// `(second_size, second_root)`.
///
/// # Errors
/// Returns [`MerkleError`] when sizes are invalid, extra/missing hashes are supplied, or either
/// recomputed root disagrees with `first_root` / `second_root`.
pub fn verify_consistency_proof(
    proof: &ConsistencyProof,
    first_root: &Sha256Digest,
    second_root: &Sha256Digest,
) -> Result<(), MerkleError> {
    if proof.first_size > proof.second_size {
        return Err(MerkleError::InvalidConsistencyRange {
            first_size: proof.first_size,
            second_size: proof.second_size,
        });
    }
    if proof.proof_hashes.len() > MAX_PROOF_HASHES {
        return Err(MerkleError::ProofTooLong {
            len: proof.proof_hashes.len(),
        });
    }
    if proof.first_size == 0 {
        if !proof.proof_hashes.is_empty() || first_root != &empty_tree_root() {
            return Err(MerkleError::VerificationFailed);
        }
        if proof.second_size == 0 && second_root != &empty_tree_root() {
            return Err(MerkleError::VerificationFailed);
        }
        return Ok(());
    }
    if proof.first_size == proof.second_size {
        if !proof.proof_hashes.is_empty() || first_root != second_root {
            return Err(MerkleError::VerificationFailed);
        }
        return Ok(());
    }

    let mut idx: usize = 0;
    let (recomputed_first, recomputed_second) = eval_subproof(
        proof.first_size,
        proof.second_size,
        true,
        first_root,
        &proof.proof_hashes,
        &mut idx,
    )?;

    if idx != proof.proof_hashes.len()
        || &recomputed_first != first_root
        || &recomputed_second != second_root
    {
        return Err(MerkleError::VerificationFailed);
    }
    Ok(())
}

/// Recursive verifier mirroring RFC 6962 §2.1.2 `SUBPROOF(m, D[n], b)` and returning
/// `(MTH(D[0..m]), MTH(D[0..n]))`.
fn eval_subproof(
    m: u64,
    n: u64,
    is_complete_subtree: bool,
    known_first_root: &Sha256Digest,
    hashes: &[Sha256Digest],
    idx: &mut usize,
) -> Result<(Sha256Digest, Sha256Digest), MerkleError> {
    if m == n {
        if is_complete_subtree {
            return Ok((*known_first_root, *known_first_root));
        }
        let Some(&sub_root) = hashes.get(*idx) else {
            return Err(MerkleError::VerificationFailed);
        };
        *idx = idx.saturating_add(1);
        return Ok((sub_root, sub_root));
    }

    let k = largest_power_of_two_less_than_u64(n);
    if m <= k {
        let (left_first, left_second) =
            eval_subproof(m, k, is_complete_subtree, known_first_root, hashes, idx)?;
        let Some(&right_full) = hashes.get(*idx) else {
            return Err(MerkleError::VerificationFailed);
        };
        *idx = idx.saturating_add(1);
        let full_second = hash_inner(&left_second, &right_full);
        Ok((left_first, full_second))
    } else {
        let (right_first, right_second) = eval_subproof(
            m.saturating_sub(k),
            n.saturating_sub(k),
            false,
            known_first_root,
            hashes,
            idx,
        )?;
        let Some(&left_full) = hashes.get(*idx) else {
            return Err(MerkleError::VerificationFailed);
        };
        *idx = idx.saturating_add(1);
        let full_first = hash_inner(&left_full, &right_first);
        let full_second = hash_inner(&left_full, &right_second);
        Ok((full_first, full_second))
    }
}
