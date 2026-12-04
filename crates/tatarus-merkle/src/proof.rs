//! Verification of inclusion and consistency proofs: the algorithms of RFC 9162
//! sections 2.1.3.2 and 2.1.4.2.
//!
//! Both functions are pure and return an error for anything they do not
//! recognise. The work is bounded by the length of the proof, which is at most
//! [`MAX_PROOF_LEN`], whatever the sizes say.

use tatarus_core::Sha256Digest;

use crate::{MAX_PROOF_LEN, MAX_TREE_SIZE, ProofError, empty_root, node_hash};

/// Checks that the leaf with hash `leaf_hash` is the leaf at `leaf_index` of the
/// tree of `tree_size` leaves whose root is `root`.
///
/// `proof` is the list of sibling hashes from the leaf up to the root, as
/// [`Tree::inclusion_proof`](crate::Tree::inclusion_proof) returns it.
///
/// `Ok` says one thing: hashing the leaf with these siblings, in the order that
/// the index and the size dictate, gives `root`. It is worth only as much as the
/// inputs:
///
/// - `tree_size` and `root` must come together from one checkpoint whose
///   signature the caller has checked. Nothing in a proof ties it to the size it
///   was made for. The siblings are folded to the left or to the right as the
///   index and the size dictate, so two sizes that fold an index the same way
///   accept the same proof against the same root: the proof for leaf 0 of a tree
///   of 3 leaves is also accepted as one for leaf 0 of 4, and the other way
///   round. With the size and the root of one signed checkpoint the proof shows
///   that the leaf is at this index of that tree; with a size and a root from
///   different places it shows nothing about the size.
/// - `leaf_hash` must be computed by the caller, with [`leaf_hash`](crate::leaf_hash),
///   from the data it is checking. A hash that the prover hands over is a claim.
///
/// # Errors
/// [`ProofError::OutOfRange`] when `tree_size` is above [`MAX_TREE_SIZE`] or
/// `leaf_index` is not below `tree_size`; [`ProofError::WrongLength`] when the
/// proof has too many or too few hashes; [`ProofError::RootMismatch`] when the
/// hashes lead somewhere else. When more than one applies, the first of them in
/// that order is returned.
pub fn verify_inclusion(
    leaf_hash: &Sha256Digest,
    leaf_index: u64,
    tree_size: u64,
    proof: &[Sha256Digest],
    root: &Sha256Digest,
) -> Result<(), ProofError> {
    if tree_size > MAX_TREE_SIZE || leaf_index >= tree_size {
        return Err(ProofError::OutOfRange);
    }
    if proof.len() > MAX_PROOF_LEN {
        return Err(ProofError::WrongLength);
    }
    // `fn` and `sn` of the RFC: the index of the node being folded and the index
    // of the last node on its level, both counted from the left.
    let mut node = leaf_index;
    let mut last = tree_size.saturating_sub(1);
    let mut computed = *leaf_hash;
    for sibling in proof {
        if last == 0 {
            return Err(ProofError::WrongLength);
        }
        if node & 1 == 1 || node == last {
            computed = node_hash(sibling, &computed);
            if node & 1 == 0 {
                shift_while_even(&mut node, &mut last);
            }
        } else {
            computed = node_hash(&computed, sibling);
        }
        node >>= 1;
        last >>= 1;
    }
    if last != 0 {
        return Err(ProofError::WrongLength);
    }
    if computed != *root {
        return Err(ProofError::RootMismatch);
    }
    Ok(())
}

/// Checks that the tree of `new_size` leaves with root `new_root` extends the
/// tree of `old_size` leaves with root `old_root`: the first `old_size` leaves
/// are the same and in the same order.
///
/// `proof` is as [`Tree::consistency_proof`](crate::Tree::consistency_proof)
/// returns it. Two cases take the empty proof. A tree is consistent with itself
/// when the sizes are equal and so are the roots. Every tree extends the empty
/// tree: when `old_size` is zero, `old_root` has to be [`empty_root`], and
/// nothing else is shown about `new_root`. Two checkpoints of size zero have to
/// carry [`empty_root`] both.
///
/// Each size and its root must come together from one checkpoint whose
/// signature the caller has checked. As with inclusion proofs, nothing in a
/// consistency proof ties it to the sizes it was made for: the proof that a tree
/// of 2 leaves extends a tree of 1 is also accepted as one that a tree of 3
/// leaves extends a tree of 2, against the same two roots.
///
/// # Errors
/// [`ProofError::OutOfRange`] when `new_size` is above [`MAX_TREE_SIZE`] or
/// `old_size` is above `new_size`; [`ProofError::WrongLength`] when the proof
/// has too many or too few hashes; [`ProofError::RootMismatch`] when either
/// root is not the one the proof leads to. When more than one applies, the
/// first of them in that order is returned.
pub fn verify_consistency(
    old_size: u64,
    new_size: u64,
    proof: &[Sha256Digest],
    old_root: &Sha256Digest,
    new_root: &Sha256Digest,
) -> Result<(), ProofError> {
    if new_size > MAX_TREE_SIZE || old_size > new_size {
        return Err(ProofError::OutOfRange);
    }
    if proof.len() > MAX_PROOF_LEN {
        return Err(ProofError::WrongLength);
    }
    if old_size == new_size {
        if !proof.is_empty() {
            return Err(ProofError::WrongLength);
        }
        // A tree of no leaves has one root. Two checkpoints of size 0 that agree on
        // any other value agree on the root of no tree, so they are refused.
        return if old_root == new_root && (old_size != 0 || *old_root == empty_root()) {
            Ok(())
        } else {
            Err(ProofError::RootMismatch)
        };
    }
    if old_size == 0 {
        if !proof.is_empty() {
            return Err(ProofError::WrongLength);
        }
        return if *old_root == empty_root() {
            Ok(())
        } else {
            Err(ProofError::RootMismatch)
        };
    }

    // From here 0 < old_size < new_size, and a proof has at least one hash.
    let (first, rest) = proof.split_first().ok_or(ProofError::WrongLength)?;
    // When the old size is a power of two the old tree is a complete subtree of
    // the new one, its root is where the first hash of the proof would stand,
    // and the proof starts after it.
    let (seed, hashes) = if old_size.is_power_of_two() {
        (*old_root, proof)
    } else {
        (*first, rest)
    };
    let mut node = old_size.saturating_sub(1);
    let mut last = new_size.saturating_sub(1);
    while node & 1 == 1 {
        node >>= 1;
        last >>= 1;
    }
    let mut old_computed = seed;
    let mut new_computed = seed;
    for sibling in hashes {
        if last == 0 {
            return Err(ProofError::WrongLength);
        }
        if node & 1 == 1 || node == last {
            old_computed = node_hash(sibling, &old_computed);
            new_computed = node_hash(sibling, &new_computed);
            if node & 1 == 0 {
                shift_while_even(&mut node, &mut last);
            }
        } else {
            new_computed = node_hash(&new_computed, sibling);
        }
        node >>= 1;
        last >>= 1;
    }
    if last != 0 {
        return Err(ProofError::WrongLength);
    }
    if old_computed != *old_root || new_computed != *new_root {
        return Err(ProofError::RootMismatch);
    }
    Ok(())
}

/// Shifts both indexes right until the low bit of `node` is set or `node` is zero.
fn shift_while_even(node: &mut u64, last: &mut u64) {
    while *node & 1 == 0 && *node != 0 {
        *node >>= 1;
        *last >>= 1;
    }
}
