//! The right edge of the node's RFC 6962 Merkle tree.
//!
//! A checkpoint signs the root of the tree over every receipt of the chain,
//! from the first. The spool deletes what the ledger holds, so it cannot keep
//! the leaves. It keeps instead the roots of the perfect subtrees that make up
//! the tree, one for each bit set in its size, which is all that adding a leaf
//! or computing the root needs.

use serde::{Deserialize, Serialize};
use tatarus_audit_ledger::merkle::{empty_tree_root, hash_inner};
use tatarus_core::Sha256Digest;

/// The roots of the perfect subtrees of a tree of `size` leaves, the largest
/// (leftmost) first.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Frontier {
    /// How many leaves the tree has.
    pub(crate) size: u64,
    /// One root per bit set in `size`, from the most significant bit down.
    pub(crate) roots: Vec<Sha256Digest>,
}

impl Frontier {
    /// The tree with no leaves.
    pub(crate) const fn empty() -> Self {
        Self {
            size: 0,
            roots: Vec::new(),
        }
    }

    /// Whether `roots` has one entry for each bit set in `size`. A frontier
    /// read back from disk is used only if it does.
    pub(crate) fn is_well_formed(&self) -> bool {
        usize::try_from(self.size.count_ones()).is_ok_and(|bits| bits == self.roots.len())
    }

    /// Adds a leaf whose RFC 6962 leaf hash is `leaf`.
    ///
    /// Adding to a tree of `size` leaves merges the new leaf with as many
    /// subtrees as `size` has trailing one bits, as a binary counter carries.
    /// Returns `None`, and changes nothing, if the size would overflow or the
    /// frontier is not well formed.
    pub(crate) fn push(&mut self, leaf: Sha256Digest) -> Option<()> {
        if !self.is_well_formed() {
            return None;
        }
        let size = self.size.checked_add(1)?;
        let merges = usize::try_from(self.size.trailing_ones()).ok()?;
        let keep = self.roots.len().checked_sub(merges)?;
        let mut carry = leaf;
        for left in self.roots.get(keep..)?.iter().rev() {
            carry = hash_inner(left, &carry);
        }
        self.roots.truncate(keep);
        self.roots.push(carry);
        self.size = size;
        Some(())
    }

    /// The RFC 6962 root of the tree: the subtree roots folded from the right.
    pub(crate) fn root(&self) -> Sha256Digest {
        let mut from_the_right = self.roots.iter().rev();
        match from_the_right.next() {
            None => empty_tree_root(),
            Some(last) => from_the_right.fold(*last, |right, left| hash_inner(left, &right)),
        }
    }
}

#[cfg(test)]
mod tests {
    use tatarus_audit_ledger::merkle::{MerkleTree, compute_root, hash_leaf};

    use super::Frontier;

    #[test]
    fn the_root_is_the_ledgers_root_at_every_size() {
        let leaves: Vec<Vec<u8>> = (0u32..300)
            .map(|i| format!("leaf {i}").into_bytes())
            .collect();
        let mut tree = MerkleTree::new();
        let mut frontier = Frontier::empty();
        assert!(frontier.root() == compute_root::<Vec<u8>>(&[]));
        for (count, leaf) in leaves.iter().enumerate() {
            tree.push_leaf(leaf);
            frontier.push(hash_leaf(leaf)).unwrap();
            assert!(frontier.is_well_formed());
            let size = u64::try_from(count + 1).unwrap();
            assert_eq!(frontier.size, size);
            assert!(
                frontier.root() == tree.root_at(size).unwrap(),
                "size {size}"
            );
            assert!(
                frontier.root() == compute_root(&leaves[..=count]),
                "size {size}"
            );
        }
    }

    #[test]
    fn a_frontier_that_does_not_match_its_size_is_not_used() {
        let mut frontier = Frontier::empty();
        for i in 0u8..5 {
            frontier.push(hash_leaf(&[i])).unwrap();
        }
        assert!(frontier.is_well_formed());
        let mut short = frontier.clone();
        short.roots.pop();
        assert!(!short.is_well_formed());
        // Five leaves make two subtrees (4 + 1); seven make three.
        let mut grown = frontier.clone();
        grown.size = 7;
        assert!(!grown.is_well_formed());
        // Pushing onto a frontier with too few roots for its size fails and
        // leaves it as it was.
        let mut broken = Frontier {
            size: 3,
            roots: vec![hash_leaf(b"one root for two bits")],
        };
        let before = broken.clone();
        assert!(broken.push(hash_leaf(b"x")).is_none());
        assert_eq!(broken, before);
        // And so does pushing onto one with too many.
        let mut crowded = Frontier {
            size: 1,
            roots: vec![hash_leaf(b"a"), hash_leaf(b"b"), hash_leaf(b"c")],
        };
        let before = crowded.clone();
        assert!(crowded.push(hash_leaf(b"x")).is_none());
        assert_eq!(crowded, before);
    }
}
