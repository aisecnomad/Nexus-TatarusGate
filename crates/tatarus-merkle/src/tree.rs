//! An append-only Merkle tree held in memory, with its proofs.

use tatarus_core::Sha256Digest;

use crate::{MAX_TREE_SIZE, ProofError, TreeFull, empty_root, leaf_hash, node_hash};

/// The largest power of two that is smaller than `n`, for `n` of at least 2.
fn split(n: u64) -> Option<u64> {
    let bits = n.checked_sub(1)?.checked_ilog2()?;
    1u64.checked_shl(bits)
}

/// A Merkle tree over the leaves appended to it, with the proofs of RFC 9162
/// section 2.1.
///
/// The tree keeps the hash of every complete subtree, which is about two hashes
/// per leaf. That makes an append, a root and a proof each take a number of
/// hashes that grows with the logarithm of the size, and it makes the root of
/// any earlier size available, which is what a consistency proof needs.
///
/// Persistence is not here. A caller that restarts rebuilds the tree by
/// appending the same data again, in the same order.
#[derive(Debug, Clone, Default)]
pub struct Tree {
    /// `levels[h][i]` is the hash of the complete subtree of `2^h` leaves that
    /// starts at leaf `i * 2^h`. Level 0 holds the leaf hashes.
    levels: Vec<Vec<Sha256Digest>>,
}

impl Tree {
    /// A tree with no leaves.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of leaves.
    #[must_use]
    pub fn len(&self) -> u64 {
        self.levels
            .first()
            .map_or(0, |leaves| u64::try_from(leaves.len()).unwrap_or(u64::MAX))
    }

    /// Whether the tree has no leaves.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Appends a leaf for `data` and returns its index.
    ///
    /// The data is hashed here, with the leaf prefix. There is no way to put a
    /// hash of the caller's choosing in as a leaf, so an interior node cannot be
    /// passed off as one.
    ///
    /// # Errors
    /// [`TreeFull`] when the tree already holds [`MAX_TREE_SIZE`] leaves.
    pub fn append(&mut self, data: &[u8]) -> Result<u64, TreeFull> {
        self.append_below(data, MAX_TREE_SIZE)
    }

    /// Appends unless the tree already holds `limit` leaves. The limit is a
    /// parameter only so that a test can reach it without 2^53 leaves.
    fn append_below(&mut self, data: &[u8], limit: u64) -> Result<u64, TreeFull> {
        let index = self.len();
        if index >= limit {
            return Err(TreeFull);
        }
        // The hash that goes into the level being visited. It leaves the loop as
        // `Some` only when it completed a pair at the top level, which needs a
        // level of its own.
        let mut carry = Some(leaf_hash(data));
        for row in &mut self.levels {
            let Some(hash) = carry.take() else { break };
            // An odd count means the last hash is waiting for its right sibling.
            let left = if row.len() % 2 == 1 {
                row.last().copied()
            } else {
                None
            };
            row.push(hash);
            carry = left.map(|left| node_hash(&left, &hash));
        }
        if let Some(hash) = carry {
            self.levels.push(vec![hash]);
        }
        Ok(index)
    }

    /// The root of the whole tree; [`empty_root`] when there are no leaves.
    #[must_use]
    pub fn root(&self) -> Sha256Digest {
        // The complete subtrees that make up the tree are the last hash of every
        // level that has an odd count, the lowest level being the rightmost
        // subtree. Folding them from the right gives the tree hash of the RFC.
        let mut folded: Option<Sha256Digest> = None;
        for row in &self.levels {
            if row.len() % 2 == 1
                && let Some(subtree) = row.last()
            {
                folded = Some(match folded {
                    None => *subtree,
                    Some(right) => node_hash(subtree, &right),
                });
            }
        }
        folded.unwrap_or_else(empty_root)
    }

    /// The root the tree had when it held its first `size` leaves.
    ///
    /// # Errors
    /// [`ProofError::OutOfRange`] when `size` is more than [`len`](Self::len).
    pub fn root_at(&self, size: u64) -> Result<Sha256Digest, ProofError> {
        if size > self.len() {
            return Err(ProofError::OutOfRange);
        }
        if size == 0 {
            return Ok(empty_root());
        }
        self.range_hash(0, size).ok_or(ProofError::OutOfRange)
    }

    /// The proof that leaf `index` is in the tree of the first `size` leaves:
    /// the sibling hashes from the leaf up to the root (RFC 9162 section
    /// 2.1.3.1). Check it with [`verify_inclusion`](crate::verify_inclusion).
    ///
    /// # Errors
    /// [`ProofError::OutOfRange`] when `size` is more than [`len`](Self::len) or
    /// `index` is not below `size`.
    pub fn inclusion_proof(&self, index: u64, size: u64) -> Result<Vec<Sha256Digest>, ProofError> {
        if size > self.len() || index >= size {
            return Err(ProofError::OutOfRange);
        }
        let mut proof = Vec::new();
        self.path(index, 0, size, &mut proof)
            .ok_or(ProofError::OutOfRange)?;
        Ok(proof)
    }

    /// The proof that the tree of the first `new_size` leaves extends the tree
    /// of the first `old_size` (RFC 9162 section 2.1.4.1). It is empty when the
    /// sizes are equal or the old size is zero. Check it with
    /// [`verify_consistency`](crate::verify_consistency).
    ///
    /// # Errors
    /// [`ProofError::OutOfRange`] when `new_size` is more than
    /// [`len`](Self::len) or `old_size` is more than `new_size`.
    pub fn consistency_proof(
        &self,
        old_size: u64,
        new_size: u64,
    ) -> Result<Vec<Sha256Digest>, ProofError> {
        if new_size > self.len() || old_size > new_size {
            return Err(ProofError::OutOfRange);
        }
        let mut proof = Vec::new();
        if old_size != 0 && old_size != new_size {
            self.subproof(old_size, 0, new_size, true, &mut proof)
                .ok_or(ProofError::OutOfRange)?;
        }
        Ok(proof)
    }

    /// The tree hash of the leaves from `lo` up to, not including, `hi`: the
    /// definition of RFC 9162 section 2.1.1, taking a stored subtree hash
    /// wherever the range is exactly one.
    fn range_hash(&self, lo: u64, hi: u64) -> Option<Sha256Digest> {
        let n = hi.checked_sub(lo)?;
        if n == 0 {
            return None;
        }
        if n.is_power_of_two() && lo.checked_rem(n)? == 0 {
            let level = n.trailing_zeros();
            let row = self.levels.get(usize::try_from(level).ok()?)?;
            let index = usize::try_from(lo.checked_shr(level)?).ok()?;
            return row.get(index).copied();
        }
        let mid = lo.checked_add(split(n)?)?;
        let left = self.range_hash(lo, mid)?;
        let right = self.range_hash(mid, hi)?;
        Some(node_hash(&left, &right))
    }

    /// `PATH(m, D[lo:hi])` of RFC 9162 section 2.1.3.1, appended to `out`.
    fn path(&self, m: u64, lo: u64, hi: u64, out: &mut Vec<Sha256Digest>) -> Option<()> {
        let n = hi.checked_sub(lo)?;
        if n <= 1 {
            return Some(());
        }
        let mid = lo.checked_add(split(n)?)?;
        if m < mid {
            self.path(m, lo, mid, out)?;
            out.push(self.range_hash(mid, hi)?);
        } else {
            self.path(m, mid, hi, out)?;
            out.push(self.range_hash(lo, mid)?);
        }
        Some(())
    }

    /// `SUBPROOF(m, D[lo:hi], complete)` of RFC 9162 section 2.1.4.1, appended
    /// to `out`; `m` counts leaves from `lo`.
    fn subproof(
        &self,
        m: u64,
        lo: u64,
        hi: u64,
        complete: bool,
        out: &mut Vec<Sha256Digest>,
    ) -> Option<()> {
        let n = hi.checked_sub(lo)?;
        if m == n {
            if !complete {
                out.push(self.range_hash(lo, hi)?);
            }
            return Some(());
        }
        let k = split(n)?;
        let mid = lo.checked_add(k)?;
        if m <= k {
            self.subproof(m, lo, mid, complete, out)?;
            out.push(self.range_hash(mid, hi)?);
        } else {
            self.subproof(m.checked_sub(k)?, mid, hi, false, out)?;
            out.push(self.range_hash(lo, mid)?);
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tree_at_its_limit_refuses_one_more_leaf_and_stays_as_it_was() {
        let mut tree = Tree::new();
        for i in 0..3u8 {
            assert_eq!(tree.append_below(&[i], 3), Ok(u64::from(i)));
        }
        let root = tree.root();
        assert_eq!(tree.append_below(b"one more", 3), Err(TreeFull));
        assert_eq!(tree.len(), 3);
        assert_eq!(tree.root(), root);
        // The same tree takes the leaf when the limit allows it.
        assert_eq!(tree.append_below(b"one more", 4), Ok(3));
    }

    /// `MTH(D[lo:hi])` of RFC 9162 section 2.1.1, from the leaf hashes alone.
    fn definition(leaves: &[Sha256Digest]) -> Sha256Digest {
        match leaves {
            [] => empty_root(),
            [only] => *only,
            _ => {
                let k = split(u64::try_from(leaves.len()).unwrap()).unwrap();
                let (left, right) = leaves.split_at(usize::try_from(k).unwrap());
                node_hash(&definition(left), &definition(right))
            }
        }
    }

    #[test]
    fn the_hash_of_a_range_is_the_definition_for_every_range_not_only_the_aligned_ones() {
        // The proofs ask `range_hash` only for ranges that start at a multiple of their own length
        // when that length is a power of two. The stored hash of a subtree is the answer for those and
        // for no others, so the function checks the alignment itself and does not rely on its callers:
        // [1, 3) has two leaves and is not the stored hash of leaves 0 and 1.
        let mut tree = Tree::new();
        let mut leaves = Vec::new();
        for i in 0..40u8 {
            tree.append(&[i]).unwrap();
            leaves.push(leaf_hash(&[i]));
        }
        for lo in 0..leaves.len() {
            for hi in lo + 1..=leaves.len() {
                assert_eq!(
                    tree.range_hash(u64::try_from(lo).unwrap(), u64::try_from(hi).unwrap()),
                    Some(definition(&leaves[lo..hi])),
                    "[{lo}, {hi})"
                );
            }
        }
        // There is no hash for an empty range, a backward one, or one that runs past the last leaf.
        let end = u64::try_from(leaves.len()).unwrap();
        assert_eq!(tree.range_hash(5, 5), None);
        assert_eq!(tree.range_hash(6, 5), None);
        assert_eq!(tree.range_hash(0, end + 1), None);
        assert_eq!(tree.range_hash(end - 1, end + 1), None);
        assert_eq!(tree.range_hash(end, end + 1), None);
    }

    #[test]
    fn the_split_is_the_largest_power_of_two_below_n() {
        let expected = [
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 4),
            (8, 4),
            (9, 8),
            (16, 8),
            (17, 16),
        ];
        for (n, k) in expected {
            assert_eq!(split(n), Some(k), "n = {n}");
        }
        assert_eq!(split(0), None);
        assert_eq!(split(1), None);
        assert_eq!(split(crate::MAX_TREE_SIZE), Some(1 << 52));
    }
}
