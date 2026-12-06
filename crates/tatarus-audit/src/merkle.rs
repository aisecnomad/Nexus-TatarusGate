//! A Merkle hash tree per RFC 6962.
//!
//! The tree is append-only and stores every node hash so that proofs can be
//! generated for any past or current state without recomputation. The
//! "compact" optimisation that keeps only the right-edge hashes is an
//! option for a future streaming variant; here the full tree is held so
//! that proof generation is a simple walk.
//!
//! # Layout
//!
//! Hashes are kept in a flat `Vec`, level by level from the leaves.
//! Level 0 holds the leaf hashes. Level 1 holds the hashes of pairs of
//! level-0 entries. The tree is "perfect" at each level up to the last
//! pair, and an odd leaf at the end of a level is promoted unchanged.

use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

/// Domain-separation prefix for leaf hashes (RFC 6962 section 2).
const LEAF_PREFIX: u8 = 0x00;
/// Domain-separation prefix for interior node hashes (RFC 6962 section 2).
const NODE_PREFIX: u8 = 0x01;

/// Hash a leaf: `SHA-256(0x00 || data)`.
#[must_use]
fn hash_leaf(data: &[u8]) -> Sha256Digest {
    let mut buf = Vec::with_capacity(data.len().saturating_add(1));
    buf.push(LEAF_PREFIX);
    buf.extend_from_slice(data);
    sha256(&buf)
}

/// Hash two children: `SHA-256(0x01 || left || right)`.
#[must_use]
fn hash_node(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    let mut buf = [0u8; 1 + 32 + 32];
    buf[0] = NODE_PREFIX;
    buf[1..33].copy_from_slice(left.as_bytes());
    buf[33..65].copy_from_slice(right.as_bytes());
    sha256(&buf)
}

/// An append-only Merkle hash tree.
///
/// Leaves are added one at a time. The root hash and proofs can be queried
/// for any tree size from 0 to the current size.
#[derive(Debug, Clone)]
pub struct MerkleTree {
    /// Level 0 is the leaf hashes; level 1 is pairs of level 0; etc.
    pub(crate) levels: Vec<Vec<Sha256Digest>>,
    /// Number of leaves appended so far.
    size: u64,
}

/// The root hash of an empty tree: `SHA-256("")`.
fn empty_root() -> Sha256Digest {
    sha256(b"")
}

impl MerkleTree {
    /// An empty tree.
    #[must_use]
    pub fn new() -> Self {
        Self {
            levels: Vec::new(),
            size: 0,
        }
    }

    /// The number of leaves in the tree.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The root hash. An empty tree returns `SHA-256("")`.
    #[must_use]
    pub fn root(&self) -> Sha256Digest {
        self.root_at(self.size)
    }

    /// The root hash at a past or current tree size. Returns `None` if
    /// `size` is larger than the current tree.
    #[must_use]
    pub fn root_at(&self, size: u64) -> Sha256Digest {
        if size == 0 {
            return empty_root();
        }
        // Walk up the levels, combining the sub-roots of left-complete
        // subtrees. The algorithm is the standard "hash to root" for a
        // tree of `size` leaves.
        subroot(&self.levels, size)
    }

    /// Appends one leaf (the raw data to hash). Returns its zero-based
    /// index.
    pub fn append(&mut self, data: &[u8]) -> u64 {
        let index = self.size;
        let leaf_hash = hash_leaf(data);
        self.push_at_level(0, leaf_hash);
        self.size = index.saturating_add(1);
        index
    }

    /// Appends a leaf whose hash is already computed. Used when the caller
    /// controls what goes into the tree at the byte level.
    pub fn append_hash(&mut self, leaf_hash: Sha256Digest) -> u64 {
        let index = self.size;
        self.push_at_level(0, leaf_hash);
        self.size = index.saturating_add(1);
        index
    }

    fn push_at_level(&mut self, level: usize, hash: Sha256Digest) {
        while self.levels.len() <= level {
            self.levels.push(Vec::new());
        }
        let Some(level_vec) = self.levels.get_mut(level) else {
            return;
        };
        level_vec.push(hash);
        let count = level_vec.len();

        if count >= 2 && count.is_multiple_of(2) {
            let Some(left_idx) = count.checked_sub(2) else {
                return;
            };
            let Some(right_idx) = count.checked_sub(1) else {
                return;
            };
            let Some(left) = level_vec.get(left_idx) else {
                return;
            };
            let Some(right) = level_vec.get(right_idx) else {
                return;
            };
            let parent = hash_node(left, right);
            let Some(next_level) = level.checked_add(1) else {
                return;
            };
            self.push_at_level(next_level, parent);
        }
    }
}

impl Default for MerkleTree {
    fn default() -> Self {
        Self::new()
    }
}

/// Computes the root hash for a tree of exactly `size` leaves by combining
/// the right-edge sub-roots from the stored levels.
///
/// This is the standard algorithm for computing the root of a potentially
/// incomplete binary Merkle tree: walk the binary representation of `size`
/// from the least-significant bit upward. Each '1' bit at position `k`
/// means there is a left-complete subtree of `2^k` leaves, and its root is
/// the last hash at level `k` within the first `size` leaves.
fn subroot(levels: &[Vec<Sha256Digest>], size: u64) -> Sha256Digest {
    debug_assert!(size > 0);

    let mut hash: Option<Sha256Digest> = None;
    let mut remaining = size;
    let mut level = 0usize;
    let mut index_at_level = size;

    while remaining > 0 {
        if remaining & 1 == 1 {
            let idx = index_at_level.saturating_sub(1);
            let subtree_root = levels
                .get(level)
                .and_then(|v| v.get(usize::try_from(idx).unwrap_or(usize::MAX)));

            if let Some(sr) = subtree_root {
                hash = Some(match hash {
                    None => *sr,
                    Some(right) => hash_node(sr, &right),
                });
            }
        }
        remaining = remaining.checked_shr(1).unwrap_or(0);
        index_at_level = index_at_level.checked_div(2).unwrap_or(0);
        level = level.saturating_add(1);
    }

    hash.unwrap_or_else(empty_root)
}

/// Collects the sibling hashes along the path from `leaf_index` to the
/// root in a tree of `size` leaves. Each entry is `(hash, is_right)`: when
/// `is_right` the sibling is to the right of the path, otherwise left.
///
/// Uses recursive subtree decomposition to handle the storage layout
/// correctly: odd entries at any level are NOT stored at higher levels,
/// so we compute subtree hashes on the fly when needed.
pub(crate) fn inclusion_path(
    levels: &[Vec<Sha256Digest>],
    size: u64,
    leaf_index: u64,
) -> Vec<(Sha256Digest, bool)> {
    if size <= 1 {
        return Vec::new();
    }
    let mut path = Vec::new();
    inclusion_path_inner(levels, 0, size, leaf_index, &mut path);
    path
}

/// Recursive helper: given a subtree covering leaves `[offset, offset+count)`,
/// find the leaf and collect siblings.
#[allow(clippy::arithmetic_side_effects)]
fn inclusion_path_inner(
    levels: &[Vec<Sha256Digest>],
    offset: u64,
    count: u64,
    leaf_index: u64,
    path: &mut Vec<(Sha256Digest, bool)>,
) {
    if count <= 1 {
        return;
    }
    let k = largest_power_of_two(count);
    if leaf_index < offset + k {
        // Recurse first so leaf-level siblings appear earliest in the path.
        inclusion_path_inner(levels, offset, k, leaf_index, path);
        if let Some(right_hash) = subtree_hash_from(levels, offset + k, count - k) {
            path.push((right_hash, true));
        }
    } else {
        inclusion_path_inner(levels, offset + k, count - k, leaf_index, path);
        if let Some(left_hash) = subtree_hash_from(levels, offset, k) {
            path.push((left_hash, false));
        }
    }
}

/// Hash of a subtree `[offset, offset+count)` from the stored levels.
fn subtree_hash_from(levels: &[Vec<Sha256Digest>], offset: u64, count: u64) -> Option<Sha256Digest> {
    if count == 0 {
        return None;
    }
    if count == 1 {
        return levels
            .first()
            .and_then(|l| l.get(usize::try_from(offset).ok()?))
            .copied();
    }
    if count.is_power_of_two() {
        let level = usize::try_from(count.trailing_zeros()).unwrap_or(usize::MAX);
        let idx = offset >> level;
        return levels
            .get(level)
            .and_then(|l| l.get(usize::try_from(idx).ok()?))
            .copied();
    }
    let k = largest_power_of_two(count);
    let left = subtree_hash_from(levels, offset, k)?;
    let right = subtree_hash_from(levels, offset.saturating_add(k), count.saturating_sub(k))?;
    Some(hash_node(&left, &right))
}

/// Largest power of 2 strictly less than `n`. For `n >= 2`.
fn largest_power_of_two(n: u64) -> u64 {
    if n <= 1 {
        return 0;
    }
    1u64 << (63u32.saturating_sub(n.saturating_sub(1).leading_zeros()))
}

/// Recomputes the root from a leaf hash and its inclusion path.
pub(crate) fn root_from_inclusion(
    leaf_hash: &Sha256Digest,
    path: &[(Sha256Digest, bool)],
) -> Sha256Digest {
    let mut current = *leaf_hash;
    for (sibling, is_right) in path {
        current = if *is_right {
            hash_node(&current, sibling)
        } else {
            hash_node(sibling, &current)
        };
    }
    current
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn empty_tree_root_is_sha256_of_empty_string() {
        let tree = MerkleTree::new();
        assert_eq!(tree.size(), 0);
        assert_eq!(tree.root(), sha256(b""));
    }

    #[test]
    fn one_leaf_root_is_its_leaf_hash() {
        let mut tree = MerkleTree::new();
        tree.append(b"hello");
        assert_eq!(tree.size(), 1);
        assert_eq!(tree.root(), hash_leaf(b"hello"));
    }

    #[test]
    fn two_leaves_root_is_node_hash_of_both() {
        let mut tree = MerkleTree::new();
        tree.append(b"a");
        tree.append(b"b");
        let expected = hash_node(&hash_leaf(b"a"), &hash_leaf(b"b"));
        assert_eq!(tree.root(), expected);
    }

    #[test]
    fn three_leaves_combines_correctly() {
        let mut tree = MerkleTree::new();
        tree.append(b"a");
        tree.append(b"b");
        tree.append(b"c");
        // left subtree: H(H(a), H(b)); right: H(c)
        let left = hash_node(&hash_leaf(b"a"), &hash_leaf(b"b"));
        let expected = hash_node(&left, &hash_leaf(b"c"));
        assert_eq!(tree.root(), expected);
    }

    #[test]
    fn four_leaves_is_a_perfect_tree() {
        let mut tree = MerkleTree::new();
        for d in [b"a".as_slice(), b"b", b"c", b"d"] {
            tree.append(d);
        }
        let left = hash_node(&hash_leaf(b"a"), &hash_leaf(b"b"));
        let right = hash_node(&hash_leaf(b"c"), &hash_leaf(b"d"));
        assert_eq!(tree.root(), hash_node(&left, &right));
    }

    #[test]
    fn root_at_past_sizes_is_stable() {
        let mut tree = MerkleTree::new();
        let mut roots = Vec::new();
        for i in 0u8..8 {
            roots.push(tree.root());
            tree.append(&[i]);
        }
        roots.push(tree.root());
        for (size, expected) in roots.iter().enumerate() {
            assert_eq!(
                tree.root_at(size as u64),
                *expected,
                "root_at({size}) changed"
            );
        }
    }

    #[test]
    fn leaf_hash_uses_domain_separation() {
        assert_ne!(hash_leaf(b"x"), sha256(b"x"));
        let mut prefixed = vec![0x00];
        prefixed.extend_from_slice(b"x");
        assert_eq!(hash_leaf(b"x"), sha256(&prefixed));
    }

    #[test]
    fn node_hash_uses_domain_separation() {
        let a = sha256(b"a");
        let b = sha256(b"b");
        let mut prefixed = vec![0x01];
        prefixed.extend_from_slice(a.as_bytes());
        prefixed.extend_from_slice(b.as_bytes());
        assert_eq!(hash_node(&a, &b), sha256(&prefixed));
        assert_ne!(hash_node(&a, &b), hash_node(&b, &a));
    }

    #[test]
    fn append_hash_gives_the_same_result_as_append() {
        let mut tree_a = MerkleTree::new();
        let mut tree_b = MerkleTree::new();
        for d in [b"one".as_slice(), b"two", b"three"] {
            tree_a.append(d);
            tree_b.append_hash(hash_leaf(d));
        }
        assert_eq!(tree_a.root(), tree_b.root());
    }

    #[test]
    fn inclusion_path_for_single_leaf_is_empty() {
        let mut tree = MerkleTree::new();
        tree.append(b"only");
        let path = inclusion_path(&tree.levels, 1, 0);
        assert!(path.is_empty());
        assert_eq!(
            root_from_inclusion(&hash_leaf(b"only"), &path),
            tree.root()
        );
    }

    #[test]
    fn inclusion_path_for_two_leaves() {
        let mut tree = MerkleTree::new();
        tree.append(b"a");
        tree.append(b"b");
        for idx in 0..2 {
            let path = inclusion_path(&tree.levels, 2, idx);
            assert_eq!(path.len(), 1);
            let leaf = if idx == 0 {
                hash_leaf(b"a")
            } else {
                hash_leaf(b"b")
            };
            assert_eq!(root_from_inclusion(&leaf, &path), tree.root());
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(80))]

        #[test]
        fn every_leaf_has_a_valid_inclusion_proof(
            count in 1u64..65,
        ) {
            let mut tree = MerkleTree::new();
            for i in 0..count {
                tree.append(&i.to_le_bytes());
            }
            let root = tree.root();
            for i in 0..count {
                let leaf_hash = hash_leaf(&i.to_le_bytes());
                let path = inclusion_path(&tree.levels, count, i);
                prop_assert_eq!(
                    root_from_inclusion(&leaf_hash, &path),
                    root,
                    "inclusion failed for leaf {} in tree of {}", i, count,
                );
            }
        }

        #[test]
        fn past_inclusion_proofs_remain_valid(
            count in 2u64..33,
        ) {
            let mut tree = MerkleTree::new();
            for i in 0..count {
                tree.append(&i.to_le_bytes());
            }
            // Check inclusion proofs at every past size from 1..=count.
            for size in 1..=count {
                let root = tree.root_at(size);
                for i in 0..size {
                    let leaf_hash = hash_leaf(&i.to_le_bytes());
                    let path = inclusion_path(&tree.levels, size, i);
                    prop_assert_eq!(
                        root_from_inclusion(&leaf_hash, &path),
                        root,
                        "inclusion failed for leaf {} at size {}", i, size,
                    );
                }
            }
        }
    }
}
