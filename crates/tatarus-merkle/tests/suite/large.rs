//! Arithmetic near the bound of 2^53 - 1 leaves, without 2^53 leaves.
//!
//! The trees here are virtual: every leaf holds the same data, so the hash of `n` leaves, V(n),
//! depends on `n` alone. V(1) is the leaf hash, V(n) is the node over V(k) and V(n - k) with `k`
//! the largest power of two below `n`, and there are about 54 distinct sizes to remember. PATH
//! and SUBPROOF are the oracle's recursion with MTH replaced by V. Nothing here calls the
//! crate's hashing.
//!
//! Because the leaves are alike, these trees cannot show that a proof is refused at another
//! index (the leaf at every index is the same leaf), and they do not try to.

use std::collections::HashMap;

use tatarus_core::Sha256Digest;
use tatarus_merkle::{
    MAX_PROOF_LEN, MAX_TREE_SIZE, ProofError, Tree, verify_consistency, verify_inclusion,
};

use crate::oracle::{self, MAX_PROOF};
use crate::support::{Sweep, ceil_log2, filled, flip_bit, leaves, tree_of, verdict};

const TWO_52: u64 = 1 << 52;

/// A tree in which every leaf holds the same data.
struct Uniform {
    leaf: Sha256Digest,
    memo: HashMap<u64, Sha256Digest>,
}

impl Uniform {
    fn new(data: &[u8]) -> Self {
        Self {
            leaf: oracle::leaf(data),
            memo: HashMap::new(),
        }
    }

    /// V(n): the tree hash of `n` leaves that all hold the same data.
    fn v(&mut self, n: u64) -> Sha256Digest {
        match n {
            0 => oracle::empty(),
            1 => self.leaf,
            _ => {
                if let Some(hash) = self.memo.get(&n) {
                    return *hash;
                }
                let k = oracle::split(n);
                let hash = oracle::node(&self.v(k), &self.v(n - k));
                self.memo.insert(n, hash);
                hash
            }
        }
    }

    /// PATH(m, D[n]) with MTH replaced by V.
    fn path(&mut self, m: u64, n: u64) -> Vec<Sha256Digest> {
        assert!(m < n, "PATH needs m < n");
        if n == 1 {
            return Vec::new();
        }
        let k = oracle::split(n);
        if m < k {
            let mut out = self.path(m, k);
            out.push(self.v(n - k));
            out
        } else {
            let mut out = self.path(m - k, n - k);
            out.push(self.v(k));
            out
        }
    }

    /// SUBPROOF(m, D[n], b) with MTH replaced by V.
    fn subproof(&mut self, m: u64, n: u64, complete: bool) -> Vec<Sha256Digest> {
        assert!(1 <= m && m <= n, "SUBPROOF needs 1 <= m <= n");
        if m == n {
            return if complete {
                Vec::new()
            } else {
                vec![self.v(n)]
            };
        }
        let k = oracle::split(n);
        if m <= k {
            let mut out = self.subproof(m, k, complete);
            out.push(self.v(n - k));
            out
        } else {
            let mut out = self.subproof(m - k, n - k, false);
            out.push(self.v(k));
            out
        }
    }
}

/// A deterministic stream of 64-bit values (xorshift64*), so that the "random" sizes of a
/// test are the same on every run.
fn xorshift(state: &mut u64) -> u64 {
    *state ^= *state >> 12;
    *state ^= *state << 25;
    *state ^= *state >> 27;
    state.wrapping_mul(0x2545_F491_4F6C_DD1D)
}

/// The sizes the inclusion tests use, from small to the largest allowed.
fn inclusion_sizes() -> [u64; 9] {
    [
        1_000_003,
        (1 << 32) + 1,
        TWO_52 - 1,
        TWO_52,
        TWO_52 + 1,
        TWO_52 + 2,
        MAX_TREE_SIZE - 2,
        MAX_TREE_SIZE - 1,
        MAX_TREE_SIZE,
    ]
}

/// The indexes of a tree of `size` leaves that the tests try: the ends, the middle, and the
/// leaves on either side of 2^52, where the first split of the largest trees lies.
fn indexes_of(size: u64) -> Vec<u64> {
    let mut indexes = vec![
        0,
        1,
        size / 3,
        size / 2,
        size - 2,
        size - 1,
        TWO_52 - 1,
        TWO_52,
        TWO_52 + 1,
    ];
    indexes.retain(|index| *index < size);
    indexes.sort_unstable();
    indexes.dedup();
    indexes
}

#[test]
fn the_virtual_tree_equals_the_oracle_wherever_a_real_tree_can_be_built() {
    let item = b"the same in every leaf".to_vec();
    let mut uniform = Uniform::new(&item);
    for n in 1..=70u64 {
        let data = vec![item.clone(); usize::try_from(n).unwrap()];
        assert_eq!(uniform.v(n), oracle::mth(&data), "V({n})");
        for m in 0..n {
            assert_eq!(uniform.path(m, n), oracle::path(m, &data), "PATH({m}, {n})");
        }
        for m in 1..=n {
            assert_eq!(
                uniform.subproof(m, n, true),
                oracle::consistency_proof(m, &data),
                "PROOF({m}, {n})"
            );
        }
    }
    // The memo is small: one entry for each size the recursion visits.
    assert_eq!(uniform.v(0), oracle::empty());
}

#[test]
fn inclusion_proofs_at_and_near_the_largest_size_verify_and_are_refused_when_changed() {
    let mut uniform = Uniform::new(b"large");
    let leaf = uniform.leaf;
    let mut sweep = Sweep::default();
    let mut longest = 0;
    for size in inclusion_sizes() {
        let root = uniform.v(size);
        for index in indexes_of(size) {
            let proof = uniform.path(index, size);
            let context = |what: &str| format!("{what}, leaf {index} of {size}");
            longest = longest.max(proof.len());
            // A proof has at most one hash for each level of the tree.
            sweep.require(proof.len() <= ceil_log2(size) && proof.len() <= 53, || {
                context("the proof is longer than the depth of the tree")
            });
            sweep.expect(
                verify_inclusion(&leaf, index, size, &proof, &root),
                Ok(()),
                || context("the crate's verifier"),
            );
            sweep.require(
                oracle::accepts_inclusion(&leaf, index, size, &proof, &root),
                || context("the oracle's second verifier"),
            );
            // With one hash removed, and with one added, at every position.
            for position in 0..proof.len() {
                let mut shorter = proof.clone();
                shorter.remove(position);
                sweep.expect(
                    verify_inclusion(&leaf, index, size, &shorter, &root),
                    Err(ProofError::WrongLength),
                    || context(&format!("hash {position} removed")),
                );
            }
            for position in 0..=proof.len() {
                let mut longer = proof.clone();
                longer.insert(position, filled(7));
                sweep.expect(
                    verify_inclusion(&leaf, index, size, &longer, &root),
                    Err(ProofError::WrongLength),
                    || context(&format!("a hash added at {position}")),
                );
            }
            // With one bit changed in a hash, in the root and in the leaf hash.
            for position in 0..proof.len() {
                let mut changed = proof.clone();
                changed[position] = flip_bit(&proof[position], 100);
                sweep.expect(
                    verify_inclusion(&leaf, index, size, &changed, &root),
                    Err(ProofError::RootMismatch),
                    || context(&format!("a bit of hash {position} changed")),
                );
            }
            sweep.expect(
                verify_inclusion(&leaf, index, size, &proof, &flip_bit(&root, 0)),
                Err(ProofError::RootMismatch),
                || context("a bit of the root changed"),
            );
            sweep.expect(
                verify_inclusion(&flip_bit(&leaf, 255), index, size, &proof, &root),
                Err(ProofError::RootMismatch),
                || context("a bit of the leaf hash changed"),
            );
            // The index at the size, and far above it.
            for out in [size, size + 1, u64::MAX] {
                sweep.expect(
                    verify_inclusion(&leaf, out, size, &proof, &root),
                    Err(ProofError::OutOfRange),
                    || context(&format!("asked at index {out}")),
                );
            }
        }
    }
    sweep.finish("inclusion proofs near the largest size");
    // The deepest leaf of a tree this large is 53 levels down.
    assert_eq!(longest, 53);
}

/// The pairs of sizes the consistency tests use: the old tree is a power of two, one below
/// one, small, and most of the new tree; the new tree is the largest or one that is not.
fn consistency_pairs() -> Vec<(u64, u64)> {
    vec![
        (TWO_52, MAX_TREE_SIZE),
        (MAX_TREE_SIZE - 1, MAX_TREE_SIZE),
        (1, MAX_TREE_SIZE),
        (2, MAX_TREE_SIZE),
        (3, MAX_TREE_SIZE),
        (TWO_52 - 1, MAX_TREE_SIZE),
        (TWO_52 + 1, MAX_TREE_SIZE),
        (1 << 32, MAX_TREE_SIZE),
        (MAX_TREE_SIZE / 3, MAX_TREE_SIZE),
        (TWO_52, TWO_52 + 1),
        (TWO_52 - 1, TWO_52),
        (TWO_52 + 1, TWO_52 + 2),
        (1, TWO_52),
        (1, TWO_52 + 1),
        (999_999, 1_000_003),
    ]
}

#[test]
fn consistency_proofs_at_and_near_the_largest_size_verify_and_are_refused_when_changed() {
    let mut uniform = Uniform::new(b"large");
    let mut sweep = Sweep::default();
    let mut longest = 0;
    for (old, new) in consistency_pairs() {
        let (old_root, new_root) = (uniform.v(old), uniform.v(new));
        let proof = uniform.subproof(old, new, true);
        let context = |what: &str| format!("{what}, from {old} to {new}");
        longest = longest.max(proof.len());
        // At most one hash for each level, and one more.
        sweep.require(
            proof.len() <= ceil_log2(new) + 1 && proof.len() <= 54,
            || context("the proof is longer than the depth of the tree and one"),
        );
        sweep.expect(
            verify_consistency(old, new, &proof, &old_root, &new_root),
            Ok(()),
            || context("the crate's verifier"),
        );
        sweep.require(
            oracle::accepts_consistency(old, new, &proof, &old_root, &new_root),
            || context("the oracle's second verifier"),
        );
        for position in 0..proof.len() {
            let mut shorter = proof.clone();
            shorter.remove(position);
            sweep.expect(
                verify_consistency(old, new, &shorter, &old_root, &new_root),
                Err(ProofError::WrongLength),
                || context(&format!("hash {position} removed")),
            );
            let mut changed = proof.clone();
            changed[position] = flip_bit(&proof[position], 100);
            sweep.expect(
                verify_consistency(old, new, &changed, &old_root, &new_root),
                Err(ProofError::RootMismatch),
                || context(&format!("a bit of hash {position} changed")),
            );
        }
        for position in 0..=proof.len() {
            let mut longer = proof.clone();
            longer.insert(position, filled(7));
            sweep.expect(
                verify_consistency(old, new, &longer, &old_root, &new_root),
                Err(ProofError::WrongLength),
                || context(&format!("a hash added at {position}")),
            );
        }
        sweep.expect(
            verify_consistency(old, new, &proof, &flip_bit(&old_root, 0), &new_root),
            Err(ProofError::RootMismatch),
            || context("a bit of the old root changed"),
        );
        sweep.expect(
            verify_consistency(old, new, &proof, &old_root, &flip_bit(&new_root, 255)),
            Err(ProofError::RootMismatch),
            || context("a bit of the new root changed"),
        );
        // A new size above the maximum, and an old size above the new one.
        for out in [MAX_TREE_SIZE + 1, u64::MAX] {
            sweep.expect(
                verify_consistency(old, out, &proof, &old_root, &new_root),
                Err(ProofError::OutOfRange),
                || context(&format!("asked with the new size {out}")),
            );
        }
        sweep.expect(
            verify_consistency(new + 1, new, &proof, &old_root, &new_root),
            Err(ProofError::OutOfRange),
            || context("asked with an old size above the new one"),
        );
    }
    sweep.finish("consistency proofs near the largest size");
    assert_eq!(
        longest, 54,
        "the longest proof of the sample is the documented 54"
    );
}

#[test]
fn the_longest_proofs_a_tree_can_have_fit_in_the_documented_bounds() {
    // Documented: a proof for at most MAX_TREE_SIZE leaves has at most 54 hashes, and the bound
    // that callers use to refuse a long proof before allocating is 64.
    assert_eq!(MAX_PROOF_LEN, 64);
    assert_eq!(MAX_PROOF_LEN, MAX_PROOF);
    let mut uniform = Uniform::new(b"large");
    let mut longest_inclusion = 0;
    let mut longest_consistency = 0;
    for size in inclusion_sizes() {
        for index in indexes_of(size) {
            longest_inclusion = longest_inclusion.max(uniform.path(index, size).len());
        }
    }
    for (old, new) in consistency_pairs() {
        longest_consistency = longest_consistency.max(uniform.subproof(old, new, true).len());
    }
    assert_eq!(longest_inclusion, 53);
    assert_eq!(longest_consistency, 54);
    assert!(longest_consistency < MAX_PROOF_LEN);
}

#[test]
fn a_size_above_the_maximum_is_out_of_range_for_both_verifiers() {
    let mut uniform = Uniform::new(b"large");
    let leaf = uniform.leaf;
    let root = uniform.v(MAX_TREE_SIZE);
    let proof = uniform.path(MAX_TREE_SIZE - 1, MAX_TREE_SIZE);
    assert_eq!(
        verify_inclusion(&leaf, MAX_TREE_SIZE - 1, MAX_TREE_SIZE, &proof, &root),
        Ok(())
    );
    let old_proof = uniform.subproof(TWO_52, MAX_TREE_SIZE, true);
    for size in [
        MAX_TREE_SIZE + 1,
        MAX_TREE_SIZE + 2,
        1 << 54,
        1 << 63,
        u64::MAX,
    ] {
        // Whatever the proof, index and root: with the proof that is right for the largest
        // size, with no proof, and with a proof that is too long.
        for index in [0, MAX_TREE_SIZE - 1, MAX_TREE_SIZE, size - 1] {
            for hashes in [proof.clone(), Vec::new(), vec![filled(1); 70]] {
                assert_eq!(
                    verify_inclusion(&leaf, index, size, &hashes, &root),
                    Err(ProofError::OutOfRange),
                    "leaf {index} of {size}, {} hashes",
                    hashes.len()
                );
            }
        }
        for old in [0, 1, TWO_52, MAX_TREE_SIZE] {
            assert_eq!(
                verify_consistency(old, size, &old_proof, &uniform.v(old), &root),
                Err(ProofError::OutOfRange),
                "from {old} to {size}"
            );
        }
    }
}

#[test]
fn nothing_panics_for_sizes_and_indexes_of_0_1_u64_max_the_largest_size_and_one_above() {
    let special = [0, 1, u64::MAX, MAX_TREE_SIZE, MAX_TREE_SIZE + 1];
    // Proofs of the lengths where the arithmetic changes: none, one, two, the deepest tree,
    // that and one more, the documented bound, and one over it.
    let lengths = [0usize, 1, 2, 52, 53, 54, 64, 65];
    let leaf = filled(1);
    let (root_a, root_b) = (filled(2), filled(3));
    let mut sweep = Sweep::default();
    for &index in &special {
        for &size in &special {
            for &hashes in &lengths {
                let proof = vec![filled(9); hashes];
                let got = verify_inclusion(&leaf, index, size, &proof, &root_a);
                sweep.expect(
                    verdict(got),
                    oracle::inclusion_verdict(&leaf, index, size, &proof, &root_a),
                    || format!("verify_inclusion(index {index}, size {size}, {hashes} hashes)"),
                );
            }
        }
    }
    for &old in &special {
        for &new in &special {
            for &hashes in &lengths {
                let proof = vec![filled(9); hashes];
                // Two different roots: equal roots at size 0 are the subject of a test of
                // their own in `refusals.rs`.
                let got = verify_consistency(old, new, &proof, &root_a, &root_b);
                sweep.expect(
                    verdict(got),
                    oracle::consistency_verdict(old, new, &proof, &root_a, &root_b),
                    || format!("verify_consistency(old {old}, new {new}, {hashes} hashes)"),
                );
            }
        }
    }
    // 5 * 5 * 8 for each verifier.
    assert_eq!(sweep.finish("special sizes"), 2 * 5 * 5 * 8);
}

#[test]
fn the_tree_refuses_huge_sizes_and_indexes_without_panicking() {
    let tree = tree_of(&leaves(5));
    let special = [0, 1, 5, 6, u64::MAX, MAX_TREE_SIZE, MAX_TREE_SIZE + 1];
    for &size in &special {
        assert_eq!(tree.root_at(size).is_ok(), size <= 5, "root_at({size})");
        for &index in &special {
            let got = tree.inclusion_proof(index, size);
            assert_eq!(
                got.is_ok(),
                size <= 5 && index < size,
                "leaf {index} of {size}"
            );
            let got = tree.consistency_proof(index, size);
            assert_eq!(
                got.is_ok(),
                size <= 5 && index <= size,
                "from {index} to {size}"
            );
        }
    }
    let empty = Tree::new();
    for &size in &special {
        assert_eq!(empty.root_at(size).is_ok(), size == 0);
        assert!(empty.inclusion_proof(0, size).is_err());
        assert_eq!(empty.consistency_proof(0, size).is_ok(), size == 0);
    }
}

#[test]
fn pseudo_random_sizes_and_indexes_up_to_the_largest_size_verify() {
    let mut uniform = Uniform::new(b"large");
    let leaf = uniform.leaf;
    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    let mut sweep = Sweep::default();
    for _ in 0..400 {
        // A size from 2 to the largest, with the bit pattern of a random number so that the
        // runs of ones and zeros that make the splits irregular all turn up.
        let size = 2 + xorshift(&mut state) % (MAX_TREE_SIZE - 1);
        let index = xorshift(&mut state) % size;
        let old = 1 + xorshift(&mut state) % (size - 1);
        let root = uniform.v(size);
        let proof = uniform.path(index, size);
        sweep.expect(
            verify_inclusion(&leaf, index, size, &proof, &root),
            Ok(()),
            || format!("leaf {index} of {size}"),
        );
        sweep.require(
            oracle::accepts_inclusion(&leaf, index, size, &proof, &root),
            || format!("leaf {index} of {size}, the oracle's second verifier"),
        );
        sweep.require(proof.len() <= ceil_log2(size), || {
            format!("leaf {index} of {size} is too deep")
        });
        let (old_root, consistency) = (uniform.v(old), uniform.subproof(old, size, true));
        sweep.expect(
            verify_consistency(old, size, &consistency, &old_root, &root),
            Ok(()),
            || format!("from {old} to {size}"),
        );
        sweep.require(
            oracle::accepts_consistency(old, size, &consistency, &old_root, &root),
            || format!("from {old} to {size}, the oracle's second verifier"),
        );
        sweep.require(consistency.len() <= ceil_log2(size) + 1, || {
            format!("from {old} to {size} is too long")
        });
        // A proof with one hash fewer is refused for its length.
        sweep.expect(
            verify_inclusion(&leaf, index, size, &proof[..proof.len() - 1], &root),
            Err(ProofError::WrongLength),
            || format!("leaf {index} of {size} with a hash missing"),
        );
    }
    assert_eq!(sweep.finish("pseudo-random large sizes"), 400 * 7);
}

#[test]
fn no_proof_a_tree_makes_for_a_size_up_to_4096_is_longer_than_the_depth_of_the_tree() {
    const LARGEST: u64 = 4096;
    let tree = tree_of(&leaves(LARGEST));
    let mut sweep = Sweep::default();
    for size in 1..=LARGEST {
        let depth = ceil_log2(size);
        for index in [0, size / 3, size / 2, size - 1] {
            let proof = tree.inclusion_proof(index, size).unwrap();
            sweep.require(proof.len() <= depth, || {
                format!(
                    "the proof of leaf {index} of {size} has {} hashes, over {depth}",
                    proof.len()
                )
            });
            if size.is_power_of_two() {
                // Every leaf of a complete tree is exactly `depth` levels down.
                sweep.expect(proof.len(), depth, || {
                    format!("leaf {index} of the complete tree {size}")
                });
            }
        }
        // Consistency proofs may have one more hash than the tree has levels.
        for old in [1, size / 3, size / 2, size - 1] {
            if old == 0 || old >= size {
                continue;
            }
            let proof = tree.consistency_proof(old, size).unwrap();
            sweep.require(!proof.is_empty() && proof.len() <= depth + 1, || {
                format!(
                    "the proof from {old} to {size} has {} hashes, over {}",
                    proof.len(),
                    depth + 1
                )
            });
        }
    }
    sweep.finish("proof lengths up to 4096 leaves");
}
