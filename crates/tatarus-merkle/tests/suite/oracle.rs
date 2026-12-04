//! A second implementation of RFC 9162 section 2.1 that shares no code with the crate.
//!
//! It calls `tatarus_crypto::sha256` and nothing from `tatarus-merkle`: the `0x00` and `0x01`
//! prefixed inputs are built here, byte by byte. It follows the recursive definitions of the
//! RFC (MTH, PATH, PROOF and SUBPROOF) over a slice of leaf data. Its two verifiers rebuild
//! the root or roots by a recursion that mirrors how the proof was built, the last element of
//! a proof being the sibling at the top of the tree; they do not use the bit-shifting
//! algorithms of sections 2.1.3.2 and 2.1.4.2 that the crate does.
//!
//! Sizes and indexes are `u64`, as in the crate's API, and become `usize` only where a slice
//! is cut. Everything that does not need leaf data (the verifiers, the shapes and the
//! verdicts) works for any size, so the large-tree tests use it too.

use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

/// 2^53 - 1, written out so that it does not depend on the crate's constant.
pub(crate) const MAX_SIZE: u64 = 9_007_199_254_740_991;
/// The most hashes a proof may hold, as documented.
pub(crate) const MAX_PROOF: usize = 64;

/// The hash of a leaf: SHA-256 over `0x00` and the data.
pub(crate) fn leaf(data: &[u8]) -> Sha256Digest {
    let mut input = vec![0x00];
    input.extend_from_slice(data);
    sha256(&input)
}

/// The hash of an interior node: SHA-256 over `0x01`, the left hash and the right hash.
pub(crate) fn node(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    let mut input = vec![0x01];
    input.extend_from_slice(left.as_bytes());
    input.extend_from_slice(right.as_bytes());
    sha256(&input)
}

/// The hash of no leaves: SHA-256 of the empty string.
pub(crate) fn empty() -> Sha256Digest {
    sha256(b"")
}

/// The largest power of two strictly less than `n`, for `n >= 2`, found by counting up.
pub(crate) fn split(n: u64) -> u64 {
    assert!(n >= 2, "there is no split of fewer than two leaves");
    let mut k = 1u64;
    while let Some(next) = k.checked_mul(2) {
        if next >= n {
            break;
        }
        k = next;
    }
    k
}

fn count(d: &[Vec<u8>]) -> u64 {
    u64::try_from(d.len()).unwrap()
}

fn cut(d: &[Vec<u8>], k: u64) -> (&[Vec<u8>], &[Vec<u8>]) {
    d.split_at(usize::try_from(k).unwrap())
}

/// MTH(D[n]): the Merkle tree hash of the leaf data in `d`.
pub(crate) fn mth(d: &[Vec<u8>]) -> Sha256Digest {
    match d {
        [] => empty(),
        [only] => leaf(only),
        _ => {
            let (left, right) = cut(d, split(count(d)));
            node(&mth(left), &mth(right))
        }
    }
}

/// PATH(m, D[n]): the sibling hashes from the leaf up to the root, the deepest first.
pub(crate) fn path(m: u64, d: &[Vec<u8>]) -> Vec<Sha256Digest> {
    let n = count(d);
    assert!(m < n, "PATH needs m < n");
    if n == 1 {
        return Vec::new();
    }
    let k = split(n);
    let (left, right) = cut(d, k);
    if m < k {
        let mut out = path(m, left);
        out.push(mth(right));
        out
    } else {
        let mut out = path(m - k, right);
        out.push(mth(left));
        out
    }
}

/// SUBPROOF(m, D[n], b).
pub(crate) fn subproof(m: u64, d: &[Vec<u8>], complete: bool) -> Vec<Sha256Digest> {
    let n = count(d);
    assert!(1 <= m && m <= n, "SUBPROOF needs 1 <= m <= n");
    if m == n {
        return if complete { Vec::new() } else { vec![mth(d)] };
    }
    let k = split(n);
    let (left, right) = cut(d, k);
    if m <= k {
        let mut out = subproof(m, left, complete);
        out.push(mth(right));
        out
    } else {
        let mut out = subproof(m - k, right, false);
        out.push(mth(left));
        out
    }
}

/// PROOF(m, D[n]) = SUBPROOF(m, D[n], true).
pub(crate) fn consistency_proof(m: u64, d: &[Vec<u8>]) -> Vec<Sha256Digest> {
    subproof(m, d, true)
}

// ---- The second verifiers: rebuild the roots by the recursion that built the proof ----

/// The root that `path` leads to from `leaf_hash`, the leaf at index `m` of a tree of `n`
/// leaves. `None` when the path has the wrong number of hashes for `m` and `n`.
pub(crate) fn inclusion_root(
    m: u64,
    n: u64,
    leaf_hash: &Sha256Digest,
    path: &[Sha256Digest],
) -> Option<Sha256Digest> {
    if n == 1 {
        return path.is_empty().then_some(*leaf_hash);
    }
    let (last, rest) = path.split_last()?;
    let k = split(n);
    if m < k {
        Some(node(&inclusion_root(m, k, leaf_hash, rest)?, last))
    } else {
        Some(node(last, &inclusion_root(m - k, n - k, leaf_hash, rest)?))
    }
}

/// The `(old, new)` roots that `proof` leads to for a tree of `m` leaves inside a tree of `n`.
/// `old_root` stands for the old tree wherever the proof leaves the old tree's own root out.
/// `None` when the proof has the wrong number of hashes.
pub(crate) fn consistency_roots(
    m: u64,
    n: u64,
    complete: bool,
    proof: &[Sha256Digest],
    old_root: &Sha256Digest,
) -> Option<(Sha256Digest, Sha256Digest)> {
    if m == n {
        return if complete {
            proof.is_empty().then_some((*old_root, *old_root))
        } else {
            match proof {
                [hash] => Some((*hash, *hash)),
                _ => None,
            }
        };
    }
    let (last, rest) = proof.split_last()?;
    let k = split(n);
    if m <= k {
        let (old, new_left) = consistency_roots(m, k, complete, rest, old_root)?;
        Some((old, node(&new_left, last)))
    } else {
        let (old_right, new_right) = consistency_roots(m - k, n - k, false, rest, old_root)?;
        Some((node(last, &old_right), node(last, &new_right)))
    }
}

/// Whether the second verifier accepts an inclusion proof.
pub(crate) fn accepts_inclusion(
    leaf_hash: &Sha256Digest,
    m: u64,
    n: u64,
    path: &[Sha256Digest],
    root: &Sha256Digest,
) -> bool {
    1 <= n && m < n && inclusion_root(m, n, leaf_hash, path).as_ref() == Some(root)
}

/// Whether the second verifier accepts a consistency proof, for `1 <= old < new`, and for
/// `old == new` by the empty proof.
pub(crate) fn accepts_consistency(
    old: u64,
    new: u64,
    proof: &[Sha256Digest],
    old_root: &Sha256Digest,
    new_root: &Sha256Digest,
) -> bool {
    if old < 1 || old > new {
        return false;
    }
    consistency_roots(old, new, true, proof, old_root)
        .is_some_and(|(old_got, new_got)| old_got == *old_root && new_got == *new_root)
}

// ---- Shapes: which way the recursion turns, and so what a proof can be taken for ----

/// A step of the recursion: into the left part of a tree, or into the right part.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Turn {
    Left,
    Right,
}

/// The turns the recursion of PATH takes from the root down to leaf `m` of `n` leaves. The
/// proof has one hash for each turn. Two (index, size) pairs with the same turns hash a
/// proof into a root by the same steps, so a proof for one is accepted for the other.
pub(crate) fn inclusion_shape(mut m: u64, mut n: u64) -> Vec<Turn> {
    assert!(m < n, "a shape needs m < n");
    let mut turns = Vec::new();
    while n > 1 {
        let k = split(n);
        if m < k {
            turns.push(Turn::Left);
            n = k;
        } else {
            turns.push(Turn::Right);
            m -= k;
            n -= k;
        }
    }
    turns
}

/// The turns the recursion of SUBPROOF takes down to the subtree that ends it. The proof has
/// one hash for each turn, and one more when any turn was to the right (then `b` was set to
/// false, and the root of the subtree is part of the proof).
pub(crate) fn consistency_shape(mut m: u64, mut n: u64) -> Vec<Turn> {
    assert!(1 <= m && m <= n, "a shape needs 1 <= m <= n");
    let mut turns = Vec::new();
    while m != n {
        let k = split(n);
        if m <= k {
            turns.push(Turn::Left);
            n = k;
        } else {
            turns.push(Turn::Right);
            m -= k;
            n -= k;
        }
    }
    turns
}

/// How many hashes an inclusion proof has for leaf `m` of `n`.
pub(crate) fn inclusion_len(m: u64, n: u64) -> usize {
    inclusion_shape(m, n).len()
}

/// How many hashes a consistency proof has from `m` to `n`, for `1 <= m <= n`.
pub(crate) fn consistency_len(m: u64, n: u64) -> usize {
    let turns = consistency_shape(m, n);
    let all_left = turns.iter().all(|turn| *turn == Turn::Left);
    turns.len() + usize::from(!all_left)
}

// ---- Verdicts: what the documentation says a verifier answers ----

/// The documented answers of a verifier, as an enum of its own so that this module does not
/// name the crate's error type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Verdict {
    Accept,
    OutOfRange,
    WrongLength,
    RootMismatch,
}

/// What `verify_inclusion` is documented to answer: `OutOfRange` when the size is above the
/// maximum or the index is not below it, `WrongLength` when the proof is longer than the
/// maximum or has the wrong number of hashes for the sizes, `RootMismatch` when the hashes
/// lead to another root.
pub(crate) fn inclusion_verdict(
    leaf_hash: &Sha256Digest,
    m: u64,
    n: u64,
    path: &[Sha256Digest],
    root: &Sha256Digest,
) -> Verdict {
    if n > MAX_SIZE || m >= n {
        return Verdict::OutOfRange;
    }
    if path.len() > MAX_PROOF || path.len() != inclusion_len(m, n) {
        return Verdict::WrongLength;
    }
    let got = inclusion_root(m, n, leaf_hash, path).expect("the length was checked");
    if got == *root {
        Verdict::Accept
    } else {
        Verdict::RootMismatch
    }
}

/// What `verify_consistency` is documented to answer. Equal sizes need the empty proof and
/// equal roots; an old size of zero needs the empty proof and the empty root as `old_root`
/// (and says nothing about `new_root` when the new size is above zero); otherwise the sizes
/// call for a proof of a length that they fix.
pub(crate) fn consistency_verdict(
    old: u64,
    new: u64,
    proof: &[Sha256Digest],
    old_root: &Sha256Digest,
    new_root: &Sha256Digest,
) -> Verdict {
    if new > MAX_SIZE || old > new {
        return Verdict::OutOfRange;
    }
    if proof.len() > MAX_PROOF {
        return Verdict::WrongLength;
    }
    if old == 0 {
        // Both documented lines apply when `new` is zero as well: the proof is empty, the
        // root is the root of no leaves, and the two roots are equal.
        if !proof.is_empty() {
            return Verdict::WrongLength;
        }
        if *old_root != empty() || (new == 0 && new_root != old_root) {
            return Verdict::RootMismatch;
        }
        return Verdict::Accept;
    }
    if old == new {
        if !proof.is_empty() {
            return Verdict::WrongLength;
        }
        return if old_root == new_root {
            Verdict::Accept
        } else {
            Verdict::RootMismatch
        };
    }
    if proof.len() != consistency_len(old, new) {
        return Verdict::WrongLength;
    }
    let (old_got, new_got) =
        consistency_roots(old, new, true, proof, old_root).expect("the length was checked");
    if old_got == *old_root && new_got == *new_root {
        Verdict::Accept
    } else {
        Verdict::RootMismatch
    }
}
