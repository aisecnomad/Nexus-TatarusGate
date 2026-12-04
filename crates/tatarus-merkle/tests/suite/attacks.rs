//! The attacks that OBS-073 names, shown to work against a tree without the prefixes and to
//! fail against the crate: "A tree built without the prefixes yields a different root, and an
//! inner node cannot be passed off as a leaf in an inclusion proof." A few more attacks on a
//! receipt log follow: a repeated last leaf, a receipt with other content, and the limit of
//! what an inclusion proof says about the size of the tree.
//!
//! The tree without the prefixes exists only here. It is the same recursion as the RFC's with
//! the hash of a leaf `SHA-256(data)` and the hash of a node `SHA-256(left || right)`.

use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;
use tatarus_merkle::{
    ProofError, Tree, empty_root, leaf_hash, node_hash, verify_consistency, verify_inclusion,
};

use crate::oracle;
use crate::support::{fixed_digest, flip_bit, leaf_data, leaves, prefix, tree_of};

// ---- The tree without the prefixes, and the same recursion with the real prefixes ----

/// `MTH` with the hash of a leaf and the hash of a node given as functions.
fn mth_with(
    d: &[Vec<u8>],
    leaf: &dyn Fn(&[u8]) -> Sha256Digest,
    node: &dyn Fn(&Sha256Digest, &Sha256Digest) -> Sha256Digest,
) -> Sha256Digest {
    match d {
        [] => sha256(b""),
        [only] => leaf(only),
        _ => {
            let k = usize::try_from(oracle::split(u64::try_from(d.len()).unwrap())).unwrap();
            let (left, right) = d.split_at(k);
            node(&mth_with(left, leaf, node), &mth_with(right, leaf, node))
        }
    }
}

/// The root that `path` leads to from `leaf` for leaf `m` of `n`, the same recursion as the
/// oracle's, with the hash of a node given as a function.
fn root_from_path_with(
    m: u64,
    n: u64,
    leaf: &Sha256Digest,
    path: &[Sha256Digest],
    node: &dyn Fn(&Sha256Digest, &Sha256Digest) -> Sha256Digest,
) -> Option<Sha256Digest> {
    if n == 1 {
        return path.is_empty().then_some(*leaf);
    }
    let (last, rest) = path.split_last()?;
    let k = oracle::split(n);
    if m < k {
        Some(node(&root_from_path_with(m, k, leaf, rest, node)?, last))
    } else {
        Some(node(
            last,
            &root_from_path_with(m - k, n - k, leaf, rest, node)?,
        ))
    }
}

/// The hash of a leaf without the prefix.
fn plain_leaf(data: &[u8]) -> Sha256Digest {
    sha256(data)
}

/// The hash of a node without the prefix.
fn plain_node(left: &Sha256Digest, right: &Sha256Digest) -> Sha256Digest {
    sha256(&concat(left, right))
}

fn plain_mth(d: &[Vec<u8>]) -> Sha256Digest {
    mth_with(d, &plain_leaf, &plain_node)
}

/// What a verifier of the tree without prefixes does: it hashes the data it is given as a leaf
/// and folds in the siblings.
fn plain_verify_inclusion(
    data: &[u8],
    m: u64,
    n: u64,
    path: &[Sha256Digest],
    root: &Sha256Digest,
) -> bool {
    m < n && root_from_path_with(m, n, &plain_leaf(data), path, &plain_node).as_ref() == Some(root)
}

/// The 64 bytes of two digests, one after the other.
fn concat(left: &Sha256Digest, right: &Sha256Digest) -> Vec<u8> {
    [left.as_bytes().as_slice(), right.as_bytes().as_slice()].concat()
}

/// The hashes of the four leaves of the tree over `leaf 0` to `leaf 3`, the two interior nodes
/// above them, and the root, all computed with the crate.
struct Four {
    leaf_hashes: Vec<Sha256Digest>,
    a: Sha256Digest,
    b: Sha256Digest,
    root: Sha256Digest,
}

fn four() -> Four {
    let data = leaves(4);
    let tree = tree_of(&data);
    let leaf_hashes: Vec<_> = data.iter().map(|d| leaf_hash(d)).collect();
    let a = node_hash(&leaf_hashes[0], &leaf_hashes[1]);
    let b = node_hash(&leaf_hashes[2], &leaf_hashes[3]);
    let root = tree.root();
    assert_eq!(root, node_hash(&a, &b));
    Four {
        leaf_hashes,
        a,
        b,
        root,
    }
}

#[test]
fn the_tree_without_prefixes_is_the_same_recursion_and_differs_only_in_what_it_hashes() {
    // The control for the attacks below: with the real prefixes the same recursion gives the
    // oracle's root, so a difference in the roots is the prefixes' doing.
    let data = leaves(40);
    for n in 0..=40 {
        let d = prefix(&data, n);
        assert_eq!(
            mth_with(d, &oracle::leaf, &oracle::node),
            oracle::mth(d),
            "size {n}"
        );
    }
}

#[test]
fn a_tree_built_without_the_prefixes_has_a_different_root_at_every_size_from_1_to_9() {
    let data = leaves(9);
    for n in 1..=9 {
        let real = tree_of(prefix(&data, n)).root();
        let plain = plain_mth(prefix(&data, n));
        assert_ne!(real, plain, "size {n}");
    }
}

#[test]
fn the_hash_of_two_child_hashes_taken_as_a_leaf_is_not_the_hash_of_the_node_they_make() {
    // Every hash of a real tree of 8 leaves: the leaf hashes, the four, the two and the root.
    let data = leaves(8);
    let mut hashes: Vec<Sha256Digest> = data.iter().map(|d| leaf_hash(d)).collect();
    let mut level = hashes.clone();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|pair| node_hash(&pair[0], &pair[1]))
            .collect();
        hashes.extend(level.iter().copied());
    }
    assert_eq!(hashes.len(), 15);
    assert_eq!(*hashes.last().unwrap(), tree_of(&data).root());
    for left in &hashes {
        for right in &hashes {
            let both = concat(left, right);
            assert_ne!(leaf_hash(&both), node_hash(left, right));
            // The two inputs differ in the first byte, and that is the whole difference.
            assert_eq!(leaf_hash(&both), oracle::leaf(&both));
            assert_eq!(node_hash(left, right), oracle::node(left, right));
        }
    }
}

#[test]
fn without_the_prefixes_the_root_does_not_pin_the_shape_and_an_inner_node_passes_as_a_leaf() {
    // This is the attack the prefixes exist to stop, shown against the tree without them.
    let data = leaves(4);
    let plain_leaf_hashes: Vec<_> = data.iter().map(|d| plain_leaf(d)).collect();
    let plain_a = plain_node(&plain_leaf_hashes[0], &plain_leaf_hashes[1]);
    let plain_b = plain_node(&plain_leaf_hashes[2], &plain_leaf_hashes[3]);
    let plain_root = plain_mth(&data);
    assert_eq!(plain_root, plain_node(&plain_a, &plain_b));

    // A tree of two leaves, which are the 64-byte strings (lh0 || lh1) and (lh2 || lh3), has
    // the root of the tree of four: the root does not say how many leaves there are.
    let x = concat(&plain_leaf_hashes[0], &plain_leaf_hashes[1]);
    let y = concat(&plain_leaf_hashes[2], &plain_leaf_hashes[3]);
    assert_eq!(plain_mth(&[x.clone(), y.clone()]), plain_root);

    // So the string (lh0 || lh1) is "included" at index 0 of a tree of 2 with the root of the
    // tree of four, by the one sibling that is the other interior node.
    assert!(plain_verify_inclusion(&x, 0, 2, &[plain_b], &plain_root));
    assert!(plain_verify_inclusion(&y, 1, 2, &[plain_a], &plain_root));
    // Not one of them is data that the tree of four holds.
    assert!(!data.contains(&x) && !data.contains(&y));
}

#[test]
fn with_the_prefixes_an_inner_node_cannot_be_passed_off_as_a_leaf_in_an_inclusion_proof() {
    let Four {
        leaf_hashes,
        a,
        b,
        root,
    } = four();
    let x = concat(&leaf_hashes[0], &leaf_hashes[1]);
    let y = concat(&leaf_hashes[2], &leaf_hashes[3]);

    // The tree over the two 64-byte strings has another root than the tree over four leaves.
    let mut two = Tree::new();
    assert_eq!(two.append(&x), Ok(0));
    assert_eq!(two.append(&y), Ok(1));
    assert_ne!(two.root(), root);
    assert_eq!(two.root(), node_hash(&leaf_hash(&x), &leaf_hash(&y)));

    // And the string (lh0 || lh1) is refused as leaf 0 of a tree of two with the real root,
    // as is the other one as leaf 1, with the sibling that would make it work without prefixes.
    assert_eq!(
        verify_inclusion(&leaf_hash(&x), 0, 2, &[b], &root),
        Err(ProofError::RootMismatch)
    );
    assert_eq!(
        verify_inclusion(&leaf_hash(&y), 1, 2, &[a], &root),
        Err(ProofError::RootMismatch)
    );
    // The hash of the node itself is a different hash from the hash of the leaf made of its
    // two children.
    assert_ne!(leaf_hash(&x), a);
    assert_ne!(leaf_hash(&y), b);
}

#[test]
fn verify_inclusion_takes_a_hash_so_the_size_must_come_from_a_signed_checkpoint() {
    // The function is given a leaf *hash*. It cannot tell an interior node from a leaf, so the
    // interior node `a` is accepted as leaf 0 of a tree of 2 whose root is the root of the tree
    // of 4. That is not a hole in the crate, it is what a hash is. What stops it is that a
    // caller computes the leaf hash from the data itself, with `leaf_hash`, and takes the size
    // from a signed checkpoint: with the real size of 4 the same call is refused.
    let Four { a, b, root, .. } = four();
    assert_eq!(verify_inclusion(&a, 0, 2, &[b], &root), Ok(()));
    assert_eq!(
        verify_inclusion(&a, 0, 4, &[b], &root),
        Err(ProofError::WrongLength)
    );
}

#[test]
fn an_inclusion_proof_does_not_bind_the_tree_size() {
    // FINDING (documentation, not arithmetic). Smallest case: the proof of leaf 0 of a tree of
    // 3 leaves is accepted, against the root of that tree, as a proof of leaf 0 of a tree of 4.
    // The algorithm of RFC 9162 section 2.1.3.2 uses the size to choose the side of each
    // sibling and to count the hashes; leaf 0 turns left at both levels of a tree of 3 and of
    // a tree of 4, so both sizes take the same two hashes in the same order. The oracle's own
    // verifier, which works by recursion, agrees. See `refusals.rs` for the whole set.
    //
    // A root is not a commitment to a size, and a proof is not either. A verifier that takes
    // the size from the prover and not from a checkpoint it has verified accepts a leaf in
    // "the tree of 4" that has the root of a tree of 3.
    let data = leaves(3);
    let tree = tree_of(&data);
    let root3 = tree.root();
    let proof = tree.inclusion_proof(0, 3).unwrap();
    let leaf = leaf_hash(&data[0]);
    assert_eq!(verify_inclusion(&leaf, 0, 3, &proof, &root3), Ok(()));
    assert_eq!(verify_inclusion(&leaf, 0, 4, &proof, &root3), Ok(()));
    assert!(oracle::accepts_inclusion(&leaf, 0, 4, &proof, &root3));
    // The real tree of 4 leaves has another root, and another last hash in its proof.
    let tree4 = tree_of(&leaves(4));
    assert_ne!(tree4.root(), root3);
    assert_ne!(tree4.inclusion_proof(0, 4).unwrap(), proof);
    assert_eq!(
        verify_inclusion(&leaf, 0, 4, &proof, &tree4.root()),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn a_consistency_proof_does_not_bind_the_sizes_so_both_must_come_from_signed_checkpoints() {
    // FINDING (documentation, not arithmetic): the same for consistency proofs. The proof that
    // a tree of 2 extends a tree of 1 (its one hash is the second leaf) is accepted, with the
    // same two roots, as a proof that a tree of 3 extends a tree of 2: the old "tree of 2" has
    // the root of a tree of one leaf. The sizes only choose sides and count hashes.
    let data = leaves(2);
    let tree = tree_of(&data);
    let (root1, root2) = (tree.root_at(1).unwrap(), tree.root());
    let proof = tree.consistency_proof(1, 2).unwrap();
    assert_eq!(verify_consistency(1, 2, &proof, &root1, &root2), Ok(()));
    assert_eq!(verify_consistency(2, 3, &proof, &root1, &root2), Ok(()));
    assert!(oracle::accepts_consistency(2, 3, &proof, &root1, &root2));
}

#[test]
fn append_takes_data_and_not_hashes_so_a_digest_appended_becomes_a_leaf_of_its_own() {
    let Four {
        leaf_hashes,
        a,
        b,
        root,
    } = four();
    for digest in [a, b, root, leaf_hashes[0], fixed_digest()] {
        let mut tree = Tree::new();
        assert_eq!(tree.append(digest.as_bytes()), Ok(0));
        let leaf = leaf_hash(digest.as_bytes());
        // The leaf's hash is the hash of the 32 bytes as data, and never the digest itself.
        assert_eq!(tree.root(), leaf);
        assert_eq!(leaf, oracle::leaf(digest.as_bytes()));
        assert_ne!(leaf, digest);
        assert_ne!(tree.root(), digest);
        // The digest does not verify as the leaf hash of that leaf; the hash of its bytes does.
        assert_eq!(
            verify_inclusion(&digest, 0, 1, &[], &tree.root()),
            Err(ProofError::RootMismatch)
        );
        assert_eq!(verify_inclusion(&leaf, 0, 1, &[], &tree.root()), Ok(()));
    }
    // Appending the two interior nodes as data does not rebuild the root of the tree of four.
    let mut tree = Tree::new();
    assert_eq!(tree.append(a.as_bytes()), Ok(0));
    assert_eq!(tree.append(b.as_bytes()), Ok(1));
    assert_ne!(tree.root(), root);
    assert_eq!(
        tree.root(),
        node_hash(&leaf_hash(a.as_bytes()), &leaf_hash(b.as_bytes()))
    );
}

// ---- More attacks on a receipt log ----

#[test]
fn a_tree_with_its_last_leaf_repeated_has_another_root() {
    // Some Merkle trees pair an odd last node with itself, so that a log of n leaves and the
    // same log with its last leaf repeated have one root (CVE-2012-2459 was that in Bitcoin).
    // The tree of RFC 9162 does not, and a repeated receipt changes the root at every size.
    let data = leaves(41);
    for n in 1..=40 {
        let d = prefix(&data, n);
        let mut repeated = d.to_vec();
        repeated.push(d[d.len() - 1].clone());
        assert_ne!(tree_of(d).root(), tree_of(&repeated).root(), "size {n}");
        // And for the sizes up to the next power of two, so that no padding to a power of two
        // gives the root of the shorter log either.
        let mut padded = d.to_vec();
        while !padded.len().is_power_of_two() {
            padded.push(d[d.len() - 1].clone());
            assert_ne!(
                tree_of(d).root(),
                tree_of(&padded).root(),
                "size {n}, padded"
            );
        }
    }
}

#[test]
fn a_tree_of_one_empty_leaf_is_not_the_empty_tree() {
    let mut tree = Tree::new();
    assert_eq!(tree.append(b""), Ok(0));
    assert_eq!(tree.root(), leaf_hash(b""));
    assert_ne!(tree.root(), empty_root());
    assert_ne!(tree.root(), Tree::new().root());
    // A tree of two empty leaves is neither of them, and is not the node of two empty roots.
    assert_eq!(tree.append(b""), Ok(1));
    assert_ne!(tree.root(), empty_root());
    assert_ne!(tree.root(), node_hash(&empty_root(), &empty_root()));
}

#[test]
fn leaf_data_that_begins_with_the_node_prefix_byte_is_still_hashed_as_a_leaf() {
    // The prefix is added in front of the data and the data is not looked at: data that starts
    // with 0x01, or with 0x00, does not turn a leaf into a node.
    let (left, right) = (fixed_digest(), flip_bit(&fixed_digest(), 3));
    for lead in [0x00u8, 0x01] {
        let mut data = vec![lead];
        data.extend_from_slice(&concat(&left, &right));
        assert_ne!(leaf_hash(&data), node_hash(&left, &right), "lead {lead}");
        assert_eq!(leaf_hash(&data), oracle::leaf(&data), "lead {lead}");
    }
    // Data that is exactly 0x01 || left || right is 65 bytes that get a 0x00 in front, so its
    // leaf hash is not the hash of those 65 bytes, which is the hash of the node.
    let mut node_input = vec![0x01];
    node_input.extend_from_slice(&concat(&left, &right));
    assert_eq!(oracle::node(&left, &right), sha256(&node_input));
    assert_ne!(leaf_hash(&node_input), sha256(&node_input));
}

#[test]
fn a_receipt_with_other_content_is_refused_at_every_index() {
    // The point of the log: a proof for the receipt that is in it is no proof for any other.
    const N: u64 = 20;
    let data = leaves(N);
    let tree = tree_of(&data);
    let root = tree.root();
    let mut checked = 0;
    for m in 0..N {
        let proof = tree.inclusion_proof(m, N).unwrap();
        let own = &data[usize::try_from(m).unwrap()];
        assert_eq!(
            verify_inclusion(&leaf_hash(own), m, N, &proof, &root),
            Ok(())
        );
        // Every other receipt of the log, and altered copies of this one.
        let mut forged: Vec<Vec<u8>> = data.iter().filter(|d| *d != own).cloned().collect();
        let mut longer = own.clone();
        longer.push(0);
        let mut shorter = own.clone();
        shorter.pop();
        let mut prefixed = vec![0u8];
        prefixed.extend_from_slice(own);
        let mut flipped = own.clone();
        flipped[0] ^= 1;
        forged.extend([
            longer,
            shorter,
            prefixed,
            flipped,
            Vec::new(),
            leaf_data(m + 1000),
        ]);
        for other in &forged {
            checked += 1;
            assert_eq!(
                verify_inclusion(&leaf_hash(other), m, N, &proof, &root),
                Err(ProofError::RootMismatch),
                "leaf {m} offered with the content {other:?}"
            );
        }
    }
    assert_eq!(checked, 20 * (19 + 6));
}
