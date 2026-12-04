//! Valid proofs, exhaustively: for every tree up to 70 leaves and every leaf or pair of
//! sizes in it, the crate makes the proof the RFC's recursion makes, and both the crate's
//! verifier and the oracle's second verifier accept it.

use tatarus_merkle::{leaf_hash, verify_consistency, verify_inclusion};

use crate::oracle;
use crate::support::{Sweep, leaves, prefix, tree_of};

const LARGEST: u64 = 70;

#[test]
fn the_inclusion_proof_of_every_leaf_of_every_tree_up_to_70_is_the_rfc_path_and_verifies() {
    let data = leaves(LARGEST);
    let mut sweep = Sweep::default();
    for n in 1..=LARGEST {
        let d = prefix(&data, n);
        let tree = tree_of(d);
        let root = oracle::mth(d);
        sweep.expect(tree.root(), root, || format!("root of {n} leaves"));
        for m in 0..n {
            let item = &d[usize::try_from(m).unwrap()];
            let leaf = oracle::leaf(item);
            let proof = tree.inclusion_proof(m, n).unwrap();
            let context = || format!("leaf {m} of {n}");
            sweep.expect(leaf_hash(item), leaf, || {
                format!("leaf hash, {}", context())
            });
            sweep.expect(proof.clone(), oracle::path(m, d), || {
                format!("PATH, {}", context())
            });
            sweep.expect(proof.len(), oracle::inclusion_len(m, n), || {
                format!("proof length, {}", context())
            });
            sweep.expect(verify_inclusion(&leaf, m, n, &proof, &root), Ok(()), || {
                format!("the crate's verifier, {}", context())
            });
            sweep.require(
                oracle::accepts_inclusion(&leaf, m, n, &proof, &root),
                || format!("the oracle's second verifier, {}", context()),
            );
            // The verifier fed only by the crate: its leaf hash, its root, its proof.
            sweep.expect(
                verify_inclusion(&leaf_hash(item), m, n, &proof, &tree.root()),
                Ok(()),
                || {
                    format!(
                        "the crate's verifier on the crate's own values, {}",
                        context()
                    )
                },
            );
        }
    }
    let checks = sweep.finish("inclusion proofs");
    // 70 * 71 / 2 pairs of (size, index), six checks each, and the 70 roots.
    assert_eq!(checks, 70 + 2485 * 6);
}

#[test]
fn the_consistency_proof_between_every_two_sizes_up_to_70_is_the_rfc_proof_and_verifies() {
    let data = leaves(LARGEST);
    let mut sweep = Sweep::default();
    for new in 2..=LARGEST {
        let d_new = prefix(&data, new);
        let tree = tree_of(d_new);
        let new_root = oracle::mth(d_new);
        for old in 1..new {
            let old_root = oracle::mth(prefix(&data, old));
            let proof = tree.consistency_proof(old, new).unwrap();
            let context = || format!("from {old} to {new}");
            sweep.expect(proof.clone(), oracle::consistency_proof(old, d_new), || {
                format!("PROOF, {}", context())
            });
            sweep.expect(proof.len(), oracle::consistency_len(old, new), || {
                format!("proof length, {}", context())
            });
            sweep.expect(
                verify_consistency(old, new, &proof, &old_root, &new_root),
                Ok(()),
                || format!("the crate's verifier, {}", context()),
            );
            sweep.require(
                oracle::accepts_consistency(old, new, &proof, &old_root, &new_root),
                || format!("the oracle's second verifier, {}", context()),
            );
            // The verifier fed only by the crate: both roots come from the tree.
            sweep.expect(
                verify_consistency(old, new, &proof, &tree.root_at(old).unwrap(), &tree.root()),
                Ok(()),
                || {
                    format!(
                        "the crate's verifier on the crate's own roots, {}",
                        context()
                    )
                },
            );
        }
    }
    let checks = sweep.finish("consistency proofs");
    // 70 * 69 / 2 pairs of sizes, five checks each.
    assert_eq!(checks, 2415 * 5);
}

#[test]
fn a_tree_is_consistent_with_itself_by_the_empty_proof() {
    let data = leaves(LARGEST);
    for n in 1..=LARGEST {
        let tree = tree_of(prefix(&data, n));
        let root = oracle::mth(prefix(&data, n));
        assert_eq!(tree.consistency_proof(n, n), Ok(Vec::new()), "size {n}");
        assert_eq!(
            verify_consistency(n, n, &[], &root, &root),
            Ok(()),
            "size {n}"
        );
        assert!(
            oracle::accepts_consistency(n, n, &[], &root, &root),
            "size {n}"
        );
    }
}

#[test]
fn every_tree_extends_the_empty_tree_by_the_empty_proof() {
    let data = leaves(LARGEST);
    let empty = oracle::empty();
    for n in 0..=LARGEST {
        let tree = tree_of(prefix(&data, n));
        let root = oracle::mth(prefix(&data, n));
        assert_eq!(tree.consistency_proof(0, n), Ok(Vec::new()), "size {n}");
        assert_eq!(
            verify_consistency(0, n, &[], &empty, &root),
            Ok(()),
            "size {n}"
        );
    }
}

#[test]
fn the_examples_that_the_documentation_of_the_verifiers_gives_are_true() {
    // `verify_inclusion`: the proof for leaf 0 of a tree of 3 is accepted for leaf 0 of 4
    // against the root of the 3, and the proof for leaf 0 of a tree of 4 is accepted for
    // leaf 0 of 3 against the root of the 4.
    let data = leaves(4);
    let (three, four) = (tree_of(prefix(&data, 3)), tree_of(&data));
    let leaf = leaf_hash(&data[0]);
    assert_eq!(
        verify_inclusion(
            &leaf,
            0,
            4,
            &three.inclusion_proof(0, 3).unwrap(),
            &three.root()
        ),
        Ok(())
    );
    assert_eq!(
        verify_inclusion(
            &leaf,
            0,
            3,
            &four.inclusion_proof(0, 4).unwrap(),
            &four.root()
        ),
        Ok(())
    );
    // `verify_consistency`: the proof that a tree of 2 leaves extends a tree of 1 is accepted
    // as the proof that a tree of 3 leaves extends a tree of 2, against the same two roots.
    let (one, two) = (tree_of(prefix(&data, 1)), tree_of(prefix(&data, 2)));
    assert_eq!(
        verify_consistency(
            2,
            3,
            &two.consistency_proof(1, 2).unwrap(),
            &one.root(),
            &two.root()
        ),
        Ok(())
    );
}
