//! The `Tree`: indexes and lengths, its root at every size, the bounds the documentation
//! gives for each query, and the proofs of one tree for every size it has had.

use tatarus_merkle::{
    MAX_TREE_SIZE, ProofError, Tree, empty_root, leaf_hash, node_hash, verify_consistency,
    verify_inclusion,
};

use crate::oracle;
use crate::support::{Sweep, leaves, prefix, tree_of};

#[test]
fn appends_return_sequential_indexes_and_the_length_follows() {
    let data = leaves(130);
    let mut tree = Tree::new();
    assert!(tree.is_empty());
    assert_eq!(tree.len(), 0);
    for (i, item) in data.iter().enumerate() {
        let index = u64::try_from(i).unwrap();
        assert_eq!(tree.append(item), Ok(index));
        assert_eq!(tree.len(), index + 1);
        assert!(!tree.is_empty());
    }
}

#[test]
fn a_new_tree_is_empty_and_its_root_is_the_root_of_no_leaves() {
    for tree in [Tree::new(), Tree::default()] {
        assert!(tree.is_empty());
        assert_eq!(tree.len(), 0);
        assert_eq!(tree.root(), oracle::empty());
        assert_eq!(tree.root(), empty_root());
        assert_eq!(tree.root_at(0), Ok(oracle::empty()));
    }
}

#[test]
fn the_root_equals_the_oracle_tree_hash_at_every_size_up_to_130_and_stays_available() {
    const LARGEST: u64 = 130;
    let data = leaves(LARGEST);
    // The oracle's answer for every size, computed once, from the definition.
    let expected: Vec<_> = (0..=LARGEST)
        .map(|size| oracle::mth(prefix(&data, size)))
        .collect();
    let mut tree = Tree::new();
    assert_eq!(tree.root(), expected[0]);
    let mut sweep = Sweep::default();
    for len in 1..=LARGEST {
        tree.append(&data[usize::try_from(len - 1).unwrap()])
            .unwrap();
        sweep.expect(tree.root(), expected[usize::try_from(len).unwrap()], || {
            format!("root() after {len} appends")
        });
        // Every earlier root is still there: the tree only grows.
        for size in 0..=len {
            sweep.expect(
                tree.root_at(size),
                Ok(expected[usize::try_from(size).unwrap()]),
                || format!("root_at({size}) with {len} leaves"),
            );
        }
        sweep.expect(tree.root_at(len + 1), Err(ProofError::OutOfRange), || {
            format!("root_at({}) with {len} leaves", len + 1)
        });
    }
    // For each length: one root(), `length + 1` calls of root_at() and one refusal.
    let checks = sweep.finish("roots");
    assert_eq!(checks, 130 * 131 / 2 + 3 * 130);
}

/// Appends `data` to a new tree in groups of the given sizes, asking the tree for its root, a
/// proof and a consistency proof after every group, and returns it.
fn built_in_groups(data: &[Vec<u8>], groups: &[usize]) -> Tree {
    assert!(
        groups.iter().all(|size| *size > 0),
        "a group of no leaves never ends"
    );
    let mut tree = Tree::new();
    let mut rest = data;
    for size in groups.iter().cycle() {
        if rest.is_empty() {
            break;
        }
        let (now, later) = rest.split_at((*size).min(rest.len()));
        for item in now {
            tree.append(item).unwrap();
        }
        rest = later;
        let len = tree.len();
        assert_eq!(tree.root_at(len), Ok(tree.root()));
        assert!(tree.inclusion_proof(len - 1, len).is_ok());
        assert!(tree.consistency_proof(1, len).is_ok());
    }
    tree
}

#[test]
fn the_root_does_not_depend_on_how_the_appends_are_batched_or_interleaved_with_queries() {
    let data = leaves(200);
    let expected = oracle::mth(&data);
    let straight = tree_of(&data);
    assert_eq!(straight.root(), expected);
    let schedules: [&[usize]; 6] = [
        &[1],
        &[2],
        &[3, 5],
        &[1, 2, 3, 5, 8, 13, 21, 34],
        &[64],
        &[199, 1],
    ];
    for groups in schedules {
        let tree = built_in_groups(&data, groups);
        assert_eq!(tree.len(), 200, "groups {groups:?}");
        assert_eq!(tree.root(), expected, "groups {groups:?}");
        for size in [1, 2, 3, 7, 8, 9, 100, 127, 128, 129, 200] {
            assert_eq!(
                tree.root_at(size),
                straight.root_at(size),
                "groups {groups:?}, size {size}"
            );
        }
        for (index, size) in [(0, 1), (0, 200), (199, 200), (64, 100), (99, 100)] {
            assert_eq!(
                tree.inclusion_proof(index, size),
                straight.inclusion_proof(index, size),
                "groups {groups:?}, leaf {index} of {size}"
            );
        }
        for (old, new) in [(1, 2), (7, 8), (100, 200), (128, 200), (199, 200)] {
            assert_eq!(
                tree.consistency_proof(old, new),
                straight.consistency_proof(old, new),
                "groups {groups:?}, from {old} to {new}"
            );
        }
    }
}

#[test]
fn a_tree_rebuilt_from_the_same_data_has_the_same_root_and_proofs() {
    // A caller that restarts rebuilds the tree by appending the same data in the same order.
    let data = leaves(77);
    let first = tree_of(&data);
    let second = tree_of(&data);
    assert_eq!(first.root(), second.root());
    for size in 1..=77 {
        assert_eq!(first.root_at(size), second.root_at(size));
        assert_eq!(
            first.inclusion_proof(size / 2, size),
            second.inclusion_proof(size / 2, size)
        );
    }
}

#[test]
fn a_clone_grows_independently_of_the_original() {
    let data = leaves(10);
    let original = tree_of(&data);
    let mut copy = original.clone();
    let before = original.root();
    assert_eq!(copy.root(), before);
    assert_eq!(copy.append(b"only in the copy"), Ok(10));
    assert_eq!(original.len(), 10);
    assert_eq!(original.root(), before);
    assert_eq!(copy.len(), 11);
    assert_ne!(copy.root(), before);
    // The copy still has the original's root at the original's size.
    assert_eq!(copy.root_at(10), Ok(before));
    let mut grown = data.clone();
    grown.push(b"only in the copy".to_vec());
    assert_eq!(copy.root(), oracle::mth(&grown));
    // The original takes other data at the same index without being touched by the copy.
    let mut other = original.clone();
    assert_eq!(other.append(b"only in the other"), Ok(10));
    assert_ne!(other.root(), copy.root());
    assert_eq!(copy.root(), oracle::mth(&grown));
}

#[test]
fn root_at_a_size_above_the_length_is_out_of_range() {
    let empty = Tree::new();
    let five = tree_of(&leaves(5));
    for size in [1, 2, u64::MAX, MAX_TREE_SIZE, MAX_TREE_SIZE + 1] {
        assert_eq!(
            empty.root_at(size),
            Err(ProofError::OutOfRange),
            "empty, size {size}"
        );
    }
    for size in [6, 7, 100, u64::MAX, MAX_TREE_SIZE, MAX_TREE_SIZE + 1] {
        assert_eq!(
            five.root_at(size),
            Err(ProofError::OutOfRange),
            "five, size {size}"
        );
    }
    assert_eq!(five.root_at(5), Ok(five.root()));
    assert_eq!(five.root_at(0), Ok(empty_root()));
}

#[test]
fn an_inclusion_proof_is_out_of_range_exactly_when_the_size_is_above_the_length_or_the_index_is_not_below_the_size()
 {
    let data = leaves(5);
    let tree = tree_of(&data);
    let mut sweep = Sweep::default();
    let sizes = [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        100,
        MAX_TREE_SIZE,
        MAX_TREE_SIZE + 1,
        u64::MAX,
    ];
    let indexes = [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        100,
        MAX_TREE_SIZE,
        MAX_TREE_SIZE + 1,
        u64::MAX,
    ];
    for size in sizes {
        for index in indexes {
            let got = tree.inclusion_proof(index, size);
            if size > tree.len() || index >= size {
                sweep.expect(got, Err(ProofError::OutOfRange), || {
                    format!("leaf {index} of {size}")
                });
            } else {
                sweep.expect(got, Ok(oracle::path(index, prefix(&data, size))), || {
                    format!("leaf {index} of {size}")
                });
            }
        }
    }
    sweep.finish("inclusion_proof bounds");
    // Size 0 has no leaf, so no index is in range there, index 0 included.
    assert_eq!(tree.inclusion_proof(0, 0), Err(ProofError::OutOfRange));
    assert_eq!(
        Tree::new().inclusion_proof(0, 0),
        Err(ProofError::OutOfRange)
    );
    assert_eq!(
        Tree::new().inclusion_proof(0, 1),
        Err(ProofError::OutOfRange)
    );
}

#[test]
fn a_consistency_proof_is_out_of_range_exactly_when_the_new_size_is_above_the_length_or_the_old_size_is_above_the_new()
 {
    let data = leaves(5);
    let tree = tree_of(&data);
    let mut sweep = Sweep::default();
    let sizes = [
        0,
        1,
        2,
        3,
        4,
        5,
        6,
        7,
        8,
        100,
        MAX_TREE_SIZE,
        MAX_TREE_SIZE + 1,
        u64::MAX,
    ];
    for old in sizes {
        for new in sizes {
            let got = tree.consistency_proof(old, new);
            if new > tree.len() || old > new {
                sweep.expect(got, Err(ProofError::OutOfRange), || {
                    format!("from {old} to {new}")
                });
            } else if old == new || old == 0 {
                // Documented: the proof is empty when the sizes are equal or the old size is zero.
                sweep.expect(got, Ok(Vec::new()), || format!("from {old} to {new}"));
            } else {
                sweep.expect(
                    got,
                    Ok(oracle::consistency_proof(old, prefix(&data, new))),
                    || format!("from {old} to {new}"),
                );
            }
        }
    }
    sweep.finish("consistency_proof bounds");
    let empty = Tree::new();
    assert_eq!(empty.consistency_proof(0, 0), Ok(Vec::new()));
    assert_eq!(empty.consistency_proof(0, 1), Err(ProofError::OutOfRange));
    assert_eq!(empty.consistency_proof(1, 1), Err(ProofError::OutOfRange));
}

#[test]
fn proofs_of_one_tree_for_every_size_it_has_had_equal_the_oracle_and_verify() {
    const LARGEST: u64 = 100;
    let data = leaves(LARGEST);
    // One tree of 100 leaves answers for every smaller size as well.
    let tree = tree_of(&data);
    let mut sweep = Sweep::default();
    for size in 1..=LARGEST {
        let d = prefix(&data, size);
        let root = oracle::mth(d);
        for index in 0..size {
            let proof = tree.inclusion_proof(index, size).unwrap();
            let leaf = oracle::leaf(&d[usize::try_from(index).unwrap()]);
            sweep.expect(proof.clone(), oracle::path(index, d), || {
                format!("PATH of leaf {index} at size {size}")
            });
            sweep.expect(
                verify_inclusion(&leaf, index, size, &proof, &root),
                Ok(()),
                || format!("verify leaf {index} at size {size}"),
            );
        }
        for old in 1..size {
            let proof = tree.consistency_proof(old, size).unwrap();
            let old_root = oracle::mth(prefix(&data, old));
            sweep.expect(proof.clone(), oracle::consistency_proof(old, d), || {
                format!("PROOF from {old} to {size}")
            });
            sweep.expect(
                verify_consistency(old, size, &proof, &old_root, &root),
                Ok(()),
                || format!("verify from {old} to {size}"),
            );
        }
    }
    // Per size n: n inclusion pairs and n - 1 consistency pairs, two checks each.
    let checks = sweep.finish("proofs of one tree");
    assert_eq!(checks, 2 * (5050 + 4950));
}

#[test]
fn the_same_data_appended_twice_makes_two_leaves_with_one_hash() {
    let mut tree = Tree::new();
    assert_eq!(tree.append(b"twice"), Ok(0));
    assert_eq!(tree.append(b"twice"), Ok(1));
    let leaf = oracle::leaf(b"twice");
    assert_eq!(tree.root(), oracle::node(&leaf, &leaf));
    for index in 0..2 {
        let proof = tree.inclusion_proof(index, 2).unwrap();
        assert_eq!(proof, vec![leaf]);
        assert_eq!(
            verify_inclusion(&leaf, index, 2, &proof, &tree.root()),
            Ok(())
        );
    }
}

#[test]
fn leaf_data_of_every_length_is_hashed_whole() {
    // Lengths around the 64-byte block of SHA-256 and its padding (55, 56, 63, 64, 65, 119, 120,
    // 127, 128 bytes), and a few long ones.
    let lengths: Vec<usize> = (0..=130)
        .chain([255, 256, 1000, 4096, 65_535, 100_000])
        .collect();
    for len in lengths {
        let data: Vec<u8> = (0..len).map(|i| u8::try_from(i % 251).unwrap()).collect();
        let mut tree = Tree::new();
        assert_eq!(tree.append(&data), Ok(0));
        assert_eq!(tree.root(), oracle::leaf(&data), "length {len}");
        assert_eq!(leaf_hash(&data), oracle::leaf(&data), "length {len}");
        assert_eq!(tree.append(&data), Ok(1));
        assert_eq!(
            tree.root(),
            oracle::node(&oracle::leaf(&data), &oracle::leaf(&data)),
            "length {len}"
        );
    }
}

#[test]
fn the_hash_functions_equal_the_oracle_on_hashes_taken_from_a_real_tree() {
    let data = leaves(40);
    let hashes: Vec<_> = data.iter().map(|d| oracle::leaf(d)).collect();
    for left in &hashes {
        for right in &hashes {
            assert_eq!(node_hash(left, right), oracle::node(left, right));
        }
    }
    assert_eq!(empty_root(), oracle::empty());
}
