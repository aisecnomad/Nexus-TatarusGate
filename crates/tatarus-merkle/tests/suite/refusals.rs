//! Refusals. For every valid inclusion proof of a tree of up to 24 leaves and every valid
//! consistency proof up to 20 leaves, one change at a time is made and the verifier is asked
//! again: a bit of a hash, of the root or of the leaf hash; the index; the sizes; the number
//! or the order of the hashes. A change that is accepted is reported with exactly what it was.
//!
//! The base proofs come from the oracle and not from the crate, so that these tests do not
//! depend on `Tree` being right; `proofs.rs` shows that it is.
//!
//! Changing the size is the one class that cannot be refused in every case. The RFC's
//! algorithms use the sizes to decide which side each sibling goes on and how many hashes to
//! take, and nothing else, so a proof is also accepted for any other size at which the path
//! to the leaf turns the same way at every level. The test
//! `a_proof_is_accepted_at_another_size_only_when_the_path_to_the_leaf_has_the_same_shape` pins
//! down exactly when, against the oracle's own account of the turns.

use tatarus_core::Sha256Digest;
use tatarus_merkle::{
    MAX_PROOF_LEN, MAX_TREE_SIZE, ProofError, empty_root, leaf_hash, verify_consistency,
    verify_inclusion,
};

use crate::oracle;
use crate::support::{Sweep, filled, fixed_digest, flip_bit, leaves, prefix, tree_of, verdict};

const INCLUSION_LARGEST: u64 = 24;
const CONSISTENCY_LARGEST: u64 = 20;
/// Up to this size every bit of every hash is flipped; above it, one bit of each hash.
const EVERY_BIT_UP_TO: u64 = 12;

/// A valid inclusion proof from the oracle, with everything a verifier is given.
struct Inclusion {
    n: u64,
    m: u64,
    leaf: Sha256Digest,
    root: Sha256Digest,
    proof: Vec<Sha256Digest>,
}

fn inclusion_cases() -> Vec<Inclusion> {
    let data = leaves(INCLUSION_LARGEST);
    let mut cases = Vec::new();
    for n in 1..=INCLUSION_LARGEST {
        let d = prefix(&data, n);
        let root = oracle::mth(d);
        for m in 0..n {
            cases.push(Inclusion {
                n,
                m,
                leaf: oracle::leaf(&d[usize::try_from(m).unwrap()]),
                root,
                proof: oracle::path(m, d),
            });
        }
    }
    cases
}

/// A valid consistency proof from the oracle, with everything a verifier is given.
struct Consistency {
    old: u64,
    new: u64,
    old_root: Sha256Digest,
    new_root: Sha256Digest,
    proof: Vec<Sha256Digest>,
}

fn consistency_cases() -> Vec<Consistency> {
    let data = leaves(CONSISTENCY_LARGEST);
    let mut cases = Vec::new();
    for new in 2..=CONSISTENCY_LARGEST {
        let d = prefix(&data, new);
        let new_root = oracle::mth(d);
        for old in 1..new {
            cases.push(Consistency {
                old,
                new,
                old_root: oracle::mth(prefix(&data, old)),
                new_root,
                proof: oracle::consistency_proof(old, d),
            });
        }
    }
    cases
}

/// The bits to flip in the hash at `position` of a proof: all 256 for a small tree, and one
/// bit, different for each position, for a larger one.
fn bits_to_flip(size: u64, position: usize) -> std::ops::Range<usize> {
    if size <= EVERY_BIT_UP_TO {
        0..256
    } else {
        let bit = (position * 53 + 17) % 256;
        bit..bit + 1
    }
}

/// `proof` with the hash at `position` replaced by `hash`.
fn replaced(proof: &[Sha256Digest], position: usize, hash: Sha256Digest) -> Vec<Sha256Digest> {
    let mut out = proof.to_vec();
    out[position] = hash;
    out
}

/// `proof` with `hash` inserted so that it stands at `position`.
fn inserted(proof: &[Sha256Digest], position: usize, hash: Sha256Digest) -> Vec<Sha256Digest> {
    let mut out = proof.to_vec();
    out.insert(position, hash);
    out
}

/// `proof` without the hash at `position`.
fn removed(proof: &[Sha256Digest], position: usize) -> Vec<Sha256Digest> {
    let mut out = proof.to_vec();
    out.remove(position);
    out
}

/// `len` hashes that lead nowhere.
fn junk(len: usize) -> Vec<Sha256Digest> {
    vec![filled(9); len]
}

// ---- Inclusion ----

#[test]
fn every_single_bit_change_in_an_inclusion_proof_its_leaf_hash_or_its_root_is_refused() {
    let mut sweep = Sweep::default();
    let mut proofs = 0u64;
    for case in inclusion_cases() {
        let Inclusion {
            n,
            m,
            leaf,
            root,
            proof,
        } = &case;
        let (n, m) = (*n, *m);
        proofs += 1;
        // The unchanged proof is accepted, so that a refusal below is the change's doing.
        sweep.expect(verify_inclusion(leaf, m, n, proof, root), Ok(()), || {
            format!("the unchanged proof of leaf {m} of {n}")
        });
        for (i, hash) in proof.iter().enumerate() {
            for bit in bits_to_flip(n, i) {
                sweep.expect(
                    verify_inclusion(leaf, m, n, &replaced(proof, i, flip_bit(hash, bit)), root),
                    Err(ProofError::RootMismatch),
                    || format!("bit {bit} of proof hash {i}, leaf {m} of {n}"),
                );
            }
        }
        for bit in 0..256 {
            sweep.expect(
                verify_inclusion(leaf, m, n, proof, &flip_bit(root, bit)),
                Err(ProofError::RootMismatch),
                || format!("bit {bit} of the root, leaf {m} of {n}"),
            );
        }
        if n <= EVERY_BIT_UP_TO {
            for bit in 0..256 {
                sweep.expect(
                    verify_inclusion(&flip_bit(leaf, bit), m, n, proof, root),
                    Err(ProofError::RootMismatch),
                    || format!("bit {bit} of the leaf hash, leaf {m} of {n}"),
                );
            }
        }
    }
    let checks = sweep.finish("single-bit changes to inclusion proofs");
    // Sizes 1 to 24 have 300 leaves. Each is checked once unchanged and has 256 flips of the
    // root. Up to size 12 it also has 256 flips of the leaf hash and 256 for each proof hash;
    // above it, one flip for each proof hash. 159,755 in all, counted by a separate script.
    assert_eq!(proofs, 300);
    assert_eq!(checks, 159_755);
}

#[test]
fn a_proof_for_one_index_is_refused_at_every_other_index() {
    let mut sweep = Sweep::default();
    let mut triples = 0u64;
    for case in inclusion_cases() {
        let Inclusion {
            n,
            m,
            leaf,
            root,
            proof,
        } = &case;
        let (n, m) = (*n, *m);
        for other in (0..n).filter(|other| *other != m) {
            triples += 1;
            let got = verify_inclusion(leaf, other, n, proof, root);
            sweep.require(got.is_err(), || {
                format!("the proof of leaf {m} of {n} was accepted for leaf {other}")
            });
            // The error is a wrong number of hashes when the other leaf lies at another depth
            // and a root mismatch when the depth is the same; never `OutOfRange`, the index
            // being below the size.
            sweep.expect(
                verdict(got),
                oracle::inclusion_verdict(leaf, other, n, proof, root),
                || format!("leaf {m} of {n}, asked as leaf {other}"),
            );
            sweep.require(got != Err(ProofError::OutOfRange), || {
                format!("leaf {m} of {n}, asked as leaf {other}: out of range")
            });
        }
    }
    let checks = sweep.finish("another index");
    // 24 * 25 * 49 / 6 = 4900 is the sum of n * n, and 300 the sum of n: the sum of
    // n * (n - 1) over the sizes is 4600.
    assert_eq!(triples, 4900 - 300);
    assert_eq!(checks, 3 * triples);
}

#[test]
fn a_proof_is_accepted_at_another_size_only_when_the_path_to_the_leaf_has_the_same_shape() {
    // FINDING (documentation, not arithmetic): the claim "a proof for one size is refused at
    // every other size" is false for the algorithm of RFC 9162 section 2.1.3.2, and so for the
    // crate. The algorithm uses the size to choose the side of each sibling and to count the
    // hashes, and nothing else. A proof for leaf m of n is therefore accepted, against the same
    // root, at every other size n' in which leaf m has the same sequence of left and right turns
    // from the top. Smallest case: the proof of leaf 0 of a tree of 3 leaves is accepted as a
    // proof of leaf 0 of a tree of 4. The crate agrees with the oracle's second verifier, which
    // rebuilds the root by recursion, on every one of these cases, so this is how the proofs
    // of the RFC are made and not a slip in the crate.
    //
    // What it means: a size is not committed to by a root or by an inclusion proof, so the
    // size has to come from a signed checkpoint and never from the prover.
    let mut sweep = Sweep::default();
    let mut accepted = Vec::new();
    let mut triples = 0u64;
    for case in inclusion_cases() {
        let Inclusion {
            n,
            m,
            leaf,
            root,
            proof,
        } = &case;
        let (n, m) = (*n, *m);
        let shape = oracle::inclusion_shape(m, n);
        sweep.expect(verify_inclusion(leaf, m, n, proof, root), Ok(()), || {
            format!("the unchanged proof of leaf {m} of {n}")
        });
        for other in (1..=n + 4).filter(|other| *other != n) {
            triples += 1;
            let got = verify_inclusion(leaf, m, other, proof, root);
            let same_shape = m < other && oracle::inclusion_shape(m, other) == shape;
            // Accepted exactly when the shape is the same ...
            sweep.expect(got == Ok(()), same_shape, || {
                format!("the proof of leaf {m} of {n}, asked at size {other}: {got:?}")
            });
            // ... and otherwise refused with the documented kind of error.
            if !same_shape {
                let kind = if m >= other {
                    ProofError::OutOfRange
                } else if oracle::inclusion_len(m, other) != proof.len() {
                    ProofError::WrongLength
                } else {
                    ProofError::RootMismatch
                };
                sweep.expect(got, Err(kind), || {
                    format!("the proof of leaf {m} of {n}, asked at size {other}")
                });
            }
            sweep.expect(
                verdict(got),
                oracle::inclusion_verdict(leaf, m, other, proof, root),
                || format!("against the oracle, leaf {m} of {n} at size {other}"),
            );
            if got.is_ok() {
                accepted.push((n, m, other));
            }
        }
    }
    sweep.finish("another size");
    // Sizes 1 to 24, each asked at the 1 to n + 4 sizes other than its own: the sum of
    // n * (n + 3) is 4900 + 3 * 300.
    assert_eq!(triples, 4900 + 3 * 300);
    // Counted independently with a Python implementation of the RFC's algorithm.
    assert_eq!(accepted.len(), 1528);
    // The smallest cases: nothing below three leaves, then leaves 0 and 1 of 3 at size 4, and
    // leaves 0 and 1 of 4 at size 3.
    assert_eq!(accepted[..4], [(3, 0, 4), (3, 1, 4), (4, 0, 3), (4, 1, 3)]);
    assert!(accepted.iter().all(|(n, _, other)| *n >= 3 && *other >= 3));
    // Leaf 0 has the same turns (always left) at every size from 2^(d-1) + 1 to 2^d.
    for other in 6..=8 {
        assert!(
            accepted.contains(&(5, 0, other)),
            "leaf 0 of 5 at size {other}"
        );
    }
}

#[test]
fn a_proof_with_a_hash_dropped_added_or_reordered_is_refused() {
    let mut sweep = Sweep::default();
    for case in inclusion_cases() {
        let Inclusion {
            n,
            m,
            leaf,
            root,
            proof,
        } = &case;
        let (n, m) = (*n, *m);
        let len = proof.len();
        let wrong_length = Err(ProofError::WrongLength);
        let context = |what: &str| format!("{what}, leaf {m} of {n}");
        // Fewer or more hashes than the sizes call for.
        for position in 0..len {
            sweep.expect(
                verify_inclusion(leaf, m, n, &removed(proof, position), root),
                wrong_length,
                || context(&format!("hash {position} dropped")),
            );
        }
        for position in 0..=len {
            sweep.expect(
                verify_inclusion(leaf, m, n, &inserted(proof, position, fixed_digest()), root),
                wrong_length,
                || context(&format!("a digest inserted at {position}")),
            );
        }
        if let Some(last) = proof.last() {
            sweep.expect(
                verify_inclusion(leaf, m, n, &inserted(proof, len, *last), root),
                wrong_length,
                || context("a copy of the last hash appended"),
            );
        }
        // The same hashes in another order, when the order is another.
        for position in 0..len.saturating_sub(1) {
            if proof[position] != proof[position + 1] {
                let mut swapped = proof.clone();
                swapped.swap(position, position + 1);
                sweep.expect(
                    verify_inclusion(leaf, m, n, &swapped, root),
                    Err(ProofError::RootMismatch),
                    || context(&format!("hashes {position} and {} swapped", position + 1)),
                );
            }
        }
        let mut reversed = proof.clone();
        reversed.reverse();
        if reversed != *proof {
            sweep.expect(
                verify_inclusion(leaf, m, n, &reversed, root),
                Err(ProofError::RootMismatch),
                || context("the hashes reversed"),
            );
        }
    }
    let checks = sweep.finish("dropped, added and reordered hashes");
    // For a proof of L hashes: L drops, L + 1 insertions, one copy of the last, L - 1 swaps and
    // one reversal when the proof has two or more. 4,289 in all, counted by a separate script.
    assert_eq!(checks, 4_289);
}

// ---- Consistency ----

#[test]
fn every_single_bit_change_in_a_consistency_proof_or_its_roots_is_refused() {
    let mut sweep = Sweep::default();
    let mut proofs = 0u64;
    for case in consistency_cases() {
        let Consistency {
            old,
            new,
            old_root,
            new_root,
            proof,
        } = &case;
        let (old, new) = (*old, *new);
        proofs += 1;
        sweep.expect(
            verify_consistency(old, new, proof, old_root, new_root),
            Ok(()),
            || format!("the unchanged proof from {old} to {new}"),
        );
        for (i, hash) in proof.iter().enumerate() {
            for bit in 0..256 {
                sweep.expect(
                    verify_consistency(
                        old,
                        new,
                        &replaced(proof, i, flip_bit(hash, bit)),
                        old_root,
                        new_root,
                    ),
                    Err(ProofError::RootMismatch),
                    || format!("bit {bit} of proof hash {i}, from {old} to {new}"),
                );
            }
        }
        for bit in 0..256 {
            sweep.expect(
                verify_consistency(old, new, proof, &flip_bit(old_root, bit), new_root),
                Err(ProofError::RootMismatch),
                || format!("bit {bit} of the old root, from {old} to {new}"),
            );
            sweep.expect(
                verify_consistency(old, new, proof, old_root, &flip_bit(new_root, bit)),
                Err(ProofError::RootMismatch),
                || format!("bit {bit} of the new root, from {old} to {new}"),
            );
        }
    }
    let checks = sweep.finish("single-bit changes to consistency proofs");
    // 20 * 19 / 2 pairs of sizes, each checked once unchanged, with 512 flips of the two roots
    // and 256 for each proof hash. 287,934 in all, counted by a separate script.
    assert_eq!(proofs, 190);
    assert_eq!(checks, 287_934);
}

#[test]
fn a_consistency_proof_is_accepted_at_other_sizes_only_when_the_recursion_turns_the_same_way() {
    // FINDING (documentation, not arithmetic): as for inclusion proofs, the sizes of a
    // consistency proof choose the sides of the hashes and their number, and nothing else.
    // The proof from `old` to `new` is accepted, against the same two roots, at every other
    // pair of sizes (old', new') whose recursion turns the same way at every level. Smallest
    // case: the proof from 1 to 2 is accepted as a proof from 2 to 3. A proof from 3 to 4
    // (roots of the trees of 3 and of 4 leaves) is accepted as a proof from 5 to 6.
    let mut sweep = Sweep::default();
    let mut accepted = Vec::new();
    let mut quadruples = 0u64;
    for case in consistency_cases() {
        let Consistency {
            old,
            new,
            old_root,
            new_root,
            proof,
        } = &case;
        let (old, new) = (*old, *new);
        let shape = oracle::consistency_shape(old, new);
        for other_new in 0..=new + 4 {
            for other_old in 0..=other_new {
                if (other_old, other_new) == (old, new) {
                    continue;
                }
                quadruples += 1;
                let got = verify_consistency(other_old, other_new, proof, old_root, new_root);
                let same_shape = 0 < other_old
                    && other_old < other_new
                    && oracle::consistency_shape(other_old, other_new) == shape;
                sweep.expect(got == Ok(()), same_shape, || {
                    format!(
                        "the proof from {old} to {new}, asked from {other_old} to {other_new}: {got:?}"
                    )
                });
                sweep.expect(
                    verdict(got),
                    oracle::consistency_verdict(other_old, other_new, proof, old_root, new_root),
                    || {
                        format!(
                            "against the oracle, from {old} to {new} asked from {other_old} to {other_new}"
                        )
                    },
                );
                if !same_shape {
                    // Not accepted, and for the documented reason. A pair with equal sizes or
                    // an old size of zero takes no hashes and this proof has some; any other
                    // pair fixes a number of hashes; and when the number is right the hashes
                    // lead to other roots.
                    let kind = if other_old == other_new
                        || other_old == 0
                        || oracle::consistency_len(other_old, other_new) != proof.len()
                    {
                        ProofError::WrongLength
                    } else {
                        ProofError::RootMismatch
                    };
                    sweep.expect(got, Err(kind), || {
                        format!(
                            "the proof from {old} to {new}, asked from {other_old} to {other_new}"
                        )
                    });
                }
                if got.is_ok() {
                    accepted.push((old, new, other_old, other_new));
                }
            }
        }
    }
    sweep.finish("another pair of sizes");
    // Counted independently with a Python implementation of the RFC's algorithm.
    assert_eq!(accepted.len(), 1737);
    assert_eq!(accepted[0], (1, 2, 2, 3));
    assert!(accepted.contains(&(3, 4, 5, 6)));
    // Every pair of sizes (old', new') with old' <= new' <= new + 4 other than the proof's own.
    assert_eq!(quadruples, 37_905);
}

#[test]
fn a_consistency_proof_with_a_hash_dropped_added_or_reordered_or_the_roots_swapped_is_refused() {
    let mut sweep = Sweep::default();
    for case in consistency_cases() {
        let Consistency {
            old,
            new,
            old_root,
            new_root,
            proof,
        } = &case;
        let (old, new) = (*old, *new);
        let len = proof.len();
        let wrong_length = Err(ProofError::WrongLength);
        let context = |what: &str| format!("{what}, from {old} to {new}");
        for position in 0..len {
            sweep.expect(
                verify_consistency(old, new, &removed(proof, position), old_root, new_root),
                wrong_length,
                || context(&format!("hash {position} dropped")),
            );
        }
        for position in 0..=len {
            sweep.expect(
                verify_consistency(
                    old,
                    new,
                    &inserted(proof, position, fixed_digest()),
                    old_root,
                    new_root,
                ),
                wrong_length,
                || context(&format!("a digest inserted at {position}")),
            );
        }
        sweep.expect(
            verify_consistency(
                old,
                new,
                &inserted(proof, len, proof[len - 1]),
                old_root,
                new_root,
            ),
            wrong_length,
            || context("a copy of the last hash appended"),
        );
        for position in 0..len - 1 {
            if proof[position] != proof[position + 1] {
                let mut swapped = proof.clone();
                swapped.swap(position, position + 1);
                sweep.expect(
                    verify_consistency(old, new, &swapped, old_root, new_root),
                    Err(ProofError::RootMismatch),
                    || context(&format!("hashes {position} and {} swapped", position + 1)),
                );
            }
        }
        let mut reversed = proof.clone();
        reversed.reverse();
        if reversed != *proof {
            sweep.expect(
                verify_consistency(old, new, &reversed, old_root, new_root),
                Err(ProofError::RootMismatch),
                || context("the hashes reversed"),
            );
        }
        sweep.expect(
            verify_consistency(old, new, proof, new_root, old_root),
            Err(ProofError::RootMismatch),
            || context("the old root and the new root swapped"),
        );
    }
    let checks = sweep.finish("dropped, added and reordered hashes, swapped roots");
    // For a proof of L hashes: L drops, L + 1 insertions, one copy of the last, L - 1 swaps, one
    // reversal when the proof has two or more, and the swap of the roots. 2,783 in all, counted
    // by a separate script.
    assert_eq!(checks, 2_783);
}

// ---- The kinds of error the documentation fixes ----

#[test]
fn the_constants_are_the_documented_ones() {
    assert_eq!(MAX_TREE_SIZE, oracle::MAX_SIZE);
    assert_eq!(MAX_TREE_SIZE, (1u64 << 53) - 1);
    assert_eq!(MAX_PROOF_LEN, oracle::MAX_PROOF);
}

#[test]
fn verify_inclusion_says_out_of_range_for_a_size_above_the_maximum_or_an_index_not_below_the_size()
{
    let (leaf, root) = (filled(1), filled(2));
    let out_of_range = Err(ProofError::OutOfRange);
    // Size 0 has no leaf: every index is out of range, whatever the proof.
    for index in [0, 1, 2, MAX_TREE_SIZE, u64::MAX] {
        assert_eq!(
            verify_inclusion(&leaf, index, 0, &[], &root),
            out_of_range,
            "index {index}"
        );
        assert_eq!(
            verify_inclusion(&leaf, index, 0, &[filled(3)], &root),
            out_of_range,
            "index {index}, one hash"
        );
    }
    // An index that is not below the size.
    for (index, size) in [
        (1, 1),
        (2, 2),
        (5, 3),
        (MAX_TREE_SIZE, MAX_TREE_SIZE),
        (u64::MAX, 7),
    ] {
        assert_eq!(
            verify_inclusion(&leaf, index, size, &[], &root),
            out_of_range
        );
    }
    // A size above the maximum, with the first, a middle and the last index, and with proofs of
    // several lengths: the question is wrong whatever the proof is.
    for size in [MAX_TREE_SIZE + 1, MAX_TREE_SIZE + 2, 1 << 60, u64::MAX] {
        for index in [0, 1, size / 2, size - 1] {
            for hashes in [0usize, 1, 53, 64, 65] {
                let proof = junk(hashes);
                assert_eq!(
                    verify_inclusion(&leaf, index, size, &proof, &root),
                    out_of_range,
                    "size {size}, index {index}, {hashes} hashes"
                );
            }
        }
    }
    // The largest allowed size and index are in range: the answer is about the proof.
    assert_eq!(
        verify_inclusion(&leaf, MAX_TREE_SIZE - 1, MAX_TREE_SIZE, &[], &root),
        Err(ProofError::WrongLength)
    );
    assert_eq!(
        verify_inclusion(&leaf, 0, 1, &[], &root),
        Err(ProofError::RootMismatch)
    );
}

#[test]
fn verify_inclusion_says_wrong_length_for_a_proof_longer_than_the_maximum_and_for_too_many_or_too_few_hashes()
 {
    let (leaf, root) = (filled(1), filled(2));
    let wrong_length = Err(ProofError::WrongLength);
    // Longer than the maximum, for sizes that are themselves fine.
    for (index, size) in [
        (0, 1),
        (0, 2),
        (3, 5),
        (0, MAX_TREE_SIZE),
        (MAX_TREE_SIZE - 1, MAX_TREE_SIZE),
    ] {
        for hashes in [MAX_PROOF_LEN + 1, MAX_PROOF_LEN + 2, 1000] {
            assert_eq!(
                verify_inclusion(&leaf, index, size, &junk(hashes), &root),
                wrong_length,
                "leaf {index} of {size}, {hashes} hashes"
            );
        }
        // And exactly the maximum: still too many for any size the crate accepts, which needs
        // at most 53.
        assert_eq!(
            verify_inclusion(&leaf, index, size, &junk(MAX_PROOF_LEN), &root),
            wrong_length,
            "leaf {index} of {size}, {MAX_PROOF_LEN} hashes"
        );
    }
    // Too many and too few against the exact number the sizes call for, for every shape up to
    // 24 leaves: the number is the depth of the leaf, and any other number is refused for the
    // number alone, before the hashes are looked at.
    for n in 1..=INCLUSION_LARGEST {
        for m in 0..n {
            let needed = oracle::inclusion_len(m, n);
            for hashes in 0..=needed + 3 {
                let got = verify_inclusion(&leaf, m, n, &junk(hashes), &root);
                if hashes == needed {
                    assert_eq!(got, Err(ProofError::RootMismatch), "leaf {m} of {n}");
                } else {
                    assert_eq!(got, wrong_length, "leaf {m} of {n}, {hashes} hashes");
                }
            }
        }
    }
}

#[test]
fn a_tree_of_one_leaf_has_the_empty_proof_and_its_root_is_the_leaf_hash() {
    let data = leaves(1);
    let tree = tree_of(&data);
    let leaf = leaf_hash(&data[0]);
    assert_eq!(tree.root(), leaf);
    assert_eq!(tree.inclusion_proof(0, 1), Ok(Vec::new()));
    assert_eq!(verify_inclusion(&leaf, 0, 1, &[], &leaf), Ok(()));
    // Anything else is refused: another root, another leaf, a hash in the proof.
    assert_eq!(
        verify_inclusion(&leaf, 0, 1, &[], &fixed_digest()),
        Err(ProofError::RootMismatch)
    );
    assert_eq!(
        verify_inclusion(&fixed_digest(), 0, 1, &[], &leaf),
        Err(ProofError::RootMismatch)
    );
    assert_eq!(
        verify_inclusion(&leaf, 0, 1, &[fixed_digest()], &leaf),
        Err(ProofError::WrongLength)
    );
    assert_eq!(
        verify_inclusion(&leaf, 1, 1, &[], &leaf),
        Err(ProofError::OutOfRange)
    );
}

#[test]
fn verify_consistency_says_wrong_length_for_a_proof_longer_than_the_maximum() {
    let (old_root, new_root) = (filled(1), filled(2));
    // The three ways a call can go: the sizes are equal, the old size is zero, and the general
    // case that needs a proof. Each takes the empty proof, or the exact number the sizes call for
    // and no other, so anything longer than the maximum is refused for its length alone.
    for (old, new) in [
        (0, 1),
        (1, 1),
        (1, 2),
        (3, 5),
        (5, 8),
        (1, MAX_TREE_SIZE),
        (MAX_TREE_SIZE - 1, MAX_TREE_SIZE),
        (MAX_TREE_SIZE, MAX_TREE_SIZE),
        (0, MAX_TREE_SIZE),
    ] {
        for hashes in [MAX_PROOF_LEN, MAX_PROOF_LEN + 1, MAX_PROOF_LEN + 2, 1000] {
            assert_eq!(
                verify_consistency(old, new, &junk(hashes), &old_root, &new_root),
                Err(ProofError::WrongLength),
                "from {old} to {new}, {hashes} hashes"
            );
        }
    }
}

#[test]
fn verify_consistency_says_out_of_range_for_a_new_size_above_the_maximum_or_an_old_size_above_the_new()
 {
    let (old_root, new_root) = (filled(1), filled(2));
    let out_of_range = Err(ProofError::OutOfRange);
    for (old, new) in [
        (0, MAX_TREE_SIZE + 1),
        (1, MAX_TREE_SIZE + 1),
        (MAX_TREE_SIZE, MAX_TREE_SIZE + 1),
        (MAX_TREE_SIZE + 1, MAX_TREE_SIZE + 1),
        (5, u64::MAX),
        (u64::MAX, u64::MAX),
    ] {
        for hashes in [0usize, 1, 54, 64, 65] {
            let proof = junk(hashes);
            assert_eq!(
                verify_consistency(old, new, &proof, &old_root, &new_root),
                out_of_range,
                "from {old} to {new}, {hashes} hashes"
            );
        }
    }
    for (old, new) in [
        (1, 0),
        (2, 1),
        (5, 4),
        (MAX_TREE_SIZE, 5),
        (u64::MAX, 0),
        (u64::MAX, MAX_TREE_SIZE),
    ] {
        assert_eq!(
            verify_consistency(old, new, &[], &old_root, &new_root),
            out_of_range,
            "from {old} to {new}"
        );
    }
}

#[test]
fn equal_sizes_are_consistent_only_by_the_empty_proof_and_equal_roots() {
    let (root, other) = (filled(1), filled(2));
    for size in [1, 2, 3, 7, 8, 1000, MAX_TREE_SIZE] {
        assert_eq!(
            verify_consistency(size, size, &[], &root, &root),
            Ok(()),
            "size {size}"
        );
        assert_eq!(
            verify_consistency(size, size, &[], &root, &other),
            Err(ProofError::RootMismatch),
            "size {size}, other root"
        );
        for hashes in [1usize, 2, 64, 65] {
            let proof = junk(hashes);
            assert_eq!(
                verify_consistency(size, size, &proof, &root, &root),
                Err(ProofError::WrongLength),
                "size {size}, {hashes} hashes"
            );
        }
    }
}

#[test]
fn an_old_size_of_zero_is_consistent_with_any_new_size_by_the_empty_proof_and_the_empty_root() {
    let empty = empty_root();
    for new in [1, 2, 3, 100, MAX_TREE_SIZE] {
        // Documented: the new root is then unconstrained. A caller has to have checked the
        // checkpoint of the new tree itself, because nothing here ties the new root to
        // anything.
        for new_root in [empty, fixed_digest(), filled(0), filled(255)] {
            assert_eq!(
                verify_consistency(0, new, &[], &empty, &new_root),
                Ok(()),
                "new {new}"
            );
        }
        assert_eq!(
            verify_consistency(0, new, &[], &fixed_digest(), &fixed_digest()),
            Err(ProofError::RootMismatch),
            "new {new}, the old root is not the empty root"
        );
        assert_eq!(
            verify_consistency(0, new, &[], &leaf_hash(b""), &fixed_digest()),
            Err(ProofError::RootMismatch),
            "new {new}, the old root is that of one empty leaf"
        );
        for hashes in [1usize, 2, 64, 65] {
            assert_eq!(
                verify_consistency(0, new, &junk(hashes), &empty, &fixed_digest()),
                Err(ProofError::WrongLength),
                "new {new}, {hashes} hashes"
            );
        }
    }
}

#[test]
fn two_trees_of_no_leaves_are_consistent_by_the_empty_proof_and_the_empty_root() {
    let empty = empty_root();
    assert_eq!(verify_consistency(0, 0, &[], &empty, &empty), Ok(()));
    assert_eq!(
        verify_consistency(0, 0, &[], &empty, &fixed_digest()),
        Err(ProofError::RootMismatch)
    );
    assert_eq!(
        verify_consistency(0, 0, &[], &fixed_digest(), &empty),
        Err(ProofError::RootMismatch)
    );
    assert_eq!(
        verify_consistency(0, 0, &[empty], &empty, &empty),
        Err(ProofError::WrongLength)
    );
}

#[test]
fn two_trees_of_no_leaves_with_the_same_root_that_is_not_the_empty_root_are_not_consistent() {
    // FINDING: `verify_consistency(0, 0, &[], &x, &x)` is `Ok(())` for every `x`.
    //
    // The documentation says that an old size of zero is `Ok` only for the empty proof and
    // `old_root == empty_root()`, and that equal sizes are `Ok` only for the empty proof and
    // equal roots. The sizes (0, 0) are both, so both conditions have to hold. The code tests
    // equal sizes first and returns, so the condition on the empty root is never reached, and
    // it accepts two checkpoints of size 0 that carry a root which is the root of no tree.
    // For a new size above zero the same root is refused. Smallest reproduction:
    //
    //     verify_consistency(0, 0, &[], &x, &x)  with x = any digest but empty_root()
    //
    // Severity is low: a checkpoint of size 0 with another root is malformed to begin with, and
    // refusing it is the safer answer. Fix: in `verify_consistency`, test `old_size == 0`
    // before `old_size == new_size`, and for `new_size == 0` also require `new_root == old_root`.
    let other = fixed_digest();
    assert_ne!(other, empty_root());
    assert_eq!(
        verify_consistency(0, 0, &[], &other, &other),
        Err(ProofError::RootMismatch),
        "two trees of size 0 with the root {other}, which is not the root of no leaves"
    );
}

#[test]
fn for_an_old_size_above_zero_and_below_the_new_size_a_proof_is_needed_and_has_a_fixed_length() {
    let (old_root, new_root) = (filled(1), filled(2));
    for new in 2..=30 {
        for old in 1..new {
            assert_eq!(
                verify_consistency(old, new, &[], &old_root, &new_root),
                Err(ProofError::WrongLength),
                "from {old} to {new} with no proof"
            );
            let needed = oracle::consistency_len(old, new);
            for hashes in 0..=needed + 3 {
                let got = verify_consistency(old, new, &junk(hashes), &old_root, &new_root);
                if hashes == needed {
                    assert_eq!(got, Err(ProofError::RootMismatch), "from {old} to {new}");
                } else {
                    assert_eq!(
                        got,
                        Err(ProofError::WrongLength),
                        "from {old} to {new}, {hashes} hashes"
                    );
                }
            }
        }
    }
}
