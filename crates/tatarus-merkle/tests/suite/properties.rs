//! Properties over generated inputs. Valid proofs round-trip against the oracle. Edited proofs,
//! sizes and roots get the same answer, and the same kind of error, from the crate's
//! bit-shifting verifiers and from the oracle's recursive ones. Garbage is never accepted and
//! never makes a verifier panic.
//!
//! The number of cases is modest and the seed is fixed, as in the other suites of the
//! workspace, so a run is the same every time and writes no regression file.

use std::sync::OnceLock;

use proptest::prelude::*;
use tatarus_core::Sha256Digest;
use tatarus_merkle::{Tree, verify_consistency, verify_inclusion};

use crate::oracle::{self, MAX_SIZE, Verdict};
use crate::support::{filled, flip_bit, leaves, prefix, tree_of, verdict};

/// The largest tree the properties draw from.
const LARGEST: u64 = 300;

fn config(cases: u32) -> ProptestConfig {
    ProptestConfig {
        cases,
        rng_seed: proptest::test_runner::RngSeed::Fixed(0x6d65_726b_6c65_7472),
        failure_persistence: None,
        ..ProptestConfig::default()
    }
}

/// The leaf data of 300 leaves, the tree over it, and the oracle's root of every size.
struct Fixture {
    data: Vec<Vec<u8>>,
    tree: Tree,
    roots: Vec<Sha256Digest>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let data = leaves(LARGEST);
        let tree = tree_of(&data);
        let roots = (0..=LARGEST)
            .map(|size| oracle::mth(prefix(&data, size)))
            .collect();
        Fixture { data, tree, roots }
    })
}

fn root_of(size: u64) -> Sha256Digest {
    fixture().roots[usize::try_from(size).unwrap()]
}

// ---- Strategies ----

fn digest() -> impl Strategy<Value = Sha256Digest> {
    proptest::array::uniform32(any::<u8>()).prop_map(Sha256Digest::from_bytes)
}

fn proof_of(len: std::ops::RangeInclusive<usize>) -> impl Strategy<Value = Vec<Sha256Digest>> {
    proptest::collection::vec(digest(), len)
}

/// Any `u64`, with extra weight on the places where the code changes: small sizes, and the
/// largest allowed size and its neighbours.
fn any_size() -> impl Strategy<Value = u64> {
    prop_oneof![
        3 => any::<u64>(),
        3 => 0u64..=300,
        2 => (MAX_SIZE - 70)..=(MAX_SIZE + 70),
        1 => prop_oneof![Just(0u64), Just(1), Just(u64::MAX), Just(MAX_SIZE), Just(MAX_SIZE + 1)],
    ]
}

/// One edit to a query. The positions are reduced modulo what they refer to, so an edit always
/// applies; one that does not apply to a kind of query (the old size of an inclusion proof,
/// say) leaves it as it was.
#[derive(Debug, Clone)]
enum Edit {
    /// Another index, or another old size.
    First(u64),
    /// Another size, or another new size.
    Second(u64),
    /// A size a little above or below the one in the query.
    SecondNear(i8),
    /// One hash dropped.
    Drop(usize),
    /// A hash inserted.
    Insert(usize, u8),
    /// One hash repeated next to itself.
    Repeat(usize),
    /// Two hashes exchanged.
    Swap(usize, usize),
    /// One bit of one hash inverted.
    Flip(usize, usize),
    /// One bit of the root, or of the new root, inverted.
    RootBit(usize),
    /// One bit of the leaf hash, or of the old root, inverted.
    OtherBit(usize),
    /// The old root and the new root exchanged.
    SwapRoots,
}

fn edit() -> impl Strategy<Value = Edit> {
    prop_oneof![
        2 => (0u64..=340).prop_map(Edit::First),
        2 => (0u64..=340).prop_map(Edit::Second),
        4 => (-9i8..=9).prop_map(Edit::SecondNear),
        2 => any::<usize>().prop_map(Edit::Drop),
        2 => (any::<usize>(), any::<u8>()).prop_map(|(at, byte)| Edit::Insert(at, byte)),
        1 => any::<usize>().prop_map(Edit::Repeat),
        2 => (any::<usize>(), any::<usize>()).prop_map(|(a, b)| Edit::Swap(a, b)),
        2 => (any::<usize>(), any::<usize>()).prop_map(|(at, bit)| Edit::Flip(at, bit)),
        1 => any::<usize>().prop_map(Edit::RootBit),
        1 => any::<usize>().prop_map(Edit::OtherBit),
        1 => Just(Edit::SwapRoots),
    ]
}

fn edited_proof(proof: &mut Vec<Sha256Digest>, edit: &Edit) {
    let len = proof.len();
    match *edit {
        Edit::Insert(at, byte) => proof.insert(at % (len + 1), filled(byte)),
        Edit::Drop(at) => {
            if len > 0 {
                proof.remove(at % len);
            }
        }
        Edit::Repeat(at) => {
            if len > 0 {
                let position = at % len;
                let hash = proof[position];
                proof.insert(position, hash);
            }
        }
        Edit::Swap(a, b) => {
            if len > 0 {
                proof.swap(a % len, b % len);
            }
        }
        Edit::Flip(at, bit) => {
            if len > 0 {
                let position = at % len;
                proof[position] = flip_bit(&proof[position], bit % 256);
            }
        }
        Edit::First(_)
        | Edit::Second(_)
        | Edit::SecondNear(_)
        | Edit::RootBit(_)
        | Edit::OtherBit(_)
        | Edit::SwapRoots => {}
    }
}

fn edited_first(base: u64, edit: &Edit) -> u64 {
    if let Edit::First(value) = edit {
        *value
    } else {
        base
    }
}

fn edited_second(base: u64, edit: &Edit) -> u64 {
    if let Edit::Second(value) = edit {
        *value
    } else if let Edit::SecondNear(delta) = edit {
        base.saturating_add_signed(i64::from(*delta))
    } else {
        base
    }
}

fn edited_digest(
    hash: &Sha256Digest,
    edit: &Edit,
    wanted: fn(&Edit) -> Option<usize>,
) -> Sha256Digest {
    match wanted(edit) {
        Some(bit) => flip_bit(hash, bit % 256),
        None => *hash,
    }
}

fn root_bit(edit: &Edit) -> Option<usize> {
    if let Edit::RootBit(bit) = edit {
        Some(*bit)
    } else {
        None
    }
}

fn other_bit(edit: &Edit) -> Option<usize> {
    if let Edit::OtherBit(bit) = edit {
        Some(*bit)
    } else {
        None
    }
}

// ---- Valid proofs round-trip ----

proptest! {
    #![proptest_config(config(256))]

    #[test]
    fn an_inclusion_proof_for_a_random_size_and_index_is_the_oracles_and_verifies(
        (n, m) in (1..=LARGEST).prop_flat_map(|n| (Just(n), 0..n)),
    ) {
        let fx = fixture();
        let d = prefix(&fx.data, n);
        let proof = fx.tree.inclusion_proof(m, n).unwrap();
        prop_assert_eq!(&proof, &oracle::path(m, d));
        let leaf = oracle::leaf(&d[usize::try_from(m).unwrap()]);
        let root = root_of(n);
        prop_assert_eq!(fx.tree.root_at(n), Ok(root));
        prop_assert_eq!(verify_inclusion(&leaf, m, n, &proof, &root), Ok(()));
        prop_assert!(oracle::accepts_inclusion(&leaf, m, n, &proof, &root));
    }

    #[test]
    fn a_consistency_proof_for_random_sizes_is_the_oracles_and_verifies(
        (old, new) in (2..=LARGEST).prop_flat_map(|new| (1..new, Just(new))),
    ) {
        let fx = fixture();
        let proof = fx.tree.consistency_proof(old, new).unwrap();
        prop_assert_eq!(&proof, &oracle::consistency_proof(old, prefix(&fx.data, new)));
        let (old_root, new_root) = (root_of(old), root_of(new));
        prop_assert_eq!(verify_consistency(old, new, &proof, &old_root, &new_root), Ok(()));
        prop_assert!(oracle::accepts_consistency(old, new, &proof, &old_root, &new_root));
    }
}

proptest! {
    #![proptest_config(config(64))]

    #[test]
    fn trees_over_arbitrary_leaf_data_equal_the_oracle(
        data in proptest::collection::vec(proptest::collection::vec(any::<u8>(), 0..=100), 1..=40),
    ) {
        let tree = tree_of(&data);
        let n = tree.len();
        let root = oracle::mth(&data);
        prop_assert_eq!(tree.root(), root);
        for m in 0..n {
            let proof = tree.inclusion_proof(m, n).unwrap();
            prop_assert_eq!(&proof, &oracle::path(m, &data));
            let leaf = oracle::leaf(&data[usize::try_from(m).unwrap()]);
            prop_assert_eq!(verify_inclusion(&leaf, m, n, &proof, &root), Ok(()));
        }
        for old in 1..n {
            let proof = tree.consistency_proof(old, n).unwrap();
            prop_assert_eq!(&proof, &oracle::consistency_proof(old, &data));
            let old_root = oracle::mth(prefix(&data, old));
            prop_assert_eq!(verify_consistency(old, n, &proof, &old_root, &root), Ok(()));
        }
    }
}

// ---- Edited proofs: the crate and the oracle answer alike ----

proptest! {
    #![proptest_config(config(512))]

    #[test]
    fn edited_inclusion_queries_get_the_same_answer_from_the_crate_and_from_the_oracle(
        (n, m) in (1..=LARGEST).prop_flat_map(|n| (Just(n), 0..n)),
        edits in proptest::collection::vec(edit(), 1..=3),
    ) {
        let fx = fixture();
        let d = prefix(&fx.data, n);
        let mut leaf = oracle::leaf(&d[usize::try_from(m).unwrap()]);
        let mut root = root_of(n);
        let mut proof = oracle::path(m, d);
        let (mut index, mut size) = (m, n);
        for edit in &edits {
            index = edited_first(index, edit);
            size = edited_second(size, edit);
            root = edited_digest(&root, edit, root_bit);
            leaf = edited_digest(&leaf, edit, other_bit);
            edited_proof(&mut proof, edit);
        }
        let got = verdict(verify_inclusion(&leaf, index, size, &proof, &root));
        prop_assert_eq!(got, oracle::inclusion_verdict(&leaf, index, size, &proof, &root));
        // And what the verdict calls acceptance is what the oracle's second verifier accepts.
        prop_assert_eq!(
            got == Verdict::Accept,
            oracle::accepts_inclusion(&leaf, index, size, &proof, &root)
        );
    }

    #[test]
    fn edited_consistency_queries_get_the_same_answer_from_the_crate_and_from_the_oracle(
        (old, new) in (2..=LARGEST).prop_flat_map(|new| (1..new, Just(new))),
        edits in proptest::collection::vec(edit(), 1..=3),
    ) {
        let fx = fixture();
        let mut old_root = root_of(old);
        let mut new_root = root_of(new);
        let mut proof = oracle::consistency_proof(old, prefix(&fx.data, new));
        let (mut first, mut second) = (old, new);
        for edit in &edits {
            first = edited_first(first, edit);
            second = edited_second(second, edit);
            new_root = edited_digest(&new_root, edit, root_bit);
            old_root = edited_digest(&old_root, edit, other_bit);
            if matches!(edit, Edit::SwapRoots) {
                std::mem::swap(&mut old_root, &mut new_root);
            }
            edited_proof(&mut proof, edit);
        }
        let got = verdict(verify_consistency(first, second, &proof, &old_root, &new_root));
        prop_assert_eq!(
            got,
            oracle::consistency_verdict(first, second, &proof, &old_root, &new_root)
        );
        if 1 <= first && first <= second {
            prop_assert_eq!(
                got == Verdict::Accept,
                oracle::accepts_consistency(first, second, &proof, &old_root, &new_root)
            );
        }
    }
}

// ---- Garbage ----

proptest! {
    #![proptest_config(config(1024))]

    #[test]
    fn garbage_given_to_verify_inclusion_is_never_accepted_and_never_panics(
        leaf in digest(),
        root in digest(),
        index in any_size(),
        size in any_size(),
        proof in proof_of(0..=70),
    ) {
        let got = verify_inclusion(&leaf, index, size, &proof, &root);
        prop_assert!(got.is_err());
        prop_assert_eq!(verdict(got), oracle::inclusion_verdict(&leaf, index, size, &proof, &root));
    }

    #[test]
    fn garbage_given_to_verify_consistency_is_never_accepted_and_never_panics(
        old_root in digest(),
        new_root in digest(),
        old in any_size(),
        new in any_size(),
        proof in proof_of(0..=70),
    ) {
        let got = verify_consistency(old, new, &proof, &old_root, &new_root);
        prop_assert!(got.is_err());
        prop_assert_eq!(
            verdict(got),
            oracle::consistency_verdict(old, new, &proof, &old_root, &new_root)
        );
    }

    #[test]
    fn the_tree_answers_arbitrary_sizes_and_indexes_by_the_documented_bounds(
        a in any_size(),
        b in any_size(),
    ) {
        let fx = fixture();
        let len = fx.tree.len();
        prop_assert_eq!(fx.tree.root_at(a).is_ok(), a <= len);
        let inclusion = fx.tree.inclusion_proof(a, b);
        prop_assert_eq!(inclusion.is_ok(), b <= len && a < b);
        match inclusion {
            Ok(proof) => prop_assert_eq!(proof, oracle::path(a, prefix(&fx.data, b))),
            Err(error) => prop_assert_eq!(error, tatarus_merkle::ProofError::OutOfRange),
        }
        let consistency = fx.tree.consistency_proof(a, b);
        prop_assert_eq!(consistency.is_ok(), b <= len && a <= b);
        match consistency {
            Ok(proof) => {
                let want = if a == b || a == 0 {
                    Vec::new()
                } else {
                    oracle::consistency_proof(a, prefix(&fx.data, b))
                };
                prop_assert_eq!(proof, want);
            }
            Err(error) => prop_assert_eq!(error, tatarus_merkle::ProofError::OutOfRange),
        }
    }
}
