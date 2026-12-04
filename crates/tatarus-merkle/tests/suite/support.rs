//! Helpers shared by the test modules: the leaf data of the fixtures, trees built from it,
//! single-bit changes to a digest, and a collector that lists every failed check of a sweep
//! instead of stopping at the first.

use std::fmt::Debug;

use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;
use tatarus_merkle::{ProofError, Tree};

use crate::oracle::Verdict;

/// The data of leaf `i` in every fixture and test: `b"leaf "` and the decimal digits of `i`.
pub(crate) fn leaf_data(i: u64) -> Vec<u8> {
    format!("leaf {i}").into_bytes()
}

/// The data of the first `n` leaves.
pub(crate) fn leaves(n: u64) -> Vec<Vec<u8>> {
    (0..n).map(leaf_data).collect()
}

/// The first `n` entries of `data`.
pub(crate) fn prefix(data: &[Vec<u8>], n: u64) -> &[Vec<u8>] {
    &data[..usize::try_from(n).unwrap()]
}

/// A tree holding `data`, built by appending in order and checking each index returned.
pub(crate) fn tree_of(data: &[Vec<u8>]) -> Tree {
    let mut tree = Tree::new();
    for (i, item) in data.iter().enumerate() {
        assert_eq!(tree.append(item), Ok(u64::try_from(i).unwrap()));
    }
    tree
}

/// `digest` with bit number `bit` (0 to 255) inverted.
pub(crate) fn flip_bit(digest: &Sha256Digest, bit: usize) -> Sha256Digest {
    let mut bytes = *digest.as_bytes();
    bytes[bit / 8] ^= 1 << (bit % 8);
    Sha256Digest::from_bytes(bytes)
}

/// A digest that is not the hash of anything in any tree of these tests.
pub(crate) fn fixed_digest() -> Sha256Digest {
    sha256(b"a digest that no tree in these tests holds")
}

/// A digest made of one repeated byte: different for each `byte`, and equal to no hash.
pub(crate) fn filled(byte: u8) -> Sha256Digest {
    Sha256Digest::from_bytes([byte; 32])
}

/// The ceiling of the base-2 logarithm of `n`, found by counting.
pub(crate) fn ceil_log2(n: u64) -> usize {
    let mut bits = 0usize;
    while (1u128 << bits) < u128::from(n) {
        bits += 1;
    }
    bits
}

/// A verifier's answer as the oracle's [`Verdict`], so the two can be compared.
pub(crate) fn verdict(result: Result<(), ProofError>) -> Verdict {
    match result {
        Ok(()) => Verdict::Accept,
        Err(ProofError::OutOfRange) => Verdict::OutOfRange,
        Err(ProofError::WrongLength) => Verdict::WrongLength,
        Err(ProofError::RootMismatch) => Verdict::RootMismatch,
    }
}

/// Collects the checks of a sweep. A failed check is written down with its context, and
/// `finish` fails once, listing the first of them, so a run that breaks says which inputs
/// broke it and how many, not only the first.
#[derive(Default)]
pub(crate) struct Sweep {
    checked: u64,
    failures: Vec<String>,
}

impl Sweep {
    /// How many failures `finish` prints.
    const LISTED: usize = 40;

    /// Checks that `got` is `want`. `context` is called only when the check fails.
    pub(crate) fn expect<T: PartialEq + Debug>(
        &mut self,
        got: T,
        want: T,
        context: impl FnOnce() -> String,
    ) {
        self.checked += 1;
        if got != want {
            self.failures
                .push(format!("{}: got {got:?}, wanted {want:?}", context()));
        }
    }

    /// Checks that `ok` holds. `context` is called only when it does not.
    pub(crate) fn require(&mut self, ok: bool, context: impl FnOnce() -> String) {
        self.checked += 1;
        if !ok {
            self.failures.push(context());
        }
    }

    /// Fails if any check failed, and otherwise returns how many checks ran, so that a test
    /// can also insist on a count and not pass because a loop never ran.
    pub(crate) fn finish(self, what: &str) -> u64 {
        assert!(
            self.failures.is_empty(),
            "{what}: {} of {} checks failed; the first {}:\n{}",
            self.failures.len(),
            self.checked,
            Self::LISTED.min(self.failures.len()),
            self.failures
                .iter()
                .take(Self::LISTED)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        );
        self.checked
    }
}
