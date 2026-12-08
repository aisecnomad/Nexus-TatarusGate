//! SHA-256.

use std::fmt;

use aws_lc_rs::digest as lc;
use tatarus_core::Sha256Digest;

/// Copies a library output of a fixed, known length into an array.
///
/// The callers pass the output of SHA-256 or HMAC-SHA-256, which is always 32
/// bytes. If an underlying cryptographic primitive ever violated its fixed
/// output-length contract, returning an all-zero digest/MAC would fail open
/// (allowing all-zero tags to match in constant-time verification), so this
/// fails closed by panicking (which aborts under `[profile.release]`).
#[allow(clippy::panic)]
pub(crate) fn fixed_output<const N: usize>(bytes: &[u8]) -> [u8; N] {
    <[u8; N]>::try_from(bytes).unwrap_or_else(|_| {
        panic!(
            "cryptographic primitive returned {} bytes, expected {N}",
            bytes.len()
        )
    })
}

/// The SHA-256 digest of `data`.
#[must_use]
pub fn sha256(data: &[u8]) -> Sha256Digest {
    Sha256Digest::from_bytes(fixed_output(lc::digest(&lc::SHA256, data).as_ref()))
}

/// An incremental SHA-256 computation, for input that arrives in pieces.
///
/// Feeding the pieces of an input in order gives the same digest as
/// [`sha256`] over the whole input. Where the boundaries between pieces carry
/// meaning, frame them first with [`frame_fields`](crate::frame_fields):
/// hashing `"ab"` then `"c"` and hashing `"a"` then `"bc"` give one digest.
#[derive(Clone)]
pub struct Sha256(lc::Context);

impl Sha256 {
    /// Starts a computation.
    #[must_use]
    pub fn new() -> Self {
        Self(lc::Context::new(&lc::SHA256))
    }

    /// Adds `data` to the input.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// Ends the computation and returns the digest.
    #[must_use]
    pub fn finish(self) -> Sha256Digest {
        Sha256Digest::from_bytes(fixed_output(self.0.finish().as_ref()))
    }
}

impl Default for Sha256 {
    fn default() -> Self {
        Self::new()
    }
}

impl fmt::Debug for Sha256 {
    // The state of a hash over secret input is itself sensitive.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Sha256(..)")
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    // Expected values computed with Python 3 hashlib.sha256, independently of
    // this crate; they are also the values in FIPS 180-4 examples.
    const EMPTY: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
    const ABC: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn known_answer_for_the_empty_input() {
        assert_eq!(sha256(b"").to_hex(), EMPTY);
        assert_eq!(Sha256::new().finish().to_hex(), EMPTY);
    }

    #[test]
    fn known_answer_for_abc() {
        assert_eq!(sha256(b"abc").to_hex(), ABC);
        let mut hasher = Sha256::default();
        hasher.update(b"a");
        hasher.update(b"");
        hasher.update(b"bc");
        assert_eq!(hasher.finish().to_hex(), ABC);
    }

    #[test]
    fn a_cloned_hasher_continues_independently() {
        let mut first = Sha256::new();
        first.update(b"a");
        let mut second = first.clone();
        first.update(b"bc");
        second.update(b"bd");
        assert_eq!(first.finish().to_hex(), ABC);
        assert_eq!(second.finish(), sha256(b"abd"));
    }

    #[test]
    fn debug_does_not_show_state() {
        let mut hasher = Sha256::new();
        hasher.update(b"secret input");
        assert_eq!(format!("{hasher:?}"), "Sha256(..)");
    }

    #[test]
    fn fixed_output_copies_exact_length() {
        assert_eq!(fixed_output::<4>(&[1, 2, 3, 4]), [1, 2, 3, 4]);
    }

    #[test]
    #[should_panic(expected = "cryptographic primitive returned 3 bytes, expected 4")]
    fn fixed_output_short_slice_panics_instead_of_zeroing() {
        let _ = fixed_output::<4>(&[1, 2, 3]);
    }

    #[test]
    #[should_panic(expected = "cryptographic primitive returned 5 bytes, expected 4")]
    fn fixed_output_long_slice_panics_instead_of_zeroing() {
        let _ = fixed_output::<4>(&[1, 2, 3, 4, 5]);
    }

    proptest! {
        #[test]
        fn incremental_equals_one_shot(
            data in proptest::collection::vec(any::<u8>(), 0..600),
            cut_a in 0usize..600,
            cut_b in 0usize..600,
        ) {
            let low = cut_a.min(cut_b).min(data.len());
            let high = cut_a.max(cut_b).min(data.len());
            let mut hasher = Sha256::new();
            hasher.update(&data[..low]);
            hasher.update(&data[low..high]);
            hasher.update(&data[high..]);
            prop_assert_eq!(hasher.finish(), sha256(&data));
        }
    }
}
