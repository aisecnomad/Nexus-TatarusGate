//! SHA-256 digests as values.
//!
//! This module only carries digests. Computing one belongs to the cryptography
//! crate, so that every hash in the product goes through one audited module.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

/// Why a string is not a SHA-256 digest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a SHA-256 digest is 64 lowercase hexadecimal characters")]
pub struct DigestParseError;

/// A SHA-256 digest: 32 bytes, written as 64 lowercase hexadecimal characters.
///
/// Uppercase hexadecimal is rejected, so a digest has one spelling and can be
/// compared as text wherever it has been serialised.
///
/// # Examples
///
/// ```
/// use tatarus_core::Sha256Digest;
///
/// let hex = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
/// let d = Sha256Digest::from_hex(hex)?;
/// assert_eq!(d.to_hex(), hex);
///
/// // The prefixed form used in receipts:
/// let prefixed = format!("sha256:{hex}");
/// assert_eq!(Sha256Digest::from_prefixed(&prefixed)?, d);
/// # Ok::<(), tatarus_core::DigestParseError>(())
/// ```
#[derive(Clone, Copy, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest([u8; 32]);

/// Equality reads all 32 bytes of both digests and has no early exit.
///
/// A digest is a public value, and most comparisons of one need only the right answer.
/// Some compare against the digest of something secret, so equality does not stop at
/// the first byte that differs.
///
/// What this does not give:
///
/// - **A guarantee from the compiler.** The loop is plain code and nothing tells the
///   compiler to keep it as written. The comparison the workspace audits is
///   `tatarus_crypto::ct::constant_time_eq`; it cannot be used here, because that crate
///   depends on this one. Where a comparison must hold against an attacker who measures
///   time, compare the bytes ([`Sha256Digest::as_bytes`]) with that function.
/// - **Ordering.** `PartialOrd` and `Ord` are derived and stop at the first byte that
///   differs, so a lookup in an ordered map keyed by a digest takes time that depends on
///   the bytes.
impl PartialEq for Sha256Digest {
    fn eq(&self, other: &Self) -> bool {
        let mut acc = 0u8;
        for (a, b) in self.0.iter().zip(other.0.iter()) {
            acc |= a ^ b;
        }
        acc == 0
    }
}

impl Eq for Sha256Digest {}

/// Written by hand because equality is: the two must agree, and here they do, since both
/// are functions of the 32 bytes and nothing else.
impl Hash for Sha256Digest {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

impl Sha256Digest {
    /// The algorithm prefix used where a digest must name its algorithm.
    pub const PREFIX: &'static str = "sha256:";

    /// Wraps 32 bytes that a SHA-256 computation produced.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// The raw 32 bytes.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Parses 64 lowercase hexadecimal characters.
    ///
    /// # Errors
    /// Returns [`DigestParseError`] for any other input.
    pub fn from_hex(s: &str) -> Result<Self, DigestParseError> {
        let bytes = s.as_bytes();
        if bytes.len() != 64 {
            return Err(DigestParseError);
        }
        let mut out = [0u8; 32];
        // The length is 64, so there are 32 pairs and no remainder.
        let (pairs, _) = bytes.as_chunks::<2>();
        for (slot, [hi, lo]) in out.iter_mut().zip(pairs) {
            *slot = (nibble(*hi)? << 4) | nibble(*lo)?;
        }
        Ok(Self(out))
    }

    /// Parses the prefixed form `sha256:<64 hex>`.
    ///
    /// # Errors
    /// Returns [`DigestParseError`] when the prefix is missing or the rest is
    /// not 64 lowercase hexadecimal characters.
    pub fn from_prefixed(s: &str) -> Result<Self, DigestParseError> {
        Self::from_hex(s.strip_prefix(Self::PREFIX).ok_or(DigestParseError)?)
    }

    /// 64 lowercase hexadecimal characters.
    #[must_use]
    pub fn to_hex(&self) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(64);
        for byte in self.0 {
            s.push(char::from(
                HEX.get(usize::from(byte >> 4)).copied().unwrap_or(b'0'),
            ));
            s.push(char::from(
                HEX.get(usize::from(byte & 0x0f)).copied().unwrap_or(b'0'),
            ));
        }
        s
    }

    /// The prefixed form `sha256:<64 hex>`.
    #[must_use]
    pub fn to_prefixed(&self) -> String {
        let mut s = String::with_capacity(Self::PREFIX.len().saturating_add(64));
        s.push_str(Self::PREFIX);
        s.push_str(&self.to_hex());
        s
    }
}

fn nibble(b: u8) -> Result<u8, DigestParseError> {
    match b {
        b'0'..=b'9' => Ok(b.wrapping_sub(b'0')),
        b'a'..=b'f' => Ok(b.wrapping_sub(b'a').wrapping_add(10)),
        _ => Err(DigestParseError),
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({})", self.to_hex())
    }
}

impl FromStr for Sha256Digest {
    type Err = DigestParseError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::from_hex(s)
    }
}

impl TryFrom<String> for Sha256Digest {
    type Error = DigestParseError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::from_hex(&s)
    }
}

impl From<Sha256Digest> for String {
    fn from(v: Sha256Digest) -> String {
        v.to_hex()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    #[test]
    fn hex_round_trips() {
        let d = Sha256Digest::from_hex(EMPTY_SHA256).unwrap();
        assert_eq!(d.to_hex(), EMPTY_SHA256);
        assert_eq!(d.to_prefixed(), format!("sha256:{EMPTY_SHA256}"));
        assert_eq!(Sha256Digest::from_prefixed(&d.to_prefixed()).unwrap(), d);
        assert_eq!(d.as_bytes()[0], 0xe3);
        assert_eq!(d.as_bytes()[31], 0x55);
    }

    #[test]
    fn has_exactly_one_spelling() {
        let upper = EMPTY_SHA256.to_uppercase();
        let short = &EMPTY_SHA256[..62];
        let long = format!("{EMPTY_SHA256}00");
        let non_hex = EMPTY_SHA256.replace('e', "g");
        for bad in [upper.as_str(), short, long.as_str(), non_hex.as_str(), ""] {
            assert!(Sha256Digest::from_hex(bad).is_err(), "{bad:?}");
        }
        assert!(Sha256Digest::from_prefixed(EMPTY_SHA256).is_err());
    }

    #[test]
    fn a_difference_in_any_bit_of_any_byte_is_unequal() {
        let reference = Sha256Digest::from_bytes([0x5A; 32]);
        assert_eq!(reference, Sha256Digest::from_bytes([0x5A; 32]));
        for position in 0..32 {
            for bit in 0..8_u32 {
                let mut bytes = [0x5A_u8; 32];
                bytes[position] ^= 1_u8.rotate_left(bit);
                let other = Sha256Digest::from_bytes(bytes);
                assert_ne!(reference, other, "byte {position} bit {bit}");
                assert_ne!(other, reference, "byte {position} bit {bit}");
            }
        }
    }

    #[test]
    fn differences_that_cancel_under_addition_do_not_cancel_here() {
        // Two bytes changed by opposite amounts: a sum of differences would be zero.
        let mut bytes = [0x10_u8; 32];
        bytes[3] = 0x11;
        bytes[20] = 0x0F;
        assert_ne!(
            Sha256Digest::from_bytes([0x10; 32]),
            Sha256Digest::from_bytes(bytes)
        );
    }

    #[test]
    fn equality_hashing_and_ordering_agree() {
        use std::cmp::Ordering;
        use std::collections::{BTreeSet, HashSet};

        let digests: Vec<Sha256Digest> = (0..=255_u8)
            .flat_map(|value| {
                let mut first = [0_u8; 32];
                first[0] = value;
                let mut last = [0_u8; 32];
                last[31] = value;
                [
                    Sha256Digest::from_bytes(first),
                    Sha256Digest::from_bytes(last),
                ]
            })
            .collect();
        for a in &digests {
            for b in &digests {
                assert_eq!(a == b, a.cmp(b) == Ordering::Equal);
                assert_eq!(a == b, a.as_bytes() == b.as_bytes());
            }
        }
        // 256 digests that differ in the first byte and 256 in the last: the all-zero one
        // is in both, so 511 are distinct, to a hash set and to an ordered set alike.
        let hashed: HashSet<Sha256Digest> = digests.iter().copied().collect();
        let ordered: BTreeSet<Sha256Digest> = digests.iter().copied().collect();
        assert_eq!(hashed.len(), 511);
        assert_eq!(ordered.len(), 511);
        assert!(digests.iter().all(|d| hashed.contains(d)));
    }
}
