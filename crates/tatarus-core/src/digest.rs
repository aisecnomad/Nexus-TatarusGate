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
#[derive(Clone, Copy, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Sha256Digest([u8; 32]);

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
}
