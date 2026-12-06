//! The vault entry identifier.

use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use tatarus_core::IdError;

/// A credential entry identifier within a tenant's vault.
///
/// Textual form: `cred-` followed by a canonical lowercase UUID v4.
/// Minted by the vault when a credential is stored; never chosen by the
/// caller.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct VaultEntryId(String);

impl VaultEntryId {
    /// The fixed prefix.
    pub const PREFIX: &'static str = "cred-";

    /// Parses the textual form.
    ///
    /// # Errors
    /// Returns [`IdError`] when the prefix is missing or the rest is not a
    /// canonical lowercase UUID.
    pub fn parse(s: &str) -> Result<Self, IdError> {
        let rest = s.strip_prefix(Self::PREFIX).ok_or(IdError::Shape {
            kind: "vault entry id",
            detail: "must start with \"cred-\"",
        })?;
        if !is_canonical_uuid(rest) {
            return Err(IdError::Shape {
                kind: "vault entry id",
                detail: "must end with a canonical lowercase UUID",
            });
        }
        Ok(Self(s.to_owned()))
    }

    /// Builds a new identifier from 16 random bytes the caller drew from a
    /// cryptographically secure source.
    #[must_use]
    pub fn from_random(bytes: [u8; 16]) -> Self {
        let mut s = String::with_capacity(Self::PREFIX.len().saturating_add(36));
        s.push_str(Self::PREFIX);
        s.push_str(&uuid_v4_from(bytes));
        Self(s)
    }

    /// The identifier as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for VaultEntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for VaultEntryId {
    type Err = IdError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl TryFrom<String> for VaultEntryId {
    type Error = IdError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

impl From<VaultEntryId> for String {
    fn from(v: VaultEntryId) -> String {
        v.0
    }
}

impl AsRef<str> for VaultEntryId {
    fn as_ref(&self) -> &str {
        &self.0
    }
}

fn is_lower_hex(b: u8) -> bool {
    b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
}

fn is_canonical_uuid(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    bytes.iter().enumerate().all(|(i, &b)| match i {
        8 | 13 | 18 | 23 => b == b'-',
        _ => is_lower_hex(b),
    })
}

fn uuid_v4_from(mut bytes: [u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    if let Some(b) = bytes.get_mut(6) {
        *b = (*b & 0x0f) | 0x40;
    }
    if let Some(b) = bytes.get_mut(8) {
        *b = (*b & 0x3f) | 0x80;
    }
    let mut out = String::with_capacity(36);
    for (i, byte) in bytes.iter().enumerate() {
        if matches!(i, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0f);
        out.push(char::from(HEX.get(hi).copied().unwrap_or(b'0')));
        out.push(char::from(HEX.get(lo).copied().unwrap_or(b'0')));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_id() {
        let id = VaultEntryId::parse("cred-01234567-89ab-4def-8123-456789abcdef");
        assert!(id.is_ok());
        assert_eq!(
            id.unwrap().as_str(),
            "cred-01234567-89ab-4def-8123-456789abcdef"
        );
    }

    #[test]
    fn rejects_wrong_prefix() {
        assert!(VaultEntryId::parse("del-01234567-89ab-4def-8123-456789abcdef").is_err());
        assert!(VaultEntryId::parse("01234567-89ab-4def-8123-456789abcdef").is_err());
    }

    #[test]
    fn rejects_bad_uuid() {
        assert!(VaultEntryId::parse("cred-not-a-uuid").is_err());
        assert!(VaultEntryId::parse("cred-01234567-89AB-4DEF-8123-456789ABCDEF").is_err());
    }

    #[test]
    fn from_random_round_trips() {
        let id = VaultEntryId::from_random([0x01; 16]);
        assert!(VaultEntryId::parse(id.as_str()).is_ok());
        assert!(id.as_str().starts_with("cred-"));
    }

    #[test]
    fn serde_round_trip() {
        let id = VaultEntryId::parse("cred-01234567-89ab-4def-8123-456789abcdef").unwrap();
        let json = serde_json::to_string(&id).unwrap();
        let back: VaultEntryId = serde_json::from_str(&json).unwrap();
        assert_eq!(id, back);
    }
}
