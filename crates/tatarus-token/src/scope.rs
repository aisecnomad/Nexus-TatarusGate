//! OAuth scope values (RFC 6749 §3.3) with one canonical spelling.

use std::collections::BTreeSet;
use std::fmt;

use thiserror::Error;

/// Why a scope string was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ScopeError {
    /// Empty, or a token with characters outside RFC 6749 `NQCHAR`.
    #[error("malformed scope")]
    Malformed,
    /// The same scope token twice.
    #[error("duplicate scope token")]
    Duplicate,
}

/// A non-empty set of scope tokens.
///
/// Stored as a sorted set and emitted sorted, so equal scopes have equal
/// claim strings. Parsing refuses duplicates and irregular spacing instead of
/// normalising them: a scope string means one thing or nothing.
///
/// Scope strings are only meaningful at their own audience (exchange rule 12):
/// comparing two scopes is only valid when both are for the same audience.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Scope(BTreeSet<String>);

fn is_scope_char(b: u8) -> bool {
    // NQCHAR minus space: %x21 / %x23-5B / %x5D-7E (no '"' and no '\').
    matches!(b, 0x21 | 0x23..=0x5B | 0x5D..=0x7E)
}

impl Scope {
    /// Parses a space-separated scope claim.
    ///
    /// # Errors
    /// [`ScopeError`] for empty strings, empty tokens (leading, trailing or
    /// doubled spaces), invalid characters and duplicates.
    pub fn parse(text: &str) -> Result<Self, ScopeError> {
        if text.is_empty() {
            return Err(ScopeError::Malformed);
        }
        let mut set = BTreeSet::new();
        for token in text.split(' ') {
            if token.is_empty() || !token.bytes().all(is_scope_char) {
                return Err(ScopeError::Malformed);
            }
            if !set.insert(token.to_owned()) {
                return Err(ScopeError::Duplicate);
            }
        }
        Ok(Self(set))
    }

    /// Builds from individual tokens.
    ///
    /// # Errors
    /// As [`Scope::parse`].
    pub fn from_tokens<I, S>(tokens: I) -> Result<Self, ScopeError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut set = BTreeSet::new();
        for token in tokens {
            let token = token.as_ref();
            if token.is_empty() || !token.bytes().all(is_scope_char) {
                return Err(ScopeError::Malformed);
            }
            if !set.insert(token.to_owned()) {
                return Err(ScopeError::Duplicate);
            }
        }
        if set.is_empty() {
            return Err(ScopeError::Malformed);
        }
        Ok(Self(set))
    }

    /// Whether every token here is also in `other`.
    #[must_use]
    pub fn is_subset_of(&self, other: &Self) -> bool {
        self.0.is_subset(&other.0)
    }

    /// Whether `token` is granted.
    #[must_use]
    pub fn contains(&self, token: &str) -> bool {
        self.0.contains(token)
    }

    /// Whether any token here is in `others`.
    #[must_use]
    pub fn intersects(&self, others: &Self) -> bool {
        !self.0.is_disjoint(&others.0)
    }

    /// Tokens in sorted order.
    pub fn iter(&self) -> impl Iterator<Item = &str> {
        self.0.iter().map(String::as_str)
    }

    /// The canonical claim string (sorted, single spaces).
    #[must_use]
    pub fn to_claim(&self) -> String {
        self.0
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    }
}

impl fmt::Debug for Scope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Scope({})", self.to_claim())
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn one_spelling_per_scope() {
        let s = Scope::parse("b a").unwrap();
        assert_eq!(s.to_claim(), "a b");
        assert_eq!(Scope::parse("a  b"), Err(ScopeError::Malformed));
        assert_eq!(Scope::parse(" a"), Err(ScopeError::Malformed));
        assert_eq!(Scope::parse("a "), Err(ScopeError::Malformed));
        assert_eq!(Scope::parse(""), Err(ScopeError::Malformed));
        assert_eq!(Scope::parse("a a"), Err(ScopeError::Duplicate));
        assert_eq!(Scope::parse("a\tb"), Err(ScopeError::Malformed));
        assert_eq!(Scope::parse("a\"b"), Err(ScopeError::Malformed));
        assert!(Scope::from_tokens(Vec::<String>::new()).is_err());
    }

    #[test]
    fn subset() {
        let small = Scope::parse("read").unwrap();
        let big = Scope::parse("read write").unwrap();
        assert!(small.is_subset_of(&big));
        assert!(!big.is_subset_of(&small));
        assert!(big.intersects(&small));
    }
}
