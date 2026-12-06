//! Consistency tokens for snapshot-at queries.

use serde::{Deserialize, Serialize};

/// An opaque consistency token (called a "zookie" in SpiceDB / Zanzibar).
///
/// A zookie represents the point in time at which a snapshot of the
/// relationship graph was taken. Presenting one to a check or lookup
/// ensures that the answer is at least as fresh as that snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Zookie(String);

impl Zookie {
    /// Wraps a raw token value.
    ///
    /// # Errors
    /// Returns `None` when the value is empty.
    #[must_use]
    pub fn new(value: impl Into<String>) -> Option<Self> {
        let value = value.into();
        if value.is_empty() { return None; }
        Some(Self(value))
    }

    /// Wraps a known-valid non-empty token.
    pub(crate) fn from_valid(value: String) -> Self {
        debug_assert!(!value.is_empty(), "from_valid called with empty string");
        Self(value)
    }

    /// The raw token value.
    #[must_use]
    pub fn as_str(&self) -> &str { &self.0 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_empty() {
        assert!(Zookie::new("").is_none());
    }

    #[test]
    fn round_trips() {
        let z = Zookie::new("tok_abc123").unwrap();
        assert_eq!(z.as_str(), "tok_abc123");
    }
}
