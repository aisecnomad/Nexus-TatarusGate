//! Error types for session and transaction operations.

use std::fmt;

/// Errors from session and transaction state operations.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionError {
    /// The session was not found.
    #[error("session not found: {id}")]
    SessionNotFound {
        /// The session identifier that was looked up.
        id: String,
    },

    /// The session is already in the requested state.
    #[error("session already {state}")]
    AlreadyInState {
        /// The state the session is already in.
        state: &'static str,
    },

    /// A terminated session cannot change state.
    #[error("session is terminated and cannot change state")]
    Terminated,

    /// The transaction was not found.
    #[error("transaction not found: {txn}")]
    TransactionNotFound {
        /// The transaction identifier that was looked up.
        txn: String,
    },

    /// The transaction is already in the requested state.
    #[error("transaction already {state}")]
    TransactionAlreadyInState {
        /// The state the transaction is already in.
        state: &'static str,
    },

    /// A counter would decrease, violating monotonicity.
    #[error("counter would decrease from {current} to {proposed}")]
    NonMonotonic {
        /// The current counter value.
        current: u64,
        /// The proposed (lower) value.
        proposed: u64,
    },

    /// The budget ceiling would be exceeded.
    #[error("budget exceeded: spent {spent} + cost {cost} > ceiling {ceiling}")]
    BudgetExceeded {
        /// Amount already spent.
        spent: u64,
        /// The proposed additional cost.
        cost: u64,
        /// The maximum allowed budget.
        ceiling: u64,
    },

    /// A session ID is invalid.
    #[error("invalid session id: {reason}")]
    InvalidSessionId {
        /// Why the ID is invalid.
        reason: &'static str,
    },

    /// A duplicate session ID was provided.
    #[error("duplicate session id: {id}")]
    DuplicateSessionId {
        /// The duplicate session identifier.
        id: String,
    },

    /// A duplicate transaction was provided.
    #[error("duplicate transaction: {txn}")]
    DuplicateTransaction {
        /// The duplicate transaction identifier.
        txn: String,
    },
}

/// A validated session identifier.
///
/// Session IDs are non-empty ASCII strings of at most 128 bytes, containing
/// only alphanumeric characters, hyphens, underscores and dots.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
#[serde(transparent)]
pub struct SessionId(String);

impl SessionId {
    /// Parse and validate a session identifier.
    ///
    /// # Errors
    /// Returns [`SessionError::InvalidSessionId`] if the string is empty,
    /// too long, or contains forbidden characters.
    pub fn parse(s: &str) -> Result<Self, SessionError> {
        if s.is_empty() {
            return Err(SessionError::InvalidSessionId {
                reason: "empty string",
            });
        }
        if s.len() > 128 {
            return Err(SessionError::InvalidSessionId {
                reason: "exceeds 128 bytes",
            });
        }
        let valid = s
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_' || b == b'.');
        if !valid {
            return Err(SessionError::InvalidSessionId {
                reason: "contains forbidden characters",
            });
        }
        Ok(Self(s.to_owned()))
    }

    /// The identifier as a string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}
