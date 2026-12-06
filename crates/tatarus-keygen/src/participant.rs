//! Ceremony participants and roles.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_core::KeyId;

/// The role a participant plays in a key ceremony.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CeremonyRole {
    /// The operator who generates the key material.
    Operator,
    /// A witness who attests to the ceremony's integrity.
    Witness,
}

impl fmt::Display for CeremonyRole {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Operator => f.write_str("operator"),
            Self::Witness => f.write_str("witness"),
        }
    }
}

/// A ceremony participant.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Participant {
    name: String,
    role: CeremonyRole,
    key_id: KeyId,
}

impl Participant {
    /// Creates a new participant.
    #[must_use]
    pub fn new(name: impl Into<String>, role: CeremonyRole, key_id: KeyId) -> Self {
        Self {
            name: name.into(),
            role,
            key_id,
        }
    }

    /// The participant's name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The participant's role.
    #[must_use]
    pub fn role(&self) -> CeremonyRole {
        self.role
    }

    /// The participant's signing key ID.
    #[must_use]
    pub fn key_id(&self) -> &KeyId {
        &self.key_id
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn role_display() {
        assert_eq!(CeremonyRole::Operator.to_string(), "operator");
        assert_eq!(CeremonyRole::Witness.to_string(), "witness");
    }

    #[test]
    fn participant_accessors() {
        let kid = KeyId::parse("key-001").unwrap();
        let p = Participant::new("alice", CeremonyRole::Operator, kid.clone());
        assert_eq!(p.name(), "alice");
        assert_eq!(p.role(), CeremonyRole::Operator);
        assert_eq!(p.key_id(), &kid);
    }
}
