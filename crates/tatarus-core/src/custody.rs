//! Where the deployment's root keys live.

use serde::{Deserialize, Serialize};

/// The custody of the key manager that holds a deployment's root keys.
///
/// The value is part of every certificate the key manager issues for a working
/// key, so every verifier learns it from signed data and not from local
/// configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KeyCustody {
    /// A hardware security module, or a managed service backed by one. Root
    /// keys were generated inside it and cannot be exported.
    Hardware,
    /// A software key store. It is for evaluation, it is labelled
    /// non-production, and the platform refuses high-impact calls on it.
    Evaluation,
}

impl KeyCustody {
    /// Whether a deployment with this custody may run high-impact calls.
    #[must_use]
    pub const fn permits_high_impact(self) -> bool {
        matches!(self, Self::Hardware)
    }

    /// The custody of a chain that mixes two custodies: the weaker one.
    #[must_use]
    pub const fn weakest(self, other: Self) -> Self {
        match (self, other) {
            (Self::Hardware, Self::Hardware) => Self::Hardware,
            _ => Self::Evaluation,
        }
    }

    /// The name used in certificates and receipts.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Evaluation => "evaluation",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_evaluation_key_store_never_permits_high_impact() {
        assert!(!KeyCustody::Evaluation.permits_high_impact());
        assert!(KeyCustody::Hardware.permits_high_impact());
        assert_eq!(
            KeyCustody::Hardware.weakest(KeyCustody::Evaluation),
            KeyCustody::Evaluation
        );
        assert_eq!(
            KeyCustody::Evaluation.weakest(KeyCustody::Hardware),
            KeyCustody::Evaluation
        );
        assert_eq!(
            KeyCustody::Hardware.weakest(KeyCustody::Hardware),
            KeyCustody::Hardware
        );
    }
}
