//! The roles a person can hold as a signer.

use std::fmt;

use serde::{Deserialize, Serialize};

/// A role in the signer list of the trust roots.
///
/// A role says which statements a person's key may sign: a policy bundle
/// needs [`Role::PolicySigner`], an emergency re-key needs
/// [`Role::KeyCustodian`] and [`Role::IncidentCommander`], and so on. This
/// crate counts signers by role and by person; which kind of statement needs
/// which role is the caller's rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    /// Signs policy bundles.
    PolicySigner,
    /// Signs Registry grants and reviews components.
    RegistryReviewer,
    /// May operate the kill switch.
    KillOperator,
    /// Administers the platform.
    PlatformAdmin,
    /// Leads an incident and co-signs emergency changes.
    IncidentCommander,
    /// Holds a share of the key manager's administrative quorum.
    KeyCustodian,
    /// Countersigns the enrolment of approvers' authenticators.
    ApproverAdmin,
}

impl Role {
    /// Every role, for code that must cover all of them.
    pub const ALL: [Self; 7] = [
        Self::PolicySigner,
        Self::RegistryReviewer,
        Self::KillOperator,
        Self::PlatformAdmin,
        Self::IncidentCommander,
        Self::KeyCustodian,
        Self::ApproverAdmin,
    ];

    /// The stable snake_case name, as it is written in the trust roots.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PolicySigner => "policy_signer",
            Self::RegistryReviewer => "registry_reviewer",
            Self::KillOperator => "kill_operator",
            Self::PlatformAdmin => "platform_admin",
            Self::IncidentCommander => "incident_commander",
            Self::KeyCustodian => "key_custodian",
            Self::ApproverAdmin => "approver_admin",
        }
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_match_the_serde_form_and_unknown_names_are_refused() {
        for role in Role::ALL {
            let json = format!("\"{}\"", role.as_str());
            assert_eq!(serde_json::from_str::<Role>(&json).unwrap(), role);
            assert_eq!(serde_json::to_string(&role).unwrap(), json);
            assert_eq!(role.to_string(), role.as_str());
        }
        for bad in ["\"PolicySigner\"", "\"admin\"", "\"\"", "\"policy-signer\""] {
            assert!(serde_json::from_str::<Role>(bad).is_err(), "{bad}");
        }
    }
}
