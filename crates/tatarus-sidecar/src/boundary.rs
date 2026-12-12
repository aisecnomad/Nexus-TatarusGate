//! Boundary condition verification.
//!
//! A sidecar qualifies as a boundary enforcement point only when all
//! three conditions are met. The sidecar checks what it can observe
//! directly; the remaining condition (network policy) is verified at
//! deployment by the controller.

use serde::{Deserialize, Serialize};

/// One of the three conditions for boundary status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BoundaryCondition {
    /// The sidecar runs in a separate container with its own identity.
    SeparateIdentity,
    /// Network policy ensures the agent can only reach the sidecar.
    NetworkIsolation,
    /// The sidecar holds the only credentials that reach external
    /// services.
    ExclusiveCredentials,
}

/// The result of checking boundary conditions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BoundaryVerdict {
    /// Which conditions are met.
    met: Vec<BoundaryCondition>,
    /// Which conditions are not met.
    unmet: Vec<BoundaryCondition>,
}

impl BoundaryVerdict {
    /// Whether all three boundary conditions are met.
    #[must_use]
    pub fn is_boundary(&self) -> bool {
        self.unmet.is_empty()
            && self.met.contains(&BoundaryCondition::SeparateIdentity)
            && self.met.contains(&BoundaryCondition::NetworkIsolation)
            && self.met.contains(&BoundaryCondition::ExclusiveCredentials)
    }

    /// Conditions that are met.
    #[must_use]
    pub fn met(&self) -> &[BoundaryCondition] {
        &self.met
    }

    /// Conditions that are not met.
    #[must_use]
    pub fn unmet(&self) -> &[BoundaryCondition] {
        &self.unmet
    }
}

/// Checks the three boundary conditions.
///
/// `separate_identity`: whether the sidecar has its own SPIFFE ID
/// distinct from the agent's.
///
/// `network_isolated`: whether network policy blocks direct agent
/// egress (checked by the controller; the sidecar trusts the input).
///
/// `exclusive_credentials`: whether the sidecar is the only holder
/// of external service credentials.
#[must_use]
pub fn check_boundary_conditions(
    separate_identity: bool,
    network_isolated: bool,
    exclusive_credentials: bool,
) -> BoundaryVerdict {
    let mut met = Vec::new();
    let mut unmet = Vec::new();

    if separate_identity {
        met.push(BoundaryCondition::SeparateIdentity);
    } else {
        unmet.push(BoundaryCondition::SeparateIdentity);
    }

    if network_isolated {
        met.push(BoundaryCondition::NetworkIsolation);
    } else {
        unmet.push(BoundaryCondition::NetworkIsolation);
    }

    if exclusive_credentials {
        met.push(BoundaryCondition::ExclusiveCredentials);
    } else {
        unmet.push(BoundaryCondition::ExclusiveCredentials);
    }

    BoundaryVerdict { met, unmet }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_conditions_met_is_boundary() {
        let verdict = check_boundary_conditions(true, true, true);
        assert!(verdict.is_boundary());
        assert_eq!(verdict.met().len(), 3);
        assert!(verdict.unmet().is_empty());
    }

    #[test]
    fn missing_one_condition_is_not_boundary() {
        let verdict = check_boundary_conditions(true, false, true);
        assert!(!verdict.is_boundary());
        assert_eq!(verdict.unmet(), &[BoundaryCondition::NetworkIsolation]);
    }

    #[test]
    fn no_conditions_met() {
        let verdict = check_boundary_conditions(false, false, false);
        assert!(!verdict.is_boundary());
        assert_eq!(verdict.unmet().len(), 3);
    }

    #[test]
    fn only_identity_met() {
        let verdict = check_boundary_conditions(true, false, false);
        assert!(!verdict.is_boundary());
        assert_eq!(verdict.met(), &[BoundaryCondition::SeparateIdentity]);
        assert_eq!(verdict.unmet().len(), 2);
    }

    // --- Adversarial: exhaustive 8 combinations ---

    #[test]
    fn exhaustive_boundary_combinations() {
        let cases: &[(bool, bool, bool, bool)] = &[
            (false, false, false, false),
            (true, false, false, false),
            (false, true, false, false),
            (false, false, true, false),
            (true, true, false, false),
            (true, false, true, false),
            (false, true, true, false),
            (true, true, true, true),
        ];
        for &(id, net, cred, expect_boundary) in cases {
            let v = check_boundary_conditions(id, net, cred);
            assert_eq!(
                v.is_boundary(),
                expect_boundary,
                "({id}, {net}, {cred}) => expected boundary={expect_boundary}",
            );
            if expect_boundary {
                assert!(v.unmet().is_empty());
                assert_eq!(v.met().len(), 3);
            } else {
                assert!(!v.unmet().is_empty());
            }
        }
    }

    #[test]
    fn missing_only_credentials_is_not_boundary() {
        let v = check_boundary_conditions(true, true, false);
        assert!(!v.is_boundary());
        assert_eq!(v.unmet(), &[BoundaryCondition::ExclusiveCredentials]);
    }

    #[test]
    fn missing_only_network_is_not_boundary() {
        let v = check_boundary_conditions(true, false, true);
        assert!(!v.is_boundary());
        assert_eq!(v.unmet(), &[BoundaryCondition::NetworkIsolation]);
    }

    #[test]
    fn missing_only_identity_is_not_boundary() {
        let v = check_boundary_conditions(false, true, true);
        assert!(!v.is_boundary());
        assert_eq!(v.unmet(), &[BoundaryCondition::SeparateIdentity]);
    }
}
