use crate::error::PolicyError;

/// Verifies that a floor policy change has two distinct signers.
///
/// The platform floor is forbid-only and requires two signers (the
/// security model's "two-person rule for floor changes"). A bundle
/// signed by only one party is rejected, even if the signature is
/// cryptographically valid.
#[derive(Debug)]
pub struct DualSignerVerifier {
    trusted_signers: Vec<String>,
}

impl DualSignerVerifier {
    /// Create a verifier with a set of trusted signer identities.
    ///
    /// At least two trusted signers must be provided.
    ///
    /// # Errors
    ///
    /// Returns an error if fewer than two signers are provided.
    pub fn new(signers: &[&str]) -> Result<Self, PolicyError> {
        if signers.len() < 2 {
            return Err(PolicyError::EvaluationFailed {
                reason: "dual signer verifier requires at least two trusted signers".into(),
            });
        }
        Ok(Self {
            trusted_signers: signers.iter().map(|s| (*s).to_string()).collect(),
        })
    }

    /// Verify that a floor policy change carries two distinct, trusted signatures.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - Fewer than two signatures are provided
    /// - The two signers are the same identity
    /// - Either signer is not in the trusted set
    pub fn verify_floor_change(&self, signers: &[&str]) -> Result<(), PolicyError> {
        if signers.len() < 2 {
            return Err(PolicyError::EvaluationFailed {
                reason: format!(
                    "floor change requires 2 signers, got {}",
                    signers.len()
                ),
            });
        }

        if signers[0] == signers[1] {
            return Err(PolicyError::EvaluationFailed {
                reason: format!(
                    "floor change requires two distinct signers, got {} twice",
                    signers[0]
                ),
            });
        }

        for signer in &signers[..2] {
            if !self.trusted_signers.iter().any(|s| s == signer) {
                return Err(PolicyError::EvaluationFailed {
                    reason: format!("signer {signer} is not in the trusted set"),
                });
            }
        }

        Ok(())
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn two_distinct_trusted_signers_accepted() {
        let verifier =
            DualSignerVerifier::new(&["alice", "bob", "charlie"]).expect("valid signers");
        assert!(verifier.verify_floor_change(&["alice", "bob"]).is_ok());
    }

    #[test]
    fn single_signer_rejected() {
        let verifier =
            DualSignerVerifier::new(&["alice", "bob"]).expect("valid signers");
        assert!(verifier.verify_floor_change(&["alice"]).is_err());
    }

    #[test]
    fn same_signer_twice_rejected() {
        let verifier =
            DualSignerVerifier::new(&["alice", "bob"]).expect("valid signers");
        let result = verifier.verify_floor_change(&["alice", "alice"]);
        assert!(result.is_err());
    }

    #[test]
    fn untrusted_signer_rejected() {
        let verifier =
            DualSignerVerifier::new(&["alice", "bob"]).expect("valid signers");
        let result = verifier.verify_floor_change(&["alice", "mallory"]);
        assert!(result.is_err());
    }

    #[test]
    fn needs_at_least_two_trusted_signers() {
        assert!(DualSignerVerifier::new(&["alice"]).is_err());
    }
}
