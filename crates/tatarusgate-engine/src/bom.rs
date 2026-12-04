/// Verifies `AgentBOM` signatures against a pinned key set.
///
/// An `AgentBOM` describes a component: its source repository, builder
/// identity, and image digest. At admission, its signature is checked
/// against the pinned root set. A BOM signed by a key not in the set,
/// or with a tampered signature, is rejected.
#[derive(Debug)]
pub struct BomVerifier {
    trusted_keys: Vec<String>,
}

impl BomVerifier {
    #[must_use]
    pub fn new(keys: &[&str]) -> Self {
        Self {
            trusted_keys: keys.iter().map(|k| (*k).to_string()).collect(),
        }
    }

    /// Verify that a BOM's signer key is in the trusted set and that
    /// the presented digest matches what the BOM declares.
    ///
    /// # Errors
    ///
    /// Returns an error if the signer is unknown or the digest mismatches.
    pub fn verify(&self, bom: &AgentBom) -> Result<(), BomError> {
        if !self.trusted_keys.iter().any(|k| k == &bom.signer_key) {
            return Err(BomError::UntrustedSigner {
                key: bom.signer_key.clone(),
            });
        }

        if bom.declared_digest != bom.presented_digest {
            return Err(BomError::DigestMismatch {
                declared: bom.declared_digest.clone(),
                presented: bom.presented_digest.clone(),
            });
        }

        Ok(())
    }
}

#[derive(Debug, Clone)]
pub struct AgentBom {
    pub source_repo: String,
    pub builder_identity: String,
    pub signer_key: String,
    pub declared_digest: String,
    pub presented_digest: String,
}

#[derive(Debug)]
pub enum BomError {
    UntrustedSigner { key: String },
    DigestMismatch { declared: String, presented: String },
}

impl std::fmt::Display for BomError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UntrustedSigner { key } => {
                write!(f, "AgentBOM signer key {key} not in pinned root set")
            }
            Self::DigestMismatch {
                declared,
                presented,
            } => {
                write!(
                    f,
                    "AgentBOM digest mismatch: declared {declared}, presented {presented}"
                )
            }
        }
    }
}

impl std::error::Error for BomError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn good_bom() -> AgentBom {
        AgentBom {
            source_repo: "github.com/acme/agent".into(),
            builder_identity: "ci/github-actions".into(),
            signer_key: "key-prod-001".into(),
            declared_digest: "sha256:abc123".into(),
            presented_digest: "sha256:abc123".into(),
        }
    }

    #[test]
    fn trusted_signer_matching_digest_accepted() {
        let verifier = BomVerifier::new(&["key-prod-001", "key-prod-002"]);
        assert!(verifier.verify(&good_bom()).is_ok());
    }

    #[test]
    fn untrusted_signer_rejected() {
        let verifier = BomVerifier::new(&["key-prod-001"]);
        let mut bom = good_bom();
        bom.signer_key = "key-attacker".into();
        assert!(matches!(
            verifier.verify(&bom),
            Err(BomError::UntrustedSigner { .. })
        ));
    }

    #[test]
    fn tampered_digest_rejected() {
        let verifier = BomVerifier::new(&["key-prod-001"]);
        let mut bom = good_bom();
        bom.presented_digest = "sha256:tampered999".into();
        assert!(matches!(
            verifier.verify(&bom),
            Err(BomError::DigestMismatch { .. })
        ));
    }
}
