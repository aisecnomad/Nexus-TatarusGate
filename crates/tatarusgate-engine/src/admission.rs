use tatarusgate_types::identity::AgentIdentity;

/// Verifies that a workload's image digest matches its SPIRE registration.
///
/// At admission (gate 3), the enforcement point checks the workload's
/// image digest against the registered value. A mismatch means the
/// container is not the one SPIRE issued an SVID for — it could be
/// a malicious replacement.
#[derive(Debug, Default)]
pub struct AdmissionController {
    registrations: Vec<(String, String)>,
}

impl AdmissionController {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a SPIFFE ID with its expected image digest.
    pub fn register(&mut self, spiffe_id: &str, expected_digest: &str) {
        self.registrations
            .retain(|(id, _)| id != spiffe_id);
        self.registrations
            .push((spiffe_id.to_string(), expected_digest.to_string()));
    }

    /// Check whether a workload's identity matches its registration.
    ///
    /// # Errors
    ///
    /// Returns an error if:
    /// - The SPIFFE ID is not registered
    /// - The workload has no image digest
    /// - The image digest does not match the registration
    pub fn admit(&self, identity: &AgentIdentity) -> Result<(), AdmissionError> {
        let spiffe_str = identity.spiffe_id.as_str();

        let expected = self
            .registrations
            .iter()
            .find(|(id, _)| id == spiffe_str)
            .map(|(_, digest)| digest);

        let Some(expected_digest) = expected else {
            return Err(AdmissionError::NotRegistered {
                spiffe_id: spiffe_str.to_string(),
            });
        };

        let Some(presented_digest) = &identity.image_digest else {
            return Err(AdmissionError::NoImageDigest {
                spiffe_id: spiffe_str.to_string(),
            });
        };

        if presented_digest != expected_digest {
            return Err(AdmissionError::DigestMismatch {
                spiffe_id: spiffe_str.to_string(),
                expected: expected_digest.clone(),
                presented: presented_digest.clone(),
            });
        }

        Ok(())
    }
}

#[derive(Debug)]
pub enum AdmissionError {
    NotRegistered {
        spiffe_id: String,
    },
    NoImageDigest {
        spiffe_id: String,
    },
    DigestMismatch {
        spiffe_id: String,
        expected: String,
        presented: String,
    },
}

impl std::fmt::Display for AdmissionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotRegistered { spiffe_id } => {
                write!(f, "SPIFFE ID {spiffe_id} is not registered for admission")
            }
            Self::NoImageDigest { spiffe_id } => {
                write!(
                    f,
                    "workload {spiffe_id} presented no image digest at admission"
                )
            }
            Self::DigestMismatch {
                spiffe_id,
                expected,
                presented,
            } => {
                write!(
                    f,
                    "image digest mismatch for {spiffe_id}: expected {expected}, got {presented}"
                )
            }
        }
    }
}

impl std::error::Error for AdmissionError {}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use tatarusgate_types::identity::SpiffeId;

    fn agent(id: &str, digest: Option<&str>) -> AgentIdentity {
        let spiffe = SpiffeId::new(id).expect("valid spiffe id");
        let identity = AgentIdentity::new(spiffe);
        if let Some(d) = digest {
            identity.with_image_digest(d.to_string())
        } else {
            identity
        }
    }

    #[test]
    fn matching_digest_admitted() {
        let mut ctrl = AdmissionController::new();
        ctrl.register("spiffe://trust/agent-a", "sha256:abc123");
        assert!(ctrl
            .admit(&agent("spiffe://trust/agent-a", Some("sha256:abc123")))
            .is_ok());
    }

    #[test]
    fn wrong_digest_rejected() {
        let mut ctrl = AdmissionController::new();
        ctrl.register("spiffe://trust/agent-a", "sha256:abc123");
        let result = ctrl.admit(&agent("spiffe://trust/agent-a", Some("sha256:evil999")));
        assert!(matches!(result, Err(AdmissionError::DigestMismatch { .. })));
    }

    #[test]
    fn missing_digest_rejected() {
        let mut ctrl = AdmissionController::new();
        ctrl.register("spiffe://trust/agent-a", "sha256:abc123");
        let result = ctrl.admit(&agent("spiffe://trust/agent-a", None));
        assert!(matches!(result, Err(AdmissionError::NoImageDigest { .. })));
    }

    #[test]
    fn unregistered_identity_rejected() {
        let ctrl = AdmissionController::new();
        let result = ctrl.admit(&agent("spiffe://trust/unknown", Some("sha256:abc123")));
        assert!(matches!(result, Err(AdmissionError::NotRegistered { .. })));
    }
}
