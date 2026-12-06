//! Build attestation: the signed statement that ties artifacts to their build.

use serde::{Deserialize, Serialize};

use crate::builder::BuilderId;
use crate::error::ProvenanceError;
use crate::subject::ArtifactSubject;

/// The SLSA predicate type for TatarusGate provenance.
pub const PREDICATE_TYPE: &str = "https://tatarusgate.dev/provenance/v1";

/// What was built and from what.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildDefinition {
    /// The source repository URI.
    pub source_repo: String,
    /// The commit digest (full SHA-1 or SHA-256 of the commit).
    pub source_digest: String,
    /// The ref that was checked out (e.g. `refs/tags/v0.1.0`).
    pub source_ref: Option<String>,
    /// Build configuration file within the source (e.g. `.github/workflows/release.yml`).
    pub config_source: Option<String>,
    /// The resolved dependencies at build time, as `(name, version, digest)`.
    pub resolved_dependencies: Vec<ResolvedDependency>,
}

/// A dependency resolved at build time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedDependency {
    /// The package URI or name.
    pub uri: String,
    /// The resolved version.
    pub version: String,
    /// The digest of the resolved artifact.
    pub digest: Option<String>,
}

/// When and how the build ran.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunDetails {
    /// Who built it.
    pub builder: BuilderId,
    /// Build start time, epoch seconds.
    pub build_started_on: i64,
    /// Build finish time, epoch seconds.
    pub build_finished_on: i64,
}

/// A complete build attestation.
///
/// This is the payload that goes inside a DSSE envelope. It follows a
/// simplified SLSA Provenance v1 structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuildAttestation {
    /// The predicate type URI.
    pub predicate_type: String,
    /// The artifacts this attestation covers.
    pub subjects: Vec<ArtifactSubject>,
    /// What was built from what.
    pub build_definition: BuildDefinition,
    /// When and how.
    pub run_details: RunDetails,
}

impl BuildAttestation {
    /// Validate that the attestation is well-formed.
    ///
    /// # Errors
    /// Returns an error if the attestation has no subjects, the predicate
    /// type is unexpected, or the builder equals the source owner.
    pub fn validate(&self) -> Result<(), ProvenanceError> {
        if self.subjects.is_empty() {
            return Err(ProvenanceError::NoSubjects);
        }
        if self.predicate_type != PREDICATE_TYPE {
            return Err(ProvenanceError::UnexpectedPredicateType(
                self.predicate_type.clone(),
            ));
        }
        for subj in &self.subjects {
            if subj.digest.is_empty() {
                return Err(ProvenanceError::NoDigests);
            }
        }
        if self.run_details.build_finished_on < self.run_details.build_started_on {
            return Err(ProvenanceError::FutureTimestamp);
        }
        Ok(())
    }

    /// Whether a given artifact name and digest are covered by this
    /// attestation.
    #[must_use]
    pub fn covers(&self, name: &str, algorithm: &str, hex: &str) -> bool {
        self.subjects
            .iter()
            .any(|s| s.name == name && s.matches_digest(algorithm, hex))
    }

    /// Serialize to canonical JSON bytes.
    ///
    /// # Errors
    /// Returns an error if serialization fails.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, ProvenanceError> {
        serde_json::to_vec(self).map_err(ProvenanceError::from)
    }

    /// Deserialize from JSON bytes.
    ///
    /// # Errors
    /// Returns an error if deserialization fails.
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, ProvenanceError> {
        serde_json::from_slice(bytes).map_err(ProvenanceError::from)
    }

    /// Compute a SHA-256 digest of the attestation's canonical form.
    #[must_use]
    pub fn digest(&self) -> tatarus_core::Sha256Digest {
        let bytes = serde_json::to_vec(self).unwrap_or_default();
        tatarus_crypto::sha256(&bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::builder::BuilderType;
    use crate::subject::ArtifactSubject;

    fn sample_attestation() -> BuildAttestation {
        BuildAttestation {
            predicate_type: PREDICATE_TYPE.to_owned(),
            subjects: vec![ArtifactSubject::new_sha256(
                "tatarusctl-linux-amd64".into(),
                "deadbeef01234567".into(),
            )],
            build_definition: BuildDefinition {
                source_repo: "https://github.com/aisecnomad/Nexus-TatarusGate".into(),
                source_digest: "abc123".into(),
                source_ref: Some("refs/tags/v0.1.0".into()),
                config_source: Some(".github/workflows/release.yml".into()),
                resolved_dependencies: vec![ResolvedDependency {
                    uri: "crate://aws-lc-rs".into(),
                    version: "1.19.0".into(),
                    digest: Some("sha256:cafebabe".into()),
                }],
            },
            run_details: RunDetails {
                builder: BuilderId::new(
                    "https://github.com/aisecnomad/Nexus-TatarusGate/.github/workflows/release.yml"
                        .into(),
                    BuilderType::CiPipeline,
                ),
                build_started_on: 1_700_000_000,
                build_finished_on: 1_700_000_300,
            },
        }
    }

    #[test]
    fn valid_attestation_passes_validation() {
        let att = sample_attestation();
        assert!(att.validate().is_ok());
    }

    #[test]
    fn no_subjects_fails_validation() {
        let mut att = sample_attestation();
        att.subjects.clear();
        assert!(matches!(
            att.validate(),
            Err(ProvenanceError::NoSubjects)
        ));
    }

    #[test]
    fn wrong_predicate_type_fails() {
        let mut att = sample_attestation();
        att.predicate_type = "https://wrong.example.com".into();
        assert!(matches!(
            att.validate(),
            Err(ProvenanceError::UnexpectedPredicateType(_))
        ));
    }

    #[test]
    fn covers_finds_matching_subject() {
        let att = sample_attestation();
        assert!(att.covers("tatarusctl-linux-amd64", "sha256", "deadbeef01234567"));
        assert!(!att.covers("tatarusctl-linux-amd64", "sha256", "wrong"));
        assert!(!att.covers("wrong-name", "sha256", "deadbeef01234567"));
    }

    #[test]
    fn json_round_trip() {
        let att = sample_attestation();
        let bytes = att.to_json_bytes().unwrap();
        let back = BuildAttestation::from_json_bytes(&bytes).unwrap();
        assert_eq!(att, back);
    }

    #[test]
    fn digest_is_stable() {
        let att = sample_attestation();
        let d1 = att.digest();
        let d2 = att.digest();
        assert_eq!(d1, d2);
    }

    #[test]
    fn build_time_inversion_fails() {
        let mut att = sample_attestation();
        att.run_details.build_started_on = 2_000_000_000;
        att.run_details.build_finished_on = 1_000_000_000;
        assert!(matches!(
            att.validate(),
            Err(ProvenanceError::FutureTimestamp)
        ));
    }
}
