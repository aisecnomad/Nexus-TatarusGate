//! Artifact subjects: the what of a provenance attestation.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::error::ProvenanceError;

/// A set of digests for an artifact, keyed by algorithm name.
///
/// At least one digest is required. The canonical algorithm is `sha256`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DigestSet(BTreeMap<String, String>);

impl DigestSet {
    /// Create a digest set with a single SHA-256 digest.
    #[must_use]
    pub fn sha256(hex: String) -> Self {
        let mut map = BTreeMap::new();
        map.insert("sha256".to_owned(), hex);
        Self(map)
    }

    /// Create a digest set from an existing map.
    ///
    /// # Errors
    /// Returns an error if the map is empty.
    pub fn from_map(map: BTreeMap<String, String>) -> Result<Self, ProvenanceError> {
        if map.is_empty() {
            return Err(ProvenanceError::NoDigests);
        }
        Ok(Self(map))
    }

    /// The SHA-256 digest, if present.
    #[must_use]
    pub fn sha256_hex(&self) -> Option<&str> {
        self.0.get("sha256").map(String::as_str)
    }

    /// Whether a given algorithm and hex value is in the set.
    #[must_use]
    pub fn contains(&self, algorithm: &str, hex: &str) -> bool {
        self.0
            .get(algorithm)
            .is_some_and(|v| v == hex)
    }

    /// The number of algorithms in the set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Iterate over (algorithm, hex) pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }
}

/// A subject of a provenance attestation: a named artifact with its digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArtifactSubject {
    /// The artifact name or URI.
    pub name: String,
    /// The digests.
    pub digest: DigestSet,
}

impl ArtifactSubject {
    /// Create a subject with a name and SHA-256 digest.
    #[must_use]
    pub fn new_sha256(name: String, sha256_hex: String) -> Self {
        Self {
            name,
            digest: DigestSet::sha256(sha256_hex),
        }
    }

    /// Whether this subject's digest set matches a given algorithm and hex.
    #[must_use]
    pub fn matches_digest(&self, algorithm: &str, hex: &str) -> bool {
        self.digest.contains(algorithm, hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn digest_set_sha256_round_trip() {
        let ds = DigestSet::sha256("abcd1234".into());
        assert_eq!(ds.sha256_hex(), Some("abcd1234"));
        assert!(ds.contains("sha256", "abcd1234"));
        assert!(!ds.contains("sha256", "wrong"));
        assert!(!ds.contains("sha512", "abcd1234"));
    }

    #[test]
    fn digest_set_rejects_empty() {
        assert!(DigestSet::from_map(BTreeMap::new()).is_err());
    }

    #[test]
    fn subject_matches_digest() {
        let subj = ArtifactSubject::new_sha256(
            "tatarusctl-linux-amd64".into(),
            "deadbeef".into(),
        );
        assert!(subj.matches_digest("sha256", "deadbeef"));
        assert!(!subj.matches_digest("sha256", "cafebabe"));
    }

    #[test]
    fn digest_set_serde_round_trip() {
        let ds = DigestSet::sha256("abcd".into());
        let json = serde_json::to_string(&ds).unwrap();
        let back: DigestSet = serde_json::from_str(&json).unwrap();
        assert_eq!(ds, back);
    }
}
