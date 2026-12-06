//! Builder identity: who built the artifact.

use serde::{Deserialize, Serialize};

/// What kind of builder produced the artifact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum BuilderType {
    /// A CI/CD pipeline (GitHub Actions, GitLab CI, etc.)
    CiPipeline,
    /// A human developer's local build.
    LocalDev,
    /// A reproducible build service.
    ReproducibleBuild,
}

/// Identifies a builder.
///
/// The `id` is a URI that names the builder (e.g. a GitHub Actions workflow
/// URL). The `builder_type` classifies it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BuilderId {
    id: String,
    builder_type: BuilderType,
    version: Option<String>,
}

impl BuilderId {
    /// Create a builder identity.
    ///
    /// `id` is a URI or stable name that identifies the builder.
    #[must_use]
    pub fn new(id: String, builder_type: BuilderType) -> Self {
        Self {
            id,
            builder_type,
            version: None,
        }
    }

    /// Set the builder version.
    #[must_use]
    pub fn with_version(mut self, version: String) -> Self {
        self.version = Some(version);
        self
    }

    /// The builder's identifying URI or name.
    #[must_use]
    pub fn id(&self) -> &str {
        &self.id
    }

    /// The builder classification.
    #[must_use]
    pub fn builder_type(&self) -> BuilderType {
        self.builder_type
    }

    /// The builder version, if set.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builder_id_round_trip() {
        let b = BuilderId::new(
            "https://github.com/aisecnomad/Nexus-TatarusGate/.github/workflows/release.yml".into(),
            BuilderType::CiPipeline,
        )
        .with_version("1.0.0".into());

        assert_eq!(b.builder_type(), BuilderType::CiPipeline);
        assert_eq!(b.version(), Some("1.0.0"));

        let json = serde_json::to_string(&b).unwrap();
        let back: BuilderId = serde_json::from_str(&json).unwrap();
        assert_eq!(b, back);
    }
}
