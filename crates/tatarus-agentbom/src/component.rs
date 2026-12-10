//! Agent components described in an AgentBOM.
//!
//! The CycloneDX 1.7 projection lists the repository's agent as the
//! main component, remote MCP servers and A2A endpoints as application
//! components, models as machine-learning models, prompts, memory and
//! retrieval sources as data, and tools, skills and guardrails as
//! libraries. Each tool carries its definition hash and the hash scheme.

use serde::{Deserialize, Serialize};
use tatarus_core::Sha256Digest;

/// What kind of component this is in the CycloneDX projection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ComponentKind {
    /// The main agent.
    Agent,
    /// A remote MCP server or A2A endpoint.
    Application,
    /// A model (machine-learning-model in CycloneDX).
    Model,
    /// A prompt, memory source or retrieval source (data in CycloneDX).
    Data,
    /// A tool, skill or guardrail (library in CycloneDX).
    Library,
}

/// One component in an AgentBOM.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentComponent {
    /// CycloneDX bom-ref.
    bom_ref: String,
    /// What kind of component.
    kind: ComponentKind,
    /// The component's name (e.g. tool name, model name).
    name: String,
    /// The component's version, if any.
    version: Option<String>,
    /// Content digest (rfc8785-jcs-v2 for tools).
    digest: Option<Sha256Digest>,
    /// The hash scheme, e.g. "rfc8785-jcs-v2".
    hash_scheme: Option<String>,
}

impl AgentComponent {
    /// Creates a new component.
    #[must_use]
    pub fn new(bom_ref: String, kind: ComponentKind, name: String) -> Self {
        Self {
            bom_ref,
            kind,
            name,
            version: None,
            digest: None,
            hash_scheme: None,
        }
    }

    /// Sets the version.
    #[must_use]
    pub fn with_version(mut self, version: String) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the content digest.
    #[must_use]
    pub fn with_digest(mut self, digest: Sha256Digest, scheme: String) -> Self {
        self.digest = Some(digest);
        self.hash_scheme = Some(scheme);
        self
    }

    /// The bom-ref identifier.
    #[must_use]
    pub fn bom_ref(&self) -> &str {
        &self.bom_ref
    }

    /// The component kind.
    #[must_use]
    pub fn kind(&self) -> ComponentKind {
        self.kind
    }

    /// The component name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The version, if set.
    #[must_use]
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// The content digest, if set.
    #[must_use]
    pub fn digest(&self) -> Option<&Sha256Digest> {
        self.digest.as_ref()
    }

    /// The hash scheme, if set.
    #[must_use]
    pub fn hash_scheme(&self) -> Option<&str> {
        self.hash_scheme.as_deref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn component_construction() {
        let comp = AgentComponent::new(
            "tool-read-file".to_string(),
            ComponentKind::Library,
            "read_file".to_string(),
        );
        assert_eq!(comp.kind(), ComponentKind::Library);
        assert_eq!(comp.name(), "read_file");
        assert!(comp.digest().is_none());
    }

    #[test]
    fn component_with_digest() {
        let digest = Sha256Digest::from_bytes([42; 32]);
        let comp = AgentComponent::new(
            "tool-exec".to_string(),
            ComponentKind::Library,
            "execute".to_string(),
        )
        .with_digest(digest.clone(), "rfc8785-jcs-v2".to_string());
        assert_eq!(comp.digest(), Some(&digest));
        assert_eq!(comp.hash_scheme(), Some("rfc8785-jcs-v2"));
    }

    #[test]
    fn component_with_version() {
        let comp = AgentComponent::new(
            "model-claude".to_string(),
            ComponentKind::Model,
            "claude-sonnet".to_string(),
        )
        .with_version("4.0".to_string());
        assert_eq!(comp.version(), Some("4.0"));
    }
}
