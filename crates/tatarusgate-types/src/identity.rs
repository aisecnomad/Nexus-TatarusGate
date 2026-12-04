use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpiffeId(String);

impl SpiffeId {
    /// Create a validated SPIFFE ID.
    ///
    /// Validation rules (subset of the SPIFFE specification):
    /// - Must start with `spiffe://`
    /// - Trust domain must not be empty
    /// - Trust domain must not contain whitespace or `#`, `?`, `@`
    /// - Path segments (if any) must not be empty (no `//` in path)
    /// - Total length must not exceed 2048 characters
    ///
    /// # Errors
    ///
    /// Returns an error if the ID fails validation.
    pub fn new(id: &str) -> Result<Self, InvalidSpiffeId> {
        if !id.starts_with("spiffe://") {
            return Err(InvalidSpiffeId(id.to_string()));
        }

        if id.len() > 2048 {
            return Err(InvalidSpiffeId(id.to_string()));
        }

        let without_scheme = &id["spiffe://".len()..];
        if without_scheme.is_empty() {
            return Err(InvalidSpiffeId(id.to_string()));
        }

        let (trust_domain, path) = without_scheme
            .find('/')
            .map_or((without_scheme, ""), |idx| {
                (&without_scheme[..idx], &without_scheme[idx..])
            });

        if trust_domain.is_empty() {
            return Err(InvalidSpiffeId(id.to_string()));
        }

        if trust_domain
            .chars()
            .any(|c| c.is_whitespace() || c == '#' || c == '?' || c == '@')
        {
            return Err(InvalidSpiffeId(id.to_string()));
        }

        if !path.is_empty() {
            for segment in path[1..].split('/') {
                if segment.is_empty() {
                    return Err(InvalidSpiffeId(id.to_string()));
                }
            }
        }

        Ok(Self(id.to_string()))
    }

    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    #[must_use]
    pub fn trust_domain(&self) -> &str {
        let without_scheme = &self.0["spiffe://".len()..];
        without_scheme.split('/').next().unwrap_or(without_scheme)
    }

    #[must_use]
    pub fn path(&self) -> &str {
        let without_scheme = &self.0["spiffe://".len()..];
        without_scheme
            .find('/')
            .map_or("", |idx| &without_scheme[idx..])
    }
}

impl std::fmt::Display for SpiffeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone)]
pub struct InvalidSpiffeId(pub String);

impl std::fmt::Display for InvalidSpiffeId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid SPIFFE ID: {}", self.0)
    }
}

impl std::error::Error for InvalidSpiffeId {}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentIdentity {
    pub spiffe_id: SpiffeId,
    pub image_digest: Option<String>,
    pub trust_domain: String,
}

impl AgentIdentity {
    #[must_use]
    pub fn new(spiffe_id: SpiffeId) -> Self {
        let trust_domain = spiffe_id.trust_domain().to_string();
        Self {
            spiffe_id,
            image_digest: None,
            trust_domain,
        }
    }

    #[must_use]
    pub fn with_image_digest(mut self, digest: String) -> Self {
        self.image_digest = Some(digest);
        self
    }
}

/// Enforces one-agent-per-identity at admission.
///
/// Two distinct logical agents in the same workload must each have
/// their own SPIFFE ID. A registration that maps two agents to one
/// SVID is refused.
#[derive(Debug, Default)]
pub struct AgentRegistry {
    registered: Vec<SpiffeId>,
}

impl AgentRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Register an agent identity. Fails if the SPIFFE ID is already
    /// registered to another agent.
    ///
    /// # Errors
    ///
    /// Returns the SPIFFE ID if it is already registered.
    pub fn register(&mut self, id: &SpiffeId) -> Result<(), SpiffeId> {
        if self.registered.iter().any(|r| r == id) {
            return Err(id.clone());
        }
        self.registered.push(id.clone());
        Ok(())
    }

    #[must_use]
    pub fn is_registered(&self, id: &SpiffeId) -> bool {
        self.registered.iter().any(|r| r == id)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn valid_spiffe_id() {
        assert!(SpiffeId::new("spiffe://trust/agent-a").is_ok());
    }

    #[test]
    fn valid_spiffe_id_domain_only() {
        assert!(SpiffeId::new("spiffe://trust.example.com").is_ok());
    }

    #[test]
    fn valid_spiffe_id_deep_path() {
        assert!(SpiffeId::new("spiffe://trust/ns/default/agent/a").is_ok());
    }

    #[test]
    fn rejects_missing_scheme() {
        assert!(SpiffeId::new("http://trust/agent").is_err());
    }

    #[test]
    fn rejects_empty_trust_domain() {
        assert!(SpiffeId::new("spiffe:///agent").is_err());
    }

    #[test]
    fn rejects_empty_path_segment() {
        assert!(SpiffeId::new("spiffe://trust//agent").is_err());
    }

    #[test]
    fn rejects_whitespace_in_domain() {
        assert!(SpiffeId::new("spiffe://trust domain/agent").is_err());
    }

    #[test]
    fn rejects_query_in_domain() {
        assert!(SpiffeId::new("spiffe://trust?q=1/agent").is_err());
    }

    #[test]
    fn rejects_fragment_in_domain() {
        assert!(SpiffeId::new("spiffe://trust#frag/agent").is_err());
    }

    #[test]
    fn rejects_at_in_domain() {
        assert!(SpiffeId::new("spiffe://user@trust/agent").is_err());
    }

    #[test]
    fn rejects_too_long() {
        let long_id = format!("spiffe://trust/{}", "a".repeat(2040));
        assert!(SpiffeId::new(&long_id).is_err());
    }

    #[test]
    fn trust_domain_extraction() {
        let id = SpiffeId::new("spiffe://trust.example.com/agent-a").expect("valid");
        assert_eq!(id.trust_domain(), "trust.example.com");
    }

    #[test]
    fn path_extraction() {
        let id = SpiffeId::new("spiffe://trust/ns/default/agent-a").expect("valid");
        assert_eq!(id.path(), "/ns/default/agent-a");
    }

    #[test]
    fn path_empty_for_domain_only() {
        let id = SpiffeId::new("spiffe://trust").expect("valid");
        assert_eq!(id.path(), "");
    }

    #[test]
    fn agent_registry_one_per_identity() {
        let mut reg = AgentRegistry::new();
        let id = SpiffeId::new("spiffe://trust/agent-a").expect("valid");
        assert!(reg.register(&id).is_ok());
        assert!(reg.register(&id).is_err());
    }

    #[test]
    fn agent_registry_different_ids_allowed() {
        let mut reg = AgentRegistry::new();
        let id_a = SpiffeId::new("spiffe://trust/agent-a").expect("valid");
        let id_b = SpiffeId::new("spiffe://trust/agent-b").expect("valid");
        assert!(reg.register(&id_a).is_ok());
        assert!(reg.register(&id_b).is_ok());
    }
}
