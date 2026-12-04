use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct SpiffeId(String);

impl SpiffeId {
    /// # Errors
    ///
    /// Returns an error if the ID does not start with `spiffe://`.
    pub fn new(id: &str) -> Result<Self, InvalidSpiffeId> {
        if id.starts_with("spiffe://") && id.len() > "spiffe://".len() {
            Ok(Self(id.to_string()))
        } else {
            Err(InvalidSpiffeId(id.to_string()))
        }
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
}
