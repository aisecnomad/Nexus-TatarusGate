//! Logical agent declaration for shared runtimes.
//!
//! When multiple tenants share a runtime (e.g. a LangChain server
//! handling requests for different users), each logical agent declares
//! its identity to the gateway so that policy, taint and receipts are
//! scoped to the correct principal.

use serde::{Deserialize, Serialize};
use tatarus_core::SpiffeId;

/// A logical agent within a shared runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogicalAgent {
    /// The logical agent's workload identity.
    identity: SpiffeId,
    /// A human-readable name for logging and receipts.
    display_name: String,
}

impl LogicalAgent {
    /// Creates a new logical agent.
    #[must_use]
    pub fn new(identity: SpiffeId, display_name: String) -> Self {
        Self {
            identity,
            display_name,
        }
    }

    /// The agent's workload identity.
    #[must_use]
    pub fn identity(&self) -> &SpiffeId {
        &self.identity
    }

    /// The agent's display name.
    #[must_use]
    pub fn display_name(&self) -> &str {
        &self.display_name
    }
}

/// A declaration that registers a logical agent with the gateway.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentDeclaration {
    /// The logical agent being declared.
    agent: LogicalAgent,
    /// The parent runtime's identity.
    runtime_identity: SpiffeId,
    /// Whether this agent is acting on behalf of a user (vs. a
    /// scheduled/autonomous task).
    on_behalf_of_user: bool,
}

impl AgentDeclaration {
    /// Creates a new declaration.
    #[must_use]
    pub fn new(agent: LogicalAgent, runtime_identity: SpiffeId, on_behalf_of_user: bool) -> Self {
        Self {
            agent,
            runtime_identity,
            on_behalf_of_user,
        }
    }

    /// The declared agent.
    #[must_use]
    pub fn agent(&self) -> &LogicalAgent {
        &self.agent
    }

    /// The parent runtime.
    #[must_use]
    pub fn runtime_identity(&self) -> &SpiffeId {
        &self.runtime_identity
    }

    /// Whether the agent acts on behalf of a user.
    #[must_use]
    pub fn on_behalf_of_user(&self) -> bool {
        self.on_behalf_of_user
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn agent_id() -> SpiffeId {
        SpiffeId::parse("spiffe://prod.example/ns/agents/sa/assistant").expect("valid")
    }

    fn runtime_id() -> SpiffeId {
        SpiffeId::parse("spiffe://prod.example/ns/runtime/sa/langchain").expect("valid")
    }

    #[test]
    fn logical_agent_construction() {
        let agent = LogicalAgent::new(agent_id(), "Research Assistant".to_string());
        assert_eq!(agent.display_name(), "Research Assistant");
    }

    #[test]
    fn declaration_captures_runtime() {
        let agent = LogicalAgent::new(agent_id(), "Agent".to_string());
        let decl = AgentDeclaration::new(agent, runtime_id(), true);
        assert!(decl.on_behalf_of_user());
        assert_eq!(
            decl.runtime_identity().as_str(),
            "spiffe://prod.example/ns/runtime/sa/langchain",
        );
    }

    #[test]
    fn autonomous_agent_declaration() {
        let agent = LogicalAgent::new(agent_id(), "Nightly Scanner".to_string());
        let decl = AgentDeclaration::new(agent, runtime_id(), false);
        assert!(!decl.on_behalf_of_user());
    }
}
