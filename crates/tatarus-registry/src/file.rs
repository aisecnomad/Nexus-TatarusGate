//! The Registry file as it is signed.

use serde::{Deserialize, Serialize};
use tatarus_canon::{EncodeError, canonical_bytes_of};
use tatarus_core::{TrustDomain, UnixMillis};

use crate::agent::{AgentEntry, EdgeEntry};
use crate::approval::{ApproverEntry, GroupEntry, RotaEntry};
use crate::backend::{BackendEntry, RouteEntry};
use crate::remote::RemoteSaasMcpEntry;

/// The value of the `schema` member of a Registry file.
pub const SCHEMA: &str = "tatarusgate/registry/v1";

/// A Registry file before any rule has been applied to it.
///
/// Tooling builds one and signs it with [`sign_registry`](crate::sign_registry), and
/// [`Registry::load`](crate::Registry::load) reads one back from a signed envelope. Nothing
/// may act on a value of this type: [`Registry`](crate::Registry) is the verified,
/// validated and indexed form, and `load` is the only way to get one.
///
/// What is signed is the RFC 8785 canonical JSON of this type, and the loader refuses a
/// file that does not read back to the bytes that were signed. A file therefore says
/// each thing one way: an absent member is absent, never `null`, and a JWK carries
/// exactly `crv`, `kty`, `x` and (for P-256) `y`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryFile {
    /// Always [`SCHEMA`].
    pub schema: String,
    /// The version of the file. It only rises: the version guard refuses a lower one.
    pub version: u64,
    /// The trust domain every SPIFFE ID of the file is in. It must be the trust domain of
    /// the roots that verify the file.
    pub trust_domain: TrustDomain,
    /// When the file was generated. Informational: nothing decides on it.
    pub generated_at: UnixMillis,
    /// Trusted task-grant workflows. Absent means no workflow is trusted.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub workflows: Vec<crate::WorkflowEntry>,
    /// The agents.
    pub agents: Vec<AgentEntry>,
    /// The edges.
    pub edges: Vec<EdgeEntry>,
    /// The backends and their tools.
    pub backends: Vec<BackendEntry>,
    /// Third-party-hosted MCP servers admitted on the `remote_saas_mcp` track (`RMP-051`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub remote_saas_mcp: Vec<RemoteSaasMcpEntry>,
    /// The routes.
    pub routes: Vec<RouteEntry>,
    /// The approvers and their authenticators.
    pub approvers: Vec<ApproverEntry>,
    /// The approver groups.
    pub groups: Vec<GroupEntry>,
    /// The rotas.
    pub rotas: Vec<RotaEntry>,
}

impl RegistryFile {
    /// An empty file with the schema filled in.
    #[must_use]
    pub fn new(version: u64, trust_domain: TrustDomain, generated_at: UnixMillis) -> Self {
        Self {
            schema: SCHEMA.to_owned(),
            version,
            trust_domain,
            generated_at,
            workflows: Vec::new(),
            agents: Vec::new(),
            edges: Vec::new(),
            backends: Vec::new(),
            remote_saas_mcp: Vec::new(),
            routes: Vec::new(),
            approvers: Vec::new(),
            groups: Vec::new(),
            rotas: Vec::new(),
        }
    }

    /// Adds an agent.
    #[must_use]
    pub fn with_agent(mut self, agent: AgentEntry) -> Self {
        self.agents.push(agent);
        self
    }

    /// Adds an edge.
    #[must_use]
    pub fn with_edge(mut self, edge: EdgeEntry) -> Self {
        self.edges.push(edge);
        self
    }

    /// Adds a backend.
    #[must_use]
    pub fn with_backend(mut self, backend: BackendEntry) -> Self {
        self.backends.push(backend);
        self
    }

    /// Adds a third-party-hosted MCP server on the `remote_saas_mcp` track (`RMP-051`).
    #[must_use]
    pub fn with_remote_saas_mcp(mut self, remote: RemoteSaasMcpEntry) -> Self {
        self.remote_saas_mcp.push(remote);
        self
    }

    /// Adds a route.
    #[must_use]
    pub fn with_route(mut self, route: RouteEntry) -> Self {
        self.routes.push(route);
        self
    }

    /// Adds an approver.
    #[must_use]
    pub fn with_approver(mut self, approver: ApproverEntry) -> Self {
        self.approvers.push(approver);
        self
    }

    /// Adds a group.
    #[must_use]
    pub fn with_group(mut self, group: GroupEntry) -> Self {
        self.groups.push(group);
        self
    }

    /// Adds a rota.
    #[must_use]
    pub fn with_rota(mut self, rota: RotaEntry) -> Self {
        self.rotas.push(rota);
        self
    }

    /// The RFC 8785 canonical bytes of the file: the payload that is signed.
    ///
    /// # Errors
    /// Returns [`EncodeError`] when a number cannot be written exactly, such as a version
    /// or a limit above 2^53 - 1.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        canonical_bytes_of(self)
    }
}
