//! Minimal signed entry file standing in for the Registry during Phase 1 (`RMP-028`, `RMP-043`, `RMP-045`).
//!
//! Enforces:
//! - DSSE signature verification against [`TrustRoots`] (`Role::RegistryReviewer`), refusing any
//!   byte alteration (`RMP-043`).
//! - **One agent per identity (`RMP-028`, `RMP-045` registration-spoofing):** No two agents (nor an
//!   agent and a backend/edge workload) may share a [`SpiffeId`] or [`ResourceUri`].
//! - Fail-closed defaults matching [`tatarus_registry`]: omitted `state_isolation` defaults to
//!   [`StateIsolation::SharedMutable`], and omitted `agentic` on a backend defaults to `true`
//!   (spends a hop).
//! - A backend's [`destructive_scopes`](MinimalBackendEntry::destructive_scopes) are the scopes
//!   that only a token carrying an approval may hold (rule 11, `DEL-069`). Each must be one the
//!   backend accepts. A backend marked [`external_sink`](MinimalBackendEntry::external_sink)
//!   sends data out, and with no taint record to read the service treats every tree as fully
//!   tainted toward it, so only a token carrying an approval reaches it (rule 11, `DEL-068`).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Namespace, ResourceUri, ScopeName, Sha256Digest, SpiffeId, ToolName, TrustDomain,
    UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{Signer, sha256};
use tatarus_registry::{CumulativeLimit, StateIsolation};
use tatarus_token::ToolLimit;
use tatarus_trust::{
    PayloadError, Role, StatementError, TrustRoots, payload_type, sign_statement, verify_and_parse,
};

/// Schema identifier for the Phase 1 minimal signed entry file (`RMP-043`).
///
/// `v2` is `v1` with one more member: an agent's
/// [`supported_scopes`](MinimalAgentEntry::supported_scopes), which a grant toward the agent
/// is held to. A `v1` file is refused ([`CatalogError::InvalidHeader`]): where it grants a
/// scope toward an agent, the agent declared none, and a reader that does not know the
/// member cannot read a file that carries it. Sign the file again as `v2`, with the scopes
/// each called agent accepts.
///
/// A backend's [`cumulative_limits`](MinimalBackendEntry::cumulative_limits) and
/// [`high_impact_tools`](MinimalBackendEntry::high_impact_tools) are `v2` members that may be
/// left out. A `v2` file without them means what it meant before they existed: no tool of
/// the backend is under a limit or marked high-impact. A reader from before they existed
/// refuses a file that carries them (every entry type denies unknown members), which fails
/// closed: such a reader could not keep the limits the file sets.
pub const MINIMAL_ENTRY_SCHEMA: &str = "tatarusgate/minimal-entry-catalog/v2";

/// The most bytes in the argument name of a cumulative limit: the Registry's bound on a
/// name (`MAX_NAME_BYTES` in `tatarus-registry`).
pub const MAX_LIMIT_ARGUMENT_BYTES: usize = 256;

/// The fewest registry reviewers whose signatures an entry file needs.
///
/// The file carries each agent's grants and its state isolation, and two reviewers sign those
/// together (Architecture specification, "Roots and state isolation"; `DEL-084`). A caller may
/// ask for more and cannot ask for fewer.
pub const MIN_ENTRY_REVIEWERS: usize = 2;

/// Agent entry in the Phase 1 minimal signed entry file (`RMP-028`, `RMP-031`, `RMP-043`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinimalAgentEntry {
    /// Logical entry name.
    pub name: BackendName,
    /// Tenant namespace owning the agent.
    pub namespace: Namespace,
    /// Unique workload SPIFFE ID (`RMP-028`: one identity belongs to one agent).
    pub spiffe_id: SpiffeId,
    /// Canonical audience URI when this agent is called via A2A (`None` for leaf/root-only initiators).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_uri: Option<ResourceUri>,
    /// Container image digest pinned at SPIRE admission (`sha256`).
    pub image_digest: Sha256Digest,
    /// Declared state isolation (`None` reads as [`StateIsolation::SharedMutable`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_isolation: Option<StateIsolation>,
    /// Maximum hop budget a root started for this agent may request (`<= HOPS_CEILING`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_hops: Option<u8>,
    /// Scopes this agent defines and accepts when another agent calls it. A grant toward this
    /// agent may name only these, as a grant toward a backend may name only the backend's
    /// `supported_scopes`. An agent that is never called declares none.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub supported_scopes: BTreeSet<ScopeName>,
    /// Approved outbound `(target_backend -> allowed_scopes)` grants.
    pub allowed_targets: BTreeMap<BackendName, BTreeSet<ScopeName>>,
}

impl MinimalAgentEntry {
    /// Effective state isolation, defaulting unknown/unrecorded to [`StateIsolation::SharedMutable`].
    #[must_use]
    pub fn effective_isolation(&self) -> StateIsolation {
        StateIsolation::from_recorded(self.state_isolation)
    }
}

/// Backend or downstream agentic service entry in the Phase 1 minimal signed entry file (`RMP-031`, `RMP-043`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinimalBackendEntry {
    /// Logical backend name.
    pub name: BackendName,
    /// Tenant namespace owning the backend.
    pub namespace: Namespace,
    /// Unique workload SPIFFE ID of the backend.
    pub spiffe_id: SpiffeId,
    /// Canonical `https://...` audience URI (`aud` claim & RFC 8707 `resource`).
    pub resource_uri: ResourceUri,
    /// Whether calling this backend delegates to an agentic system (`None` defaults to `true`, so
    /// calling it spends `1` hop; `Some(false)` is a deterministic tool server and spends `0` hops).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agentic: Option<bool>,
    /// Scopes this backend defines and accepts.
    pub supported_scopes: BTreeSet<ScopeName>,
    /// The scopes of this backend that cover a destructive tool, as the reviewers mark them.
    /// Only a token that carries a redeemed approval may hold one (rule 11, `DEL-069`).
    /// Each must be in `supported_scopes`.
    ///
    /// This is a declaration, not a reading of each tool's effect as the Registry records it
    /// (`tatarus_registry::ToolEntry::effect`, where an unrecorded effect is destructive): the
    /// entry file carries no tools. A file that declares none marks nothing destructive. A `v2`
    /// file that omits the member reads as before, and its canonical bytes do not change; a
    /// reader from before the member refuses a file that carries it.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub destructive_scopes: BTreeSet<ScopeName>,
    /// The tools of this backend that are under a cumulative limit, by name (`RMP-037`;
    /// Architecture specification, "High-impact actions", "Limits are cumulative").
    ///
    /// The Token Service keeps a running total of the limit's argument for the user and for
    /// the agent of each call, over the limit's window, and refuses a mint that would take
    /// either total over the ceiling. A tool under a limit is high-impact: an exchange toward
    /// it names its operation and carries the canonical bytes of its request, and the amount
    /// is read from those bytes and from nothing else.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub cumulative_limits: BTreeMap<ToolName, CumulativeLimit>,
    /// The tools of this backend that are high-impact without a cumulative limit.
    ///
    /// An exchange toward one of them names its operation, so that its token is held to the
    /// dispatch intent on record for the call, and an exchange toward this backend that names
    /// no tool is refused: a token for every tool would reach these under no intent.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub high_impact_tools: BTreeSet<ToolName>,
    /// Exact internal read-only tools and their sole scope. An operation
    /// signed as low impact can use a forwarded actor without fresh proof
    /// only for one of these pairs. Absence enables no such exchanges.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub read_only_tools: BTreeMap<ToolName, ScopeName>,
    /// Whether the backend sends data out of the deployment (the Registry's `external_sink`
    /// action class), as the reviewers mark it. Rule 11 (`DEL-068`) admits a mint toward a sink
    /// for a tree that holds untrusted content and sensitive data only with an approval, and a
    /// taint record the service cannot read counts as fully tainted. The service reads no taint
    /// record, so a token toward a marked backend is minted or renewed only with an approval.
    ///
    /// A declaration, as `destructive_scopes` is. A file that marks none refuses nothing, and a
    /// file that omits the member has the canonical bytes it had before the member existed.
    #[serde(default, skip_serializing_if = "is_false")]
    pub external_sink: bool,
}

fn is_false(value: &bool) -> bool {
    !*value
}

impl MinimalBackendEntry {
    /// Whether calling this backend spends a delegation hop (`true` unless explicitly recorded `false`).
    #[must_use]
    pub fn is_agentic(&self) -> bool {
        self.agentic.unwrap_or(true)
    }

    /// The cumulative limit on `tool`, where the entry sets one (`RMP-037`).
    #[must_use]
    pub fn cumulative_limit(&self, tool: &ToolName) -> Option<&CumulativeLimit> {
        self.cumulative_limits.get(tool)
    }

    /// Whether a call of `tool` is high-impact by this entry: marked so, or under a cumulative
    /// limit.
    #[must_use]
    pub fn is_high_impact(&self, tool: &ToolName) -> bool {
        self.high_impact_tools.contains(tool) || self.cumulative_limits.contains_key(tool)
    }

    /// Whether any tool of this backend is high-impact by this entry.
    #[must_use]
    pub fn has_high_impact_tools(&self) -> bool {
        !self.high_impact_tools.is_empty() || !self.cumulative_limits.is_empty()
    }

    /// The limit on `tool` as the mint keeps it, where the entry sets one.
    #[must_use]
    pub fn tool_limit<'a>(&'a self, tool: &'a ToolName) -> Option<ToolLimit<'a>> {
        self.cumulative_limits.get(tool).map(|limit| ToolLimit {
            namespace: &self.namespace,
            backend: &self.name,
            tool,
            argument: &limit.argument,
            ceiling: limit.max_minor_units,
            window: Duration::from_secs(limit.window_secs),
        })
    }
}

/// Checks that the Token Service can keep `limit` on `tool` of `backend`: an argument name
/// that is printable ASCII of one to [`MAX_LIMIT_ARGUMENT_BYTES`] bytes, as the Registry
/// requires of a name, a window of some length, and a limit name that fits
/// [`tatarus_token::MAX_LIMIT_ID_LEN`].
///
/// The checks are made once, when the file is loaded, so that no exchange meets a limit it
/// cannot keep: a limit that fails here fails the file.
fn check_cumulative_limit(
    backend: &MinimalBackendEntry,
    tool: &ToolName,
    limit: &CumulativeLimit,
) -> Result<(), CatalogError> {
    let argument = limit.argument.as_str();
    let acceptable_argument = !argument.is_empty()
        && argument.len() <= MAX_LIMIT_ARGUMENT_BYTES
        && argument.bytes().all(|byte| byte.is_ascii_graphic());
    let keepable = backend
        .tool_limit(tool)
        .is_some_and(|tool_limit| tool_limit.limits().is_ok());
    if acceptable_argument && keepable {
        Ok(())
    } else {
        Err(CatalogError::InvalidCumulativeLimit {
            backend: backend.name.clone(),
            tool: tool.clone(),
        })
    }
}

/// Wire document carried inside a DSSE envelope of type [`payload_type::REGISTRY`] (`RMP-043`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MinimalEntryCatalogDoc {
    /// Always [`MINIMAL_ENTRY_SCHEMA`].
    pub schema: String,
    /// Monotonic catalog version (`>= 1`).
    pub version: u64,
    /// Deployment trust domain.
    pub trust_domain: TrustDomain,
    /// Workload SPIFFE IDs permitted to initiate root user/scheduled exchanges at the edge.
    pub edge_initiators: BTreeSet<SpiffeId>,
    /// Gateway identities allowed to present child tokens on egress (ADR 0006).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub forwarding_gateways: BTreeSet<SpiffeId>,
    /// An optional signed set of routes for federated roots. With any
    /// route present the service refuses the ordinary root endpoint. The field
    /// is omitted on older catalogs, whose bytes and behaviour are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub federation: Vec<crate::oidc::Binding>,
    /// Registered agent workloads.
    pub agents: Vec<MinimalAgentEntry>,
    /// Registered tool and A2A backends.
    pub backends: Vec<MinimalBackendEntry>,
}

/// Why a minimal signed entry file failed admission or signature verification.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogError {
    /// Unknown `schema` or `version == 0`.
    #[error("minimal entry catalog has invalid schema or zero version")]
    InvalidHeader,
    /// Catalog `trust_domain` disagrees with `TrustRoots`, or an entry's `SpiffeId` lies outside it.
    #[error("entry `{0}` lies outside the pinned trust domain")]
    TrustDomainMismatch(String),
    /// `RMP-028` / `RMP-045` (registration-spoofing): Two entries claim the same workload [`SpiffeId`].
    #[error("duplicate workload identity `{0}` violates one-agent-per-identity admission")]
    DuplicateWorkloadIdentity(SpiffeId),
    /// Duplicate logical entry [`BackendName`].
    #[error("duplicate entry name `{0}`")]
    DuplicateEntryName(BackendName),
    /// Duplicate canonical [`ResourceUri`] audience.
    #[error("duplicate resource URI `{0}`")]
    DuplicateResourceUri(ResourceUri),
    /// An entry declares a namespace other than the one its workload identity is in. Tenant
    /// revocation (`REV-020`, `REV-021`) acts on the declared namespace, so the two must agree.
    #[error("entry `{0}` declares a namespace its workload identity is not in")]
    NamespaceMismatch(BackendName),
    /// An agent grant names a target that is not registered, an agent that cannot be called, or
    /// a scope the target does not accept.
    #[error("agent `{agent}` grant to `{backend}` references unknown backend or unsupported scope")]
    InvalidGrantTarget {
        /// Agent entry name.
        agent: BackendName,
        /// Referenced target backend.
        backend: BackendName,
    },
    /// A backend entry puts a tool under a cumulative limit the Token Service cannot keep: an
    /// argument name that is empty, longer than [`MAX_LIMIT_ARGUMENT_BYTES`] or not printable
    /// ASCII, a window of no length, or a limit whose name is too long (`RMP-037`).
    #[error("backend `{backend}` puts tool `{tool}` under a cumulative limit that cannot be kept")]
    InvalidCumulativeLimit {
        /// Backend entry name.
        backend: BackendName,
        /// The tool under the limit.
        tool: ToolName,
    },
    /// A backend marks a scope destructive that it does not accept. The mark would hold nothing,
    /// and a reviewer who wrote it meant a scope that is minted.
    #[error("backend `{backend}` marks scope `{scope}` destructive but does not accept it")]
    DestructiveScopeNotSupported {
        /// Backend entry name.
        backend: BackendName,
        /// The scope marked destructive.
        scope: ScopeName,
    },
    /// A declared internal read names an unsupported scope or conflicts with
    /// a high-impact, destructive, agentic or external-sink declaration.
    #[error("invalid internal read declaration for backend `{0}`")]
    InvalidInternalRead(BackendName),
    /// A federated route has a missing or ambiguous binding, or invalid pins.
    #[error("invalid federation binding in signed entry catalog")]
    InvalidFederation,
    /// DSSE envelope is malformed, tampered, or lacks required `Role::RegistryReviewer` signatures (`RMP-043`).
    #[error("signed entry file verification failed: {0}")]
    SignatureVerification(#[from] StatementError),
    /// Envelope JSON is malformed or not canonical RFC 8785 JSON.
    #[error("entry file envelope is not canonical JSON: {0}")]
    InvalidEnvelope(#[from] PayloadError),
    /// Canonical JSON encoding failed.
    #[error("canonical encoding failed: {0}")]
    CanonicalEncoding(String),
}

/// Verified, immutable in-memory Phase 1 entry catalog (`RMP-028`, `RMP-043`).
///
/// Private fields guarantee a [`SignedEntryCatalog`] can only be constructed by verifying a signed
/// DSSE file against [`TrustRoots`] and passing all uniqueness and grant checks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedEntryCatalog {
    version: u64,
    trust_domain: TrustDomain,
    digest: Sha256Digest,
    reviewers: usize,
    pub(crate) federation: Vec<crate::oidc::Binding>,
    edge_initiators: BTreeSet<SpiffeId>,
    forwarding_gateways: BTreeSet<SpiffeId>,
    agents_by_spiffe: BTreeMap<SpiffeId, MinimalAgentEntry>,
    agents_by_name: BTreeMap<BackendName, MinimalAgentEntry>,
    backends_by_name: BTreeMap<BackendName, MinimalBackendEntry>,
    backends_by_uri: BTreeMap<ResourceUri, MinimalBackendEntry>,
}

/// Checks that every grant of `agent` names a registered target and only scopes that target
/// accepts: a backend's `supported_scopes`, or those of an agent that can be called.
///
/// The scopes granted toward a target set the ceiling of every tree that reaches it, so a scope
/// the target never defined must not get in through a grant.
fn check_grants(
    agent: &MinimalAgentEntry,
    backends_by_name: &BTreeMap<BackendName, MinimalBackendEntry>,
    agents_by_name: &BTreeMap<BackendName, MinimalAgentEntry>,
) -> Result<(), CatalogError> {
    for (target, scopes) in &agent.allowed_targets {
        // A candidate is not in the catalog yet, and may still grant toward itself.
        let callee = agents_by_name
            .get(target)
            .or_else(|| (*target == agent.name).then_some(agent));
        let accepted = match (backends_by_name.get(target), callee) {
            (Some(backend), _) => Some(&backend.supported_scopes),
            // An agent with no audience cannot be called.
            (None, Some(callee)) => callee
                .resource_uri
                .is_some()
                .then_some(&callee.supported_scopes),
            (None, None) => None,
        };
        if !accepted.is_some_and(|accepted| scopes.is_subset(accepted)) {
            return Err(CatalogError::InvalidGrantTarget {
                agent: agent.name.clone(),
                backend: target.clone(),
            });
        }
    }
    Ok(())
}

impl SignedEntryCatalog {
    /// Verifies and loads a signed entry catalog from raw DSSE envelope bytes (`RMP-043`).
    ///
    /// Requires the signatures of `min_reviewers` distinct `Role::RegistryReviewer` signers, and
    /// of [`MIN_ENTRY_REVIEWERS`] where `min_reviewers` is lower. Any byte alteration in the
    /// envelope or payload is refused.
    ///
    /// # Errors
    /// Returns [`CatalogError`] on tampered bytes, bad signatures, trust-domain mismatch,
    /// duplicate `SpiffeId` (`RMP-028`), duplicate `ResourceUri`, or invalid grants.
    pub fn load_from_bytes(
        envelope_bytes: &[u8],
        roots: &TrustRoots,
        min_reviewers: usize,
        as_of: UnixMillis,
    ) -> Result<Self, CatalogError> {
        let envelope: Envelope =
            tatarus_canon::parse_as(envelope_bytes, &tatarus_canon::Limits::DEFAULT)
                .map_err(|e| CatalogError::CanonicalEncoding(e.to_string()))?;
        let reencoded = canonical_bytes_of(&envelope)
            .map_err(|e| CatalogError::CanonicalEncoding(e.to_string()))?;
        if reencoded != envelope_bytes {
            return Err(CatalogError::CanonicalEncoding(
                "entry file envelope is not RFC 8785 canonical JSON".to_owned(),
            ));
        }
        Self::load_envelope(&envelope, roots, min_reviewers, as_of)
    }

    /// Verifies and loads a [`SignedEntryCatalog`] from a parsed DSSE [`Envelope`].
    ///
    /// # Errors
    /// Returns [`CatalogError`] if signature verification or structural validation fails.
    pub fn load_envelope(
        envelope: &Envelope,
        roots: &TrustRoots,
        min_reviewers: usize,
        as_of: UnixMillis,
    ) -> Result<Self, CatalogError> {
        // The floor is not the caller's to lower: a deployment that passed one, or none, would
        // otherwise load a file a single person wrote.
        let required = min_reviewers.max(MIN_ENTRY_REVIEWERS);
        let (doc, verified) = verify_and_parse::<MinimalEntryCatalogDoc>(
            envelope,
            roots,
            payload_type::REGISTRY,
            Role::RegistryReviewer,
            required,
            as_of,
        )?;
        let digest = sha256(&envelope.payload);
        Self::validate_and_index(doc, roots.trust_domain(), digest, verified.signers().len())
    }

    fn validate_and_index(
        doc: MinimalEntryCatalogDoc,
        expected_domain: &TrustDomain,
        digest: Sha256Digest,
        reviewers: usize,
    ) -> Result<Self, CatalogError> {
        if doc.schema != MINIMAL_ENTRY_SCHEMA || doc.version == 0 {
            return Err(CatalogError::InvalidHeader);
        }
        if &doc.trust_domain != expected_domain {
            return Err(CatalogError::TrustDomainMismatch(
                doc.trust_domain.as_str().to_owned(),
            ));
        }

        for edge in doc.edge_initiators.union(&doc.forwarding_gateways) {
            if edge.trust_domain() != expected_domain.as_str() {
                return Err(CatalogError::TrustDomainMismatch(edge.as_str().to_owned()));
            }
        }

        // One identity, one part. An edge initiator starts trees and a forwarding gateway
        // vouches for the actor of an exchange; a workload that was both could open a tree and
        // then speak for any agent in it.
        if let Some(both) = doc
            .edge_initiators
            .intersection(&doc.forwarding_gateways)
            .next()
        {
            return Err(CatalogError::DuplicateWorkloadIdentity(both.clone()));
        }
        let mut claimed_identities: BTreeSet<SpiffeId> = doc
            .edge_initiators
            .union(&doc.forwarding_gateways)
            .cloned()
            .collect();
        let mut claimed_names: BTreeSet<BackendName> = BTreeSet::new();
        let mut claimed_uris: BTreeSet<ResourceUri> = BTreeSet::new();

        let mut backends_by_name = BTreeMap::new();
        let mut backends_by_uri = BTreeMap::new();

        for backend in doc.backends {
            if backend.spiffe_id.trust_domain() != expected_domain.as_str() {
                return Err(CatalogError::TrustDomainMismatch(
                    backend.spiffe_id.as_str().to_owned(),
                ));
            }
            if backend.spiffe_id.namespace().as_ref() != Some(&backend.namespace) {
                return Err(CatalogError::NamespaceMismatch(backend.name));
            }
            if !claimed_identities.insert(backend.spiffe_id.clone()) {
                return Err(CatalogError::DuplicateWorkloadIdentity(backend.spiffe_id));
            }
            if !claimed_names.insert(backend.name.clone()) {
                return Err(CatalogError::DuplicateEntryName(backend.name));
            }
            if !claimed_uris.insert(backend.resource_uri.clone()) {
                return Err(CatalogError::DuplicateResourceUri(backend.resource_uri));
            }
            for (tool, limit) in &backend.cumulative_limits {
                check_cumulative_limit(&backend, tool, limit)?;
            }
            if let Some(scope) = backend
                .destructive_scopes
                .difference(&backend.supported_scopes)
                .next()
            {
                return Err(CatalogError::DestructiveScopeNotSupported {
                    backend: backend.name,
                    scope: scope.clone(),
                });
            }
            if backend.read_only_tools.iter().any(|(tool, scope)| {
                backend.is_agentic()
                    || backend.external_sink
                    || backend.is_high_impact(tool)
                    || backend.destructive_scopes.contains(scope)
                    || !backend.supported_scopes.contains(scope)
            }) {
                return Err(CatalogError::InvalidInternalRead(backend.name));
            }
            backends_by_uri.insert(backend.resource_uri.clone(), backend.clone());
            backends_by_name.insert(backend.name.clone(), backend);
        }

        let mut agents_by_spiffe = BTreeMap::new();
        let mut agents_by_name = BTreeMap::new();

        for agent in doc.agents {
            if agent.spiffe_id.trust_domain() != expected_domain.as_str() {
                return Err(CatalogError::TrustDomainMismatch(
                    agent.spiffe_id.as_str().to_owned(),
                ));
            }
            if agent.spiffe_id.namespace().as_ref() != Some(&agent.namespace) {
                return Err(CatalogError::NamespaceMismatch(agent.name));
            }
            // `RMP-028`: One identity belongs to one agent, enforced at admission!
            if !claimed_identities.insert(agent.spiffe_id.clone()) {
                return Err(CatalogError::DuplicateWorkloadIdentity(agent.spiffe_id));
            }
            if !claimed_names.insert(agent.name.clone()) {
                return Err(CatalogError::DuplicateEntryName(agent.name));
            }
            if let Some(uri) = &agent.resource_uri
                && !claimed_uris.insert(uri.clone())
            {
                return Err(CatalogError::DuplicateResourceUri(uri.clone()));
            }
            agents_by_spiffe.insert(agent.spiffe_id.clone(), agent.clone());
            agents_by_name.insert(agent.name.clone(), agent);
        }

        // Validate every agent's outbound target grants against registered backends or A2A agents.
        for agent in agents_by_name.values() {
            check_grants(agent, &backends_by_name, &agents_by_name)?;
        }

        let catalog = Self {
            federation: doc.federation,
            version: doc.version,
            trust_domain: doc.trust_domain,
            digest,
            reviewers,
            edge_initiators: doc.edge_initiators,
            forwarding_gateways: doc.forwarding_gateways,
            agents_by_spiffe,
            agents_by_name,
            backends_by_name,
            backends_by_uri,
        };
        // Check before the process records this version as accepted.
        crate::oidc::Routes::compile(&catalog)?;
        Ok(catalog)
    }

    /// Says whether a new [`MinimalAgentEntry`] could join this catalog, by the rules its own
    /// entries passed: `RMP-028` (`DuplicateWorkloadIdentity` if another agent or workload
    /// already holds `entry.spiffe_id`), the namespace of its identity, and grants that name
    /// registered targets and scopes they accept. Nothing is added: an entry joins by being in
    /// the next signed file.
    ///
    /// # Errors
    /// Returns [`CatalogError`] if `spiffe_id`, `name`, or `resource_uri` is already held or
    /// outside the trust domain, if the declared namespace is not the identity's, or if a grant
    /// is not valid in this catalog.
    pub fn check_agent_admission(&self, candidate: &MinimalAgentEntry) -> Result<(), CatalogError> {
        if candidate.spiffe_id.trust_domain() != self.trust_domain.as_str() {
            return Err(CatalogError::TrustDomainMismatch(
                candidate.spiffe_id.as_str().to_owned(),
            ));
        }
        if candidate.spiffe_id.namespace().as_ref() != Some(&candidate.namespace) {
            return Err(CatalogError::NamespaceMismatch(candidate.name.clone()));
        }
        if self.forwarding_gateways.contains(&candidate.spiffe_id)
            || self.edge_initiators.contains(&candidate.spiffe_id)
            || self.agents_by_spiffe.contains_key(&candidate.spiffe_id)
            || self
                .backends_by_name
                .values()
                .any(|b| b.spiffe_id == candidate.spiffe_id)
        {
            return Err(CatalogError::DuplicateWorkloadIdentity(
                candidate.spiffe_id.clone(),
            ));
        }
        if self.agents_by_name.contains_key(&candidate.name)
            || self.backends_by_name.contains_key(&candidate.name)
        {
            return Err(CatalogError::DuplicateEntryName(candidate.name.clone()));
        }
        if let Some(uri) = &candidate.resource_uri
            && (self.backends_by_uri.contains_key(uri)
                || self
                    .agents_by_name
                    .values()
                    .any(|a| a.resource_uri.as_ref() == Some(uri)))
        {
            return Err(CatalogError::DuplicateResourceUri(uri.clone()));
        }
        check_grants(candidate, &self.backends_by_name, &self.agents_by_name)
    }

    /// Catalog version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// How many distinct registry reviewers signed the file: at least
    /// [`MIN_ENTRY_REVIEWERS`].
    #[must_use]
    pub const fn reviewers(&self) -> usize {
        self.reviewers
    }

    /// SHA-256 digest of the canonical signed payload.
    #[must_use]
    pub const fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// Whether `spiffe_id` is an approved edge initiator.
    #[must_use]
    pub fn is_edge_initiator(&self, spiffe_id: &SpiffeId) -> bool {
        self.edge_initiators.contains(spiffe_id)
    }

    /// Whether the signed catalog authorizes this identity to forward requests.
    #[must_use]
    pub fn is_forwarding_gateway(&self, id: &SpiffeId) -> bool {
        self.forwarding_gateways.contains(id)
    }

    /// Returns all forwarding gateway identities authorized by the signed catalog.
    #[must_use]
    pub const fn forwarding_gateways(&self) -> &BTreeSet<SpiffeId> {
        &self.forwarding_gateways
    }

    /// Looks up a registered agent by its workload [`SpiffeId`].
    #[must_use]
    pub fn agent_by_spiffe(&self, spiffe_id: &SpiffeId) -> Option<&MinimalAgentEntry> {
        self.agents_by_spiffe.get(spiffe_id)
    }

    /// Looks up a registered agent by its entry [`BackendName`].
    #[must_use]
    pub fn agent_by_name(&self, name: &BackendName) -> Option<&MinimalAgentEntry> {
        self.agents_by_name.get(name)
    }

    /// Looks up a registered backend by its entry [`BackendName`].
    #[must_use]
    pub fn backend_by_name(&self, name: &BackendName) -> Option<&MinimalBackendEntry> {
        self.backends_by_name.get(name)
    }

    /// The cumulative limit on `tool` of backend `backend`, where the file sets one
    /// (`RMP-037`). An agent entry has no tools, so a target that is an agent has none.
    #[must_use]
    pub fn cumulative_limit(
        &self,
        backend: &BackendName,
        tool: &ToolName,
    ) -> Option<&CumulativeLimit> {
        self.backends_by_name
            .get(backend)
            .and_then(|entry| entry.cumulative_limit(tool))
    }

    /// Whether a call of `tool` at backend `backend` is high-impact by the file: marked so, or
    /// under a cumulative limit.
    #[must_use]
    pub fn is_high_impact_tool(&self, backend: &BackendName, tool: &ToolName) -> bool {
        self.backends_by_name
            .get(backend)
            .is_some_and(|entry| entry.is_high_impact(tool))
    }

    /// Resolves the workload [`SpiffeId`] owning `uri` across registered backends and A2A agents.
    #[must_use]
    pub fn spiffe_by_uri(&self, uri: &ResourceUri) -> Option<&SpiffeId> {
        if let Some(b) = self.backends_by_uri.get(uri) {
            return Some(&b.spiffe_id);
        }
        self.agents_by_name
            .values()
            .find(|a| a.resource_uri.as_ref() == Some(uri))
            .map(|a| &a.spiffe_id)
    }

    /// Iterates over all registered agents.
    pub fn agents(&self) -> impl Iterator<Item = &MinimalAgentEntry> {
        self.agents_by_name.values()
    }

    /// Iterates over all registered backends.
    pub fn backends(&self) -> impl Iterator<Item = &MinimalBackendEntry> {
        self.backends_by_name.values()
    }

    /// Returns all registered signed federation route bindings.
    #[must_use]
    pub fn federation(&self) -> &[crate::oidc::Binding] {
        &self.federation
    }

    /// Resolves a target entry `(BackendName, Namespace, SpiffeId, ResourceUri, is_agentic)` by name
    /// across both deterministic/MCP backends and callable A2A agents.
    #[must_use]
    pub fn resolve_target(
        &self,
        target_name: &BackendName,
    ) -> Option<(Namespace, SpiffeId, ResourceUri, bool)> {
        if let Some(b) = self.backends_by_name.get(target_name) {
            return Some((
                b.namespace.clone(),
                b.spiffe_id.clone(),
                b.resource_uri.clone(),
                b.is_agentic(),
            ));
        }
        if let Some(a) = self.agents_by_name.get(target_name)
            && let Some(uri) = &a.resource_uri
        {
            return Some((a.namespace.clone(), a.spiffe_id.clone(), uri.clone(), true));
        }
        None
    }
}

/// Validates and signs a [`MinimalEntryCatalogDoc`] into canonical DSSE envelope bytes (`RMP-043`).
///
/// # Errors
/// Returns [`CatalogError`] if validation fails or `signers` are fewer distinct
/// [`Role::RegistryReviewer`] people than `min_reviewers`, or than [`MIN_ENTRY_REVIEWERS`]
/// where `min_reviewers` is lower.
pub fn sign_minimal_entry_catalog(
    doc: &MinimalEntryCatalogDoc,
    roots: &TrustRoots,
    signers: &[&dyn Signer],
    min_reviewers: usize,
    as_of: UnixMillis,
) -> Result<Vec<u8>, CatalogError> {
    let payload =
        canonical_bytes_of(doc).map_err(|e| CatalogError::CanonicalEncoding(e.to_string()))?;
    let envelope = sign_statement(payload_type::REGISTRY, &payload, signers)?;
    // Self-verify through `load_envelope` before emitting bytes so an invalid file can never be signed!
    let _ = SignedEntryCatalog::load_envelope(&envelope, roots, min_reviewers, as_of)?;
    canonical_bytes_of(&envelope).map_err(|e| CatalogError::CanonicalEncoding(e.to_string()))
}
