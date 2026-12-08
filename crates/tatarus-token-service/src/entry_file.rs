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

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{
    BackendName, Namespace, ResourceUri, ScopeName, Sha256Digest, SpiffeId, TrustDomain, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_crypto::{Signer, sha256};
use tatarus_registry::StateIsolation;
use tatarus_trust::{
    PayloadError, Role, StatementError, TrustRoots, payload_type, sign_statement, verify_and_parse,
};

/// Schema identifier for the Phase 1 minimal signed entry file (`RMP-043`).
pub const MINIMAL_ENTRY_SCHEMA: &str = "tatarusgate/minimal-entry-catalog/v1";

/// Production minimum number of distinct `Role::RegistryReviewer` signatures required
/// to admit a signed entry catalog (`DEL-084`, `RMP-043`, `CCA-026`).
pub const PRODUCTION_MIN_REVIEWERS: usize = 2;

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
}

impl MinimalBackendEntry {
    /// Whether calling this backend spends a delegation hop (`true` unless explicitly recorded `false`).
    #[must_use]
    pub fn is_agentic(&self) -> bool {
        self.agentic.unwrap_or(true)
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
    /// An agent or backend declares a `namespace` that disagrees with its workload SPIFFE ID (`CC-SWARM-029`).
    #[error(
        "entry `{entry}` declares namespace `{declared}` which disagrees with SPIFFE ID `{spiffe_id}`"
    )]
    NamespaceMismatch {
        /// Logical entry name.
        entry: BackendName,
        /// Declared catalog namespace.
        declared: Namespace,
        /// Workload SPIFFE ID whose path namespace disagreed or was absent.
        spiffe_id: SpiffeId,
    },
    /// An agent grant names an unknown backend or a scope that backend does not support.
    #[error("agent `{agent}` grant to `{backend}` references unknown backend or unsupported scope")]
    InvalidGrantTarget {
        /// Agent entry name.
        agent: BackendName,
        /// Referenced target backend.
        backend: BackendName,
    },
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
    verified_signers: usize,
    edge_initiators: BTreeSet<SpiffeId>,
    forwarding_gateways: BTreeSet<SpiffeId>,
    agents_by_spiffe: BTreeMap<SpiffeId, MinimalAgentEntry>,
    agents_by_name: BTreeMap<BackendName, MinimalAgentEntry>,
    backends_by_name: BTreeMap<BackendName, MinimalBackendEntry>,
    backends_by_uri: BTreeMap<ResourceUri, MinimalBackendEntry>,
}

impl SignedEntryCatalog {
    /// Verifies and loads a signed entry catalog from raw DSSE envelope bytes (`RMP-043`).
    ///
    /// Enforces at least `min_reviewers.max(PRODUCTION_MIN_REVIEWERS)` (`>= 2`, `DEL-084`,
    /// `CCA-026`) distinct `Role::RegistryReviewer` signatures. Any byte alteration in the
    /// envelope or payload is refused.
    ///
    /// # Errors
    /// Returns [`CatalogError`] on tampered bytes, bad signatures, insufficient reviewers,
    /// trust-domain mismatch, SPIFFE namespace mismatch (`CC-SWARM-029`), duplicate `SpiffeId`
    /// (`RMP-028`, `CCA-026`), duplicate `ResourceUri`, or invalid grants.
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
    /// Always enforces at least [`PRODUCTION_MIN_REVIEWERS`] (`2`) distinct
    /// `Role::RegistryReviewer` signatures (`CCA-026`).
    ///
    /// # Errors
    /// Returns [`CatalogError`] if signature verification or structural validation fails.
    pub fn load_envelope(
        envelope: &Envelope,
        roots: &TrustRoots,
        min_reviewers: usize,
        as_of: UnixMillis,
    ) -> Result<Self, CatalogError> {
        let required = min_reviewers.max(PRODUCTION_MIN_REVIEWERS);
        let (doc, verified_stmt) = verify_and_parse::<MinimalEntryCatalogDoc>(
            envelope,
            roots,
            payload_type::REGISTRY,
            Role::RegistryReviewer,
            required,
            as_of,
        )?;
        let verified_signers = verified_stmt.signers().len();
        let digest = sha256(&envelope.payload);
        Self::validate_and_index(doc, roots.trust_domain(), digest, verified_signers)
    }

    fn validate_and_index(
        doc: MinimalEntryCatalogDoc,
        expected_domain: &TrustDomain,
        digest: Sha256Digest,
        verified_signers: usize,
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

        // `CCA-026`: An edge initiator may never simultaneously hold forwarding-gateway authority.
        if let Some(overlap) = doc
            .edge_initiators
            .intersection(&doc.forwarding_gateways)
            .next()
        {
            return Err(CatalogError::DuplicateWorkloadIdentity(overlap.clone()));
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
                return Err(CatalogError::NamespaceMismatch {
                    entry: backend.name,
                    declared: backend.namespace,
                    spiffe_id: backend.spiffe_id,
                });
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
                return Err(CatalogError::NamespaceMismatch {
                    entry: agent.name,
                    declared: agent.namespace,
                    spiffe_id: agent.spiffe_id,
                });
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
            for (target_name, scopes) in &agent.allowed_targets {
                if let Some(b) = backends_by_name.get(target_name) {
                    if !scopes.iter().all(|s| b.supported_scopes.contains(s)) {
                        return Err(CatalogError::InvalidGrantTarget {
                            agent: agent.name.clone(),
                            backend: target_name.clone(),
                        });
                    }
                } else if let Some(target_agent) = agents_by_name.get(target_name) {
                    if target_agent.resource_uri.is_none() {
                        return Err(CatalogError::InvalidGrantTarget {
                            agent: agent.name.clone(),
                            backend: target_name.clone(),
                        });
                    }
                } else {
                    return Err(CatalogError::InvalidGrantTarget {
                        agent: agent.name.clone(),
                        backend: target_name.clone(),
                    });
                }
            }
        }

        Ok(Self {
            version: doc.version,
            trust_domain: doc.trust_domain,
            digest,
            verified_signers,
            edge_initiators: doc.edge_initiators,
            forwarding_gateways: doc.forwarding_gateways,
            agents_by_spiffe,
            agents_by_name,
            backends_by_name,
            backends_by_uri,
        })
    }

    /// Attempts to admit a new [`MinimalAgentEntry`] dynamically, enforcing `RMP-028`
    /// (`DuplicateWorkloadIdentity` if another agent or workload already holds `entry.spiffe_id`)
    /// and `CC-SWARM-029` (declared namespace must match the SPIFFE ID's path namespace).
    ///
    /// # Errors
    /// Returns [`CatalogError`] if `spiffe_id`, `name`, or `resource_uri` is already held,
    /// outside the trust domain, or declares a mismatched namespace.
    pub fn check_agent_admission(&self, candidate: &MinimalAgentEntry) -> Result<(), CatalogError> {
        if candidate.spiffe_id.trust_domain() != self.trust_domain.as_str() {
            return Err(CatalogError::TrustDomainMismatch(
                candidate.spiffe_id.as_str().to_owned(),
            ));
        }
        if candidate.spiffe_id.namespace().as_ref() != Some(&candidate.namespace) {
            return Err(CatalogError::NamespaceMismatch {
                entry: candidate.name.clone(),
                declared: candidate.namespace.clone(),
                spiffe_id: candidate.spiffe_id.clone(),
            });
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
        Ok(())
    }

    /// Catalog version.
    #[must_use]
    pub const fn version(&self) -> u64 {
        self.version
    }

    /// Number of distinct verified `Role::RegistryReviewer` signers on this catalog (`CCA-026`).
    #[must_use]
    pub const fn verified_signers(&self) -> usize {
        self.verified_signers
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
/// Returns [`CatalogError`] if validation fails or `signers` do not satisfy `min_reviewers`
/// distinct [`Role::RegistryReviewer`] people.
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
