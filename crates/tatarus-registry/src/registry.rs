//! The verified, validated and indexed Registry.

use std::collections::BTreeSet;

use tatarus_canon::{Limits, Value, canonical_bytes_of, parse_as};
use tatarus_core::{
    BackendName, GroupName, PersonId, ResourceUri, RouteId, ScopeName, Sha256Digest, SpiffeId,
    ToolName, TrustDomain, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{
    MAX_STATEMENT_BYTES, Role, StatementSigner, TrustRoots, VerifiedStatement, verify_and_parse,
};
#[cfg(unix)]
use tatarus_trust::{ObservedVersions, VersionGuard};

use crate::agent::{AgentEntry, EdgeEntry};
use crate::approval::{
    ApproverEntry, Credential, CredentialId, GroupEntry, RotaEntry, RotaSchedule,
};
use crate::assurance::{self, AssuranceDeny};
use crate::backend::{BackendEntry, RouteEntry, ToolEntry};
use crate::error::{EntryKind, RegistryError};
use crate::file::RegistryFile;
use crate::pin::pinned_members;
use crate::remote::RemoteSaasMcpEntry;
use crate::review::{ReviewAlert, ReviewStatus};
use crate::rules::{Callee, Index, build};
use crate::spire::{SpireRegistration, SpireRegistrationError};

/// The payload type of a signed Registry file: `application/vnd.tatarusgate.registry.v1+json`.
///
/// The verifier compares it with the envelope's type before it reads the payload, and
/// DSSE signs it together with the payload, so a signature made for another kind of
/// statement never verifies as a Registry file.
pub const PAYLOAD_TYPE: &str = tatarus_trust::payload_type::REGISTRY;

/// How many different people must have signed a Registry file. Architecture specification,
/// "Supply chain and closed-loop governance": reviewers sign grants two at a time, and "two
/// reviewers sign it with the entry's grants" (state isolation).
pub const REQUIRED_SIGNERS: usize = 2;

/// The `kind` under which the version guard records the Registry's version.
pub const VERSION_KIND: &str = "registry";

/// The `scope` under which the version guard records the Registry's version. One Registry
/// serves the whole platform, and its tenants are entries in it.
pub const VERSION_SCOPE: &str = "platform";

/// The largest envelope the loader reads, in bytes: the base64 form of the largest payload
/// that `tatarus-trust` accepts, and room for 16 signatures and the payload type. The
/// limit is checked before anything is parsed, so the work a file can cause is bounded by
/// its size.
pub const MAX_ENVELOPE_BYTES: usize = MAX_STATEMENT_BYTES
    .div_ceil(3)
    .saturating_mul(4)
    .saturating_add(64 * 1024);

/// An envelope has a payload type, a payload and at most 16 signatures, so it is shallow
/// and has few values. The payload is one string.
const ENVELOPE_LIMITS: Limits = Limits::new(MAX_ENVELOPE_BYTES, 8, 1024);

/// The entry that a token audience names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Audience<'a> {
    /// An agent.
    Agent(&'a AgentEntry),
    /// A backend (tool server).
    Backend(&'a BackendEntry),
    /// A third-party-hosted MCP server on the `remote_saas_mcp` track (`RMP-051`).
    RemoteSaasMcp(&'a RemoteSaasMcpEntry),
}

/// A Registry that two reviewers signed, that is for this trust domain, that breaks no
/// rule and whose version is not a rollback.
///
/// The fields are private and [`Registry::load`] is the only way to build one, so code
/// that holds a `Registry` cannot have skipped any of those checks. Every lookup answers
/// `None`, an empty set or the restrictive value when it does not know the key.
#[derive(Debug)]
pub struct Registry {
    file: RegistryFile,
    index: Index,
    digest: Sha256Digest,
    signers: Vec<StatementSigner>,
}

impl Registry {
    /// Loads a signed Registry file.
    ///
    /// The steps run in this order, and the first failure ends the load:
    ///
    /// 1. The bytes are read as a strict JSON DSSE envelope within [`MAX_ENVELOPE_BYTES`].
    /// 2. `tatarus-trust` verifies the signatures: the payload type is
    ///    [`PAYLOAD_TYPE`], and at least [`REQUIRED_SIGNERS`] different people who hold the
    ///    role `registry_reviewer` and whose keys are unexpired at `as_of` have signed.
    ///    The payload must be strict, canonical JSON of a [`RegistryFile`].
    /// 3. The file must read back to exactly the bytes that were signed.
    /// 4. The file's trust domain must be the trust domain of `roots`.
    /// 5. Every rule of [`validate`](crate::validate) must hold.
    /// 6. The version guard records the version. This is last, so that a file that breaks a
    ///    rule never advances the version: otherwise one bad file signed at a high version
    ///    would lock out every good file below it.
    ///
    /// The guard also refuses a version that is lower than the highest one it has accepted,
    /// and a different file with a version it has already accepted. A reload of the same
    /// file is accepted.
    ///
    /// When anything cannot be checked the result is an error and the caller keeps the
    /// Registry it already has, or refuses to start.
    ///
    /// # Errors
    /// Returns [`RegistryError`] for each of the failures above.
    #[cfg(unix)]
    pub fn load(
        envelope_bytes: &[u8],
        roots: &TrustRoots,
        guard: &VersionGuard,
        as_of: UnixMillis,
    ) -> Result<Self, RegistryError> {
        let registry = Self::load_staged(envelope_bytes, roots, guard, as_of)?;
        registry.commit(guard)?;
        Ok(registry)
    }

    /// Loads and verifies a signed Registry against `guard` without advancing
    /// the persisted version guard.
    ///
    /// Call [`Self::commit`] once all accompanying trust material (such as
    /// working certificates, policy schema, and adapter bindings) has also
    /// verified, so a failed reload cannot leave the guard ahead of the live
    /// Registry.
    ///
    /// # Errors
    /// Returns [`RegistryError`] for any signature, canonicality, schema, or
    /// rollback check failure.
    #[cfg(unix)]
    pub fn load_staged(
        envelope_bytes: &[u8],
        roots: &TrustRoots,
        guard: &VersionGuard,
        as_of: UnixMillis,
    ) -> Result<Self, RegistryError> {
        let registry = Self::parse_and_verify(envelope_bytes, roots, as_of)?;
        guard.check(
            VERSION_KIND,
            VERSION_SCOPE,
            registry.file.version,
            &registry.digest,
        )?;
        Ok(registry)
    }

    /// Verify a signed Registry and report whether it has an active approver.
    /// This preflight may run beside a live service. Its read-only
    /// [`ObservedVersions`] snapshot can become stale, so it never returns a
    /// Registry that could be installed without rechecking under the guard.
    ///
    /// # Errors
    /// Returns [`RegistryError`] for any signature, canonicality, schema, or
    /// rollback check failure.
    #[cfg(unix)]
    pub fn check_observed_approvers(
        envelope_bytes: &[u8],
        roots: &TrustRoots,
        observed: &ObservedVersions,
        as_of: UnixMillis,
    ) -> Result<bool, RegistryError> {
        let registry = Self::parse_and_verify(envelope_bytes, roots, as_of)?;
        observed.would_accept(
            VERSION_KIND,
            VERSION_SCOPE,
            registry.file.version,
            &registry.digest,
        )?;
        Ok(registry.has_active_approver())
    }

    #[cfg(unix)]
    fn parse_and_verify(
        envelope_bytes: &[u8],
        roots: &TrustRoots,
        as_of: UnixMillis,
    ) -> Result<Self, RegistryError> {
        let envelope: Envelope = parse_as(envelope_bytes, &ENVELOPE_LIMITS)?;
        let (file, statement): (RegistryFile, VerifiedStatement) = verify_and_parse(
            &envelope,
            roots,
            PAYLOAD_TYPE,
            Role::RegistryReviewer,
            REQUIRED_SIGNERS,
            as_of,
        )?;

        // The verifier proved that the payload is canonical JSON. Reading it into the
        // typed file can still lose information: an explicit `null` and an absent member
        // both read as `None`, and a JWK member the key type does not know is dropped. Two
        // byte strings would then describe one file, and the digest that receipts carry
        // would depend on which one a reviewer signed. Writing the file back and comparing
        // closes that.
        match canonical_bytes_of(&file) {
            Ok(again) if again == statement.payload() => {}
            Ok(_) | Err(_) => return Err(RegistryError::NotExact),
        }

        if file.trust_domain.as_str() != roots.trust_domain().as_str() {
            return Err(RegistryError::TrustDomain);
        }
        let index = build(&file)?;
        for workflow in &file.workflows {
            if statement.signers().iter().any(|signer| {
                workflow.authors.iter().any(|author| {
                    author
                        .as_str()
                        .eq_ignore_ascii_case(signer.subject.as_str())
                }) || signer.key_id == workflow.public_key.key_id()
                    || signer.key_id == workflow.provenance_key.key_id()
            }) {
                return Err(crate::ValidationError::WorkflowSelfReview.into());
            }
        }

        let digest = statement.payload_digest();

        Ok(Self {
            file,
            index,
            digest,
            signers: statement.signers().to_vec(),
        })
    }

    /// Commits a previously staged Registry's version and digest to `guard`.
    ///
    /// # Errors
    /// Returns [`RegistryError::Version`] if the guard refuses or cannot
    /// persist the version.
    #[cfg(unix)]
    pub fn commit(&self, guard: &VersionGuard) -> Result<(), RegistryError> {
        guard.accept(VERSION_KIND, VERSION_SCOPE, self.file.version, &self.digest)?;
        Ok(())
    }

    /// The version of the file. It only rises.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.file.version
    }

    /// The SHA-256 digest of the signed payload. Receipts and tokens name the Registry
    /// that a decision used by this value.
    #[must_use]
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// The people whose signatures counted, one entry each, ordered by person. At least
    /// [`REQUIRED_SIGNERS`] of them.
    #[must_use]
    pub fn signers(&self) -> &[StatementSigner] {
        &self.signers
    }

    /// When the file was generated. Nothing decides on it.
    #[must_use]
    pub fn generated_at(&self) -> UnixMillis {
        self.file.generated_at
    }

    /// The trust domain of every SPIFFE ID in the file.
    #[must_use]
    pub fn trust_domain(&self) -> &TrustDomain {
        &self.file.trust_domain
    }

    /// The independently reviewed workflow under this exact identity, if any.
    #[must_use]
    pub fn workflow(&self, id: &SpiffeId) -> Option<&crate::WorkflowEntry> {
        self.file
            .workflows
            .iter()
            .find(|workflow| &workflow.spiffe_id == id)
    }

    /// Every agent, in the file's order.
    #[must_use]
    pub fn agents(&self) -> &[AgentEntry] {
        &self.file.agents
    }

    /// Every edge, in the file's order.
    #[must_use]
    pub fn edges(&self) -> &[EdgeEntry] {
        &self.file.edges
    }

    /// Every backend, in the file's order.
    #[must_use]
    pub fn backends(&self) -> &[BackendEntry] {
        &self.file.backends
    }

    /// Every route, in the file's order.
    #[must_use]
    pub fn routes(&self) -> &[RouteEntry] {
        &self.file.routes
    }

    /// Checks the signed route, backend and tool before minting authority for an
    /// irreversible effect. The caller must refuse a denied result; this check
    /// does not replace the backend's independent authorization at commit.
    ///
    /// # Errors
    /// Returns a specific denial for an unknown entry or a missing, stale, or
    /// incomplete backend commitment, or a quarantined backend. An explicitly
    /// standard route always denies an irreversible tool.
    pub fn assure_tool_call(
        &self,
        route: &RouteId,
        tool: &ToolName,
        now: UnixMillis,
    ) -> Result<(), AssuranceDeny> {
        let route = self.route(route).ok_or(AssuranceDeny::UnknownRoute)?;
        if let Some(backend) = self.backend_by_name(&route.backend) {
            if backend.review_status(now).tools_hidden() {
                return Err(AssuranceDeny::QuarantinedBackend);
            }
            let tool = self
                .tool(&backend.name, tool)
                .ok_or(AssuranceDeny::UnknownTool)?;
            assurance::preflight(route, backend, tool, now)
        } else if let Some(remote) = self.remote_saas_mcp_by_name(&route.backend) {
            if remote.review_status(now).tools_hidden() {
                return Err(AssuranceDeny::QuarantinedBackend);
            }
            let tool = self
                .remote_tool(&remote.name, tool)
                .ok_or(AssuranceDeny::UnknownTool)?;
            assurance::preflight_remote(route, remote, tool)
        } else {
            Err(AssuranceDeny::UnknownBackend)
        }
    }

    /// Every approver, in the file's order.
    #[must_use]
    pub fn approvers(&self) -> &[ApproverEntry] {
        &self.file.approvers
    }

    /// Whether any approver in this snapshot is not revoked.
    #[must_use]
    pub fn has_active_approver(&self) -> bool {
        self.approvers().iter().any(|approver| !approver.revoked)
    }

    /// Every group, in the file's order.
    #[must_use]
    pub fn groups(&self) -> &[GroupEntry] {
        &self.file.groups
    }

    /// Every rota, in the file's order.
    #[must_use]
    pub fn rotas(&self) -> &[RotaEntry] {
        &self.file.rotas
    }

    /// The agent whose identity is exactly `spiffe_id`.
    #[must_use]
    pub fn agent_by_spiffe_id(&self, spiffe_id: &SpiffeId) -> Option<&AgentEntry> {
        self.index
            .agents_by_spiffe_id
            .get(spiffe_id)
            .and_then(|position| self.file.agents.get(*position))
    }

    /// The agent named `name`. The name is the `client_id` of the agent's tokens.
    #[must_use]
    pub fn agent_by_name(&self, name: &BackendName) -> Option<&AgentEntry> {
        self.index
            .agents_by_name
            .get(name)
            .and_then(|position| self.file.agents.get(*position))
    }

    /// The edge whose identity is exactly `spiffe_id`.
    #[must_use]
    pub fn edge_by_spiffe_id(&self, spiffe_id: &SpiffeId) -> Option<&EdgeEntry> {
        self.index
            .edges_by_spiffe_id
            .get(spiffe_id)
            .and_then(|position| self.file.edges.get(*position))
    }

    /// The backend named `name`.
    #[must_use]
    pub fn backend_by_name(&self, name: &BackendName) -> Option<&BackendEntry> {
        self.index
            .backends_by_name
            .get(name)
            .and_then(|position| self.file.backends.get(*position))
    }

    /// The one agent, backend, or `remote_saas_mcp` server whose token audience is
    /// exactly `resource`: "the registered identity of the token's aud" (Architecture
    /// specification, "Delegation", exchange rule 2).
    ///
    /// The match is on the whole text. A resource that differs in any way, by a character, a
    /// case, a port or a trailing path, is not registered and gets `None`.
    #[must_use]
    pub fn entry_by_resource(&self, resource: &ResourceUri) -> Option<Audience<'_>> {
        match self.index.callees.get(resource)? {
            Callee::Agent(position) => self.file.agents.get(*position).map(Audience::Agent),
            Callee::Backend(position) => self.file.backends.get(*position).map(Audience::Backend),
            Callee::RemoteSaasMcp(position) => self
                .file
                .remote_saas_mcp
                .get(*position)
                .map(Audience::RemoteSaasMcp),
        }
    }

    /// All third-party-hosted MCP servers admitted on the `remote_saas_mcp` track (`RMP-051`).
    #[must_use]
    pub fn remote_saas_mcp(&self) -> &[RemoteSaasMcpEntry] {
        &self.file.remote_saas_mcp
    }

    /// The `remote_saas_mcp` entry named `name`, if registered.
    #[must_use]
    pub fn remote_saas_mcp_by_name(&self, name: &BackendName) -> Option<&RemoteSaasMcpEntry> {
        self.index
            .remote_by_name
            .get(name)
            .and_then(|position| self.file.remote_saas_mcp.get(*position))
    }

    /// The tool `tool` of `remote_saas_mcp` server `remote`, as the reviewers approved it.
    #[must_use]
    pub fn remote_tool(&self, remote: &BackendName, tool: &ToolName) -> Option<&ToolEntry> {
        let position = *self.index.remote_by_name.get(remote)?;
        let tool_position = *self.index.remote_tools.get(position)?.get(tool)?;
        self.file
            .remote_saas_mcp
            .get(position)?
            .tools
            .get(tool_position)
    }

    /// Emits SPIRE workload registrations carrying each workload entry's OCI image
    /// repository and digest (`SUP-047`, `SUP-048`, `RMP-051`, `TG-AUD-032`).
    ///
    /// Every agent and backend (workload track) MUST carry an `image_repository`,
    /// an `image_digest`, and a canonical `/ns/<ns>/sa/<sa>` SPIFFE ID; a workload
    /// entry lacking any of these causes this call to fail closed. `remote_saas_mcp`
    /// entries hold no workload identity (`SUP-048`) and are never emitted.
    ///
    /// Note: this unclocked helper does not filter out entries whose review has
    /// lapsed (`MED-023`, `MED-026`, `MED-027`, `TG-AUD-031`, `AG-AUD-007`).
    /// Deployment/upgrade controllers MUST use [`Registry::spire_registrations_at`].
    ///
    /// # Errors
    /// Returns [`SpireRegistrationError`] if any workload-track entry omits its OCI image
    /// repository or digest, or lacks a canonical `/ns/<ns>/sa/<sa>` workload SPIFFE path.
    pub fn spire_registrations(&self) -> Result<Vec<SpireRegistration>, SpireRegistrationError> {
        let mut out = Vec::with_capacity(
            self.file
                .agents
                .len()
                .saturating_add(self.file.backends.len()),
        );
        for agent in &self.file.agents {
            let Some(repo) = agent.image_repository.clone() else {
                return Err(SpireRegistrationError::MissingImageRepository {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            };
            let Some(digest) = agent.image_digest else {
                return Err(SpireRegistrationError::MissingImageDigest {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            };
            out.push(SpireRegistration::for_workload(
                EntryKind::Agent,
                agent.name.clone(),
                agent.spiffe_id.clone(),
                repo,
                digest,
            )?);
        }
        for backend in &self.file.backends {
            let Some(repo) = backend.image_repository.clone() else {
                return Err(SpireRegistrationError::MissingImageRepository {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            };
            let Some(digest) = backend.image_digest else {
                return Err(SpireRegistrationError::MissingImageDigest {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            };
            out.push(SpireRegistration::for_workload(
                EntryKind::Backend,
                backend.name.clone(),
                backend.spiffe_id.clone(),
                repo,
                digest,
            )?);
        }
        Ok(out)
    }

    /// Emits SPIRE workload registrations for deployment/upgrade reconciliation at `now`,
    /// including only workload entries whose review status permits deployments
    /// (`review_status(now).deployments_allowed()`, `MED-023`, `MED-026`, `MED-027`,
    /// `TG-AUD-031`) and failing closed if any eligible entry omits its OCI image
    /// repository, OCI image digest, or canonical `/ns/<ns>/sa/<sa>` SPIFFE path
    /// (`TG-AUD-032`).
    ///
    /// # Errors
    /// Returns [`SpireRegistrationError`] if any deployment-eligible workload entry lacks
    /// an OCI image repository, an OCI image digest, or a canonical `/ns/<ns>/sa/<sa>`
    /// SPIFFE path.
    pub fn spire_registrations_at(
        &self,
        now: UnixMillis,
    ) -> Result<Vec<SpireRegistration>, SpireRegistrationError> {
        let mut out = Vec::new();
        for agent in &self.file.agents {
            if !agent.review_status(now).deployments_allowed() {
                continue;
            }
            let Some(repo) = agent.image_repository.clone() else {
                return Err(SpireRegistrationError::MissingImageRepository {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            };
            let Some(digest) = agent.image_digest else {
                return Err(SpireRegistrationError::MissingImageDigest {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            };
            out.push(SpireRegistration::for_workload(
                EntryKind::Agent,
                agent.name.clone(),
                agent.spiffe_id.clone(),
                repo,
                digest,
            )?);
        }
        for backend in &self.file.backends {
            if !backend.review_status(now).deployments_allowed() {
                continue;
            }
            let Some(repo) = backend.image_repository.clone() else {
                return Err(SpireRegistrationError::MissingImageRepository {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            };
            let Some(digest) = backend.image_digest else {
                return Err(SpireRegistrationError::MissingImageDigest {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            };
            out.push(SpireRegistration::for_workload(
                EntryKind::Backend,
                backend.name.clone(),
                backend.spiffe_id.clone(),
                repo,
                digest,
            )?);
        }
        Ok(out)
    }

    /// Emits the SPIRE registration for a single workload `spiffe_id` for deployment/upgrade
    /// at `now`, refusing entries whose review date has elapsed (`MED-023`, `MED-026`,
    /// `MED-027`) or that lack an OCI image repository or digest (`SUP-047`, `TG-AUD-032`).
    ///
    /// # Errors
    /// Returns [`SpireRegistrationError`] if the SPIFFE ID is unknown, the entry's review
    /// blocks deployments/upgrades, or the entry lacks an OCI image repository or digest.
    pub fn spire_registration_for(
        &self,
        spiffe_id: &SpiffeId,
        now: UnixMillis,
    ) -> Result<SpireRegistration, SpireRegistrationError> {
        if let Some(agent) = self.agent_by_spiffe_id(spiffe_id) {
            if !agent.review_status(now).deployments_allowed() {
                return Err(SpireRegistrationError::DeploymentBlockedByReview {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            }
            let Some(repo) = agent.image_repository.clone() else {
                return Err(SpireRegistrationError::MissingImageRepository {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            };
            let Some(digest) = agent.image_digest else {
                return Err(SpireRegistrationError::MissingImageDigest {
                    kind: EntryKind::Agent,
                    name: agent.name.as_str().to_owned(),
                });
            };
            return SpireRegistration::for_workload(
                EntryKind::Agent,
                agent.name.clone(),
                agent.spiffe_id.clone(),
                repo,
                digest,
            );
        }
        if let Some(backend) = self
            .file
            .backends
            .iter()
            .find(|entry| &entry.spiffe_id == spiffe_id)
        {
            if !backend.review_status(now).deployments_allowed() {
                return Err(SpireRegistrationError::DeploymentBlockedByReview {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            }
            let Some(repo) = backend.image_repository.clone() else {
                return Err(SpireRegistrationError::MissingImageRepository {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            };
            let Some(digest) = backend.image_digest else {
                return Err(SpireRegistrationError::MissingImageDigest {
                    kind: EntryKind::Backend,
                    name: backend.name.as_str().to_owned(),
                });
            };
            return SpireRegistration::for_workload(
                EntryKind::Backend,
                backend.name.clone(),
                backend.spiffe_id.clone(),
                repo,
                digest,
            );
        }
        Err(SpireRegistrationError::UnknownWorkload {
            spiffe_id: spiffe_id.as_str().to_owned(),
        })
    }

    /// Collects all pre-expiry owner alerts due at `now` across agents, backends, and
    /// `remote_saas_mcp` entries (`MED-022`).
    #[must_use]
    pub fn review_alerts(&self, now: UnixMillis) -> Vec<(BackendName, ReviewAlert)> {
        let mut alerts = Vec::new();
        for agent in &self.file.agents {
            if let Some(review) = &agent.review {
                for alert in review.alerts_due(now) {
                    alerts.push((agent.name.clone(), alert));
                }
            }
        }
        for backend in &self.file.backends {
            if let Some(review) = &backend.review {
                for alert in review.alerts_due(now) {
                    alerts.push((backend.name.clone(), alert));
                }
            }
        }
        for remote in &self.file.remote_saas_mcp {
            if let Some(review) = &remote.review {
                for alert in review.alerts_due(now) {
                    alerts.push((remote.name.clone(), alert));
                }
            }
        }
        alerts
    }

    /// Evaluates the gradual review status of `backend` (either an internal [`BackendEntry`]
    /// or a [`RemoteSaasMcpEntry`]) at `now`, returning `None` if no matching backend exists.
    #[must_use]
    pub fn backend_review_status(
        &self,
        backend: &BackendName,
        now: UnixMillis,
    ) -> Option<ReviewStatus> {
        if let Some(entry) = self.backend_by_name(backend) {
            return Some(entry.review_status(now));
        }
        self.remote_saas_mcp_by_name(backend)
            .map(|entry| entry.review_status(now))
    }

    /// The tool `tool` of `backend` (either an internal `BackendEntry` or a
    /// `remote_saas_mcp` server), as the reviewers approved it (`AG-AUD-008`).
    ///
    /// For call-path / time-aware lookups that hide tools of quarantined entries
    /// (`review_status(now).tools_hidden()`), prefer [`Registry::tool_at`].
    #[must_use]
    pub fn tool(&self, backend: &BackendName, tool: &ToolName) -> Option<&ToolEntry> {
        if let Some(position) = self.index.backends_by_name.get(backend) {
            let tool_position = *self.index.tools.get(*position)?.get(tool)?;
            return self.file.backends.get(*position)?.tools.get(tool_position);
        }
        self.remote_tool(backend, tool)
    }

    /// The tool `tool` of `backend` (internal [`BackendEntry`] or [`RemoteSaasMcpEntry`])
    /// as approved by reviewers at `now`, failing closed (`None`) when `backend` is quarantined
    /// ([`ReviewStatus::tools_hidden`]; `MED-026`, `MED-027`).
    #[must_use]
    pub fn tool_at(
        &self,
        backend: &BackendName,
        tool: &ToolName,
        now: UnixMillis,
    ) -> Option<&ToolEntry> {
        if self.backend_review_status(backend, now)?.tools_hidden() {
            return None;
        }
        self.tool(backend, tool)
    }

    /// The definition that a model may see for a tool: the approved definition reduced to
    /// the members the pin covers, never the server's live text. `None` for an unknown
    /// tool, and for a stored definition that cannot be pinned, which a loaded Registry
    /// does not hold.
    ///
    /// For time-aware quarantine enforcement, prefer [`Registry::approved_definition_at`].
    #[must_use]
    pub fn approved_definition(&self, backend: &BackendName, tool: &ToolName) -> Option<Value> {
        pinned_members(&self.tool(backend, tool)?.definition).ok()
    }

    /// The approved, pinned tool definition at `now`, returning `None` when `backend` is
    /// unknown or quarantined (`MED-026`, `MED-027`).
    #[must_use]
    pub fn approved_definition_at(
        &self,
        backend: &BackendName,
        tool: &ToolName,
        now: UnixMillis,
    ) -> Option<Value> {
        pinned_members(&self.tool_at(backend, tool, now)?.definition).ok()
    }

    /// The tools of `backend` (internal `BackendEntry` or `remote_saas_mcp` server) that
    /// `scope` covers, ordered by name. Empty for a scope that no tool has and for an
    /// unknown backend (`AG-AUD-008`).
    ///
    /// For time-aware quarantine enforcement, prefer [`Registry::tools_in_scope_at`].
    #[must_use]
    pub fn tools_in_scope(&self, backend: &BackendName, scope: &ScopeName) -> Vec<&ToolEntry> {
        let (tools_slice, scopes_map) =
            if let Some(position) = self.index.backends_by_name.get(backend) {
                let Some(entry) = self.file.backends.get(*position) else {
                    return Vec::new();
                };
                (entry.tools.as_slice(), self.index.scopes.get(*position))
            } else if let Some(position) = self.index.remote_by_name.get(backend) {
                let Some(entry) = self.file.remote_saas_mcp.get(*position) else {
                    return Vec::new();
                };
                (
                    entry.tools.as_slice(),
                    self.index.remote_scopes.get(*position),
                )
            } else {
                return Vec::new();
            };

        let mut tools: Vec<&ToolEntry> = scopes_map
            .and_then(|scopes| scopes.get(scope))
            .into_iter()
            .flatten()
            .filter_map(|tool_position| tools_slice.get(*tool_position))
            .collect();
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        tools
    }

    /// The tools of `backend` covered by `scope` at `now`, ordered by name, returning an empty
    /// list when `backend` is unknown or quarantined (`MED-026`, `MED-027`).
    #[must_use]
    pub fn tools_in_scope_at(
        &self,
        backend: &BackendName,
        scope: &ScopeName,
        now: UnixMillis,
    ) -> Vec<&ToolEntry> {
        if self
            .backend_review_status(backend, now)
            .is_none_or(ReviewStatus::tools_hidden)
        {
            return Vec::new();
        }
        self.tools_in_scope(backend, scope)
    }

    /// The scope that covers `tool` at `backend`. A tool is in exactly one scope.
    ///
    /// For time-aware quarantine enforcement, prefer [`Registry::scope_of_at`].
    #[must_use]
    pub fn scope_of(&self, backend: &BackendName, tool: &ToolName) -> Option<&ScopeName> {
        self.tool(backend, tool).map(|entry| &entry.scope)
    }

    /// The scope that covers `tool` at `backend` at `now`, failing closed (`None`) when
    /// `backend` is unknown or quarantined (`MED-026`, `MED-027`).
    #[must_use]
    pub fn scope_of_at(
        &self,
        backend: &BackendName,
        tool: &ToolName,
        now: UnixMillis,
    ) -> Option<&ScopeName> {
        self.tool_at(backend, tool, now).map(|entry| &entry.scope)
    }

    /// The route named `id`.
    #[must_use]
    pub fn route(&self, id: &RouteId) -> Option<&RouteEntry> {
        self.index
            .routes
            .get(id)
            .and_then(|position| self.file.routes.get(*position))
    }

    /// The approver who holds the credential `credential_id`, and the credential. A revoked
    /// approver is returned too, so that an old receipt still resolves: check
    /// [`ApproverEntry::revoked`] before counting an approval.
    #[must_use]
    pub fn approver_by_credential_id(
        &self,
        credential_id: &CredentialId,
    ) -> Option<(&ApproverEntry, &Credential)> {
        let (approver_position, credential_position) =
            *self.index.credentials.get(credential_id)?;
        let approver = self.file.approvers.get(approver_position)?;
        let credential = approver.credentials.get(credential_position)?;
        Some((approver, credential))
    }

    /// The approver who is `person`, revoked or not (matched without regard to ASCII case).
    #[must_use]
    pub fn approver_by_person(&self, person: &PersonId) -> Option<&ApproverEntry> {
        self.index
            .approvers_by_person
            .get(&crate::rules::canonical_person_key(person))
            .and_then(|position| self.file.approvers.get(*position))
    }

    /// The members of a group. `None` for an unknown group, which a caller reads as a group
    /// nobody belongs to.
    #[must_use]
    pub fn group_members(&self, group: &GroupName) -> Option<&[PersonId]> {
        self.index
            .groups
            .get(group)
            .and_then(|position| self.file.groups.get(*position))
            .map(|entry| entry.members.as_slice())
    }

    /// The people on duty on `rota` at `at`, ordered by person and each once.
    ///
    /// A person is on duty during a shift, `from <= at < until`, or always on an always-on
    /// rota. A revoked approver is never on duty. An unknown rota has nobody on duty, so
    /// that an approval that depends on it is refused as having no approver available
    /// (Architecture specification, "Human approval", "Throughput, fatigue and abuse").
    #[must_use]
    pub fn on_duty(&self, rota: &GroupName, at: UnixMillis) -> Vec<&PersonId> {
        let Some(entry) = self
            .index
            .rotas
            .get(rota)
            .and_then(|position| self.file.rotas.get(*position))
        else {
            return Vec::new();
        };
        let mut seen = BTreeSet::new();
        let mut active: Vec<&PersonId> = Vec::new();
        let candidates: Box<dyn Iterator<Item = &PersonId>> = match &entry.schedule {
            RotaSchedule::AlwaysOn(people) => Box::new(people.iter()),
            RotaSchedule::Shifts(shifts) => Box::new(
                shifts
                    .iter()
                    .filter(|shift| shift.from <= at && at < shift.until)
                    .map(|shift| &shift.person),
            ),
        };
        for candidate in candidates {
            if !seen.insert(crate::rules::canonical_person_key(candidate)) {
                continue;
            }
            if let Some(approver) = self.approver_by_person(candidate)
                && !approver.revoked
            {
                active.push(&approver.person);
            }
        }
        active.sort();
        active
    }

    /// Whether calling the entry that has this audience spends a hop: an agent does, and so
    /// does a backend marked agentic, whatever protocol reaches it (Architecture
    /// specification, "Delegation", "What spends a hop").
    ///
    /// A resource the Registry does not know is charged as an agent. The exchange refuses
    /// it anyway, because no entry is registered for the audience, and a hop is the
    /// restrictive reading.
    #[must_use]
    pub fn spends_a_hop(&self, resource: &ResourceUri) -> bool {
        match self.entry_by_resource(resource) {
            Some(Audience::Agent(_)) | None => true,
            Some(Audience::Backend(backend)) => backend.agentic(),
            // Third-party SaaS MCP servers execute outside the cluster trust
            // boundary and may invoke upstream models/agents; fail closed by
            // charging a delegation hop (consistent with `BackendEntry::agentic`
            // defaulting to `true`).
            Some(Audience::RemoteSaasMcp(_)) => true,
        }
    }

    /// The most `agent` may ever hold: every (backend, scope) pair of its grants. Empty for
    /// an unknown agent. A token's scope is narrowed to a subset of this (Architecture
    /// specification, "Delegation", exchange rule 4).
    #[must_use]
    pub fn maximum_grants(&self, agent: &BackendName) -> BTreeSet<(&BackendName, &ScopeName)> {
        self.agent_by_name(agent)
            .into_iter()
            .flat_map(|entry| &entry.grants)
            .flat_map(|grant| {
                grant
                    .scopes
                    .iter()
                    .map(move |scope| (&grant.backend, scope))
            })
            .collect()
    }
}
