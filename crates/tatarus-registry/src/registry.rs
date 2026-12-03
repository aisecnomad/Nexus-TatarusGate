//! The verified, validated and indexed Registry.

use std::collections::BTreeSet;

use tatarus_canon::{Limits, Value, canonical_bytes_of, parse_as};
use tatarus_core::{
    BackendName, GroupName, PersonId, ResourceUri, RouteId, ScopeName, Sha256Digest, SpiffeId,
    ToolName, TrustDomain, UnixMillis,
};
use tatarus_crypto::dsse::Envelope;
#[cfg(unix)]
use tatarus_trust::VersionGuard;
use tatarus_trust::{
    MAX_STATEMENT_BYTES, Role, StatementSigner, TrustRoots, VerifiedStatement, verify_and_parse,
};

use crate::agent::{AgentEntry, EdgeEntry};
use crate::approval::{
    ApproverEntry, Credential, CredentialId, GroupEntry, RotaEntry, RotaSchedule,
};
use crate::backend::{BackendEntry, RouteEntry, ToolEntry};
use crate::error::RegistryError;
use crate::file::RegistryFile;
use crate::pin::pinned_members;
use crate::rules::{Callee, Index, build};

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

        let digest = statement.payload_digest();
        guard.accept(VERSION_KIND, VERSION_SCOPE, file.version, &digest)?;

        Ok(Self {
            file,
            index,
            digest,
            signers: statement.signers().to_vec(),
        })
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

    /// Every approver, in the file's order.
    #[must_use]
    pub fn approvers(&self) -> &[ApproverEntry] {
        &self.file.approvers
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

    /// The one agent or backend whose token audience is exactly `resource`: "the registered
    /// identity of the token's aud" (Architecture specification, "Delegation", exchange rule
    /// 2).
    ///
    /// The match is on the whole text. A resource that differs in any way, by a character, a
    /// case, a port or a trailing path, is not registered and gets `None`.
    #[must_use]
    pub fn entry_by_resource(&self, resource: &ResourceUri) -> Option<Audience<'_>> {
        match self.index.callees.get(resource)? {
            Callee::Agent(position) => self.file.agents.get(*position).map(Audience::Agent),
            Callee::Backend(position) => self.file.backends.get(*position).map(Audience::Backend),
        }
    }

    /// The tool `tool` of `backend`, as the reviewers approved it.
    #[must_use]
    pub fn tool(&self, backend: &BackendName, tool: &ToolName) -> Option<&ToolEntry> {
        let position = *self.index.backends_by_name.get(backend)?;
        let tool_position = *self.index.tools.get(position)?.get(tool)?;
        self.file.backends.get(position)?.tools.get(tool_position)
    }

    /// The definition that a model may see for a tool: the approved definition reduced to
    /// the members the pin covers, never the server's live text. `None` for an unknown
    /// tool, and for a stored definition that cannot be pinned, which a loaded Registry
    /// does not hold.
    #[must_use]
    pub fn approved_definition(&self, backend: &BackendName, tool: &ToolName) -> Option<Value> {
        pinned_members(&self.tool(backend, tool)?.definition).ok()
    }

    /// The tools of `backend` that `scope` covers, ordered by name. Empty for a scope that
    /// no tool has and for an unknown backend.
    #[must_use]
    pub fn tools_in_scope(&self, backend: &BackendName, scope: &ScopeName) -> Vec<&ToolEntry> {
        let Some(position) = self.index.backends_by_name.get(backend) else {
            return Vec::new();
        };
        let Some(entry) = self.file.backends.get(*position) else {
            return Vec::new();
        };
        let mut tools: Vec<&ToolEntry> = self
            .index
            .scopes
            .get(*position)
            .and_then(|scopes| scopes.get(scope))
            .into_iter()
            .flatten()
            .filter_map(|tool_position| entry.tools.get(*tool_position))
            .collect();
        tools.sort_by(|a, b| a.name.cmp(&b.name));
        tools
    }

    /// The scope that covers `tool` at `backend`. A tool is in exactly one scope.
    #[must_use]
    pub fn scope_of(&self, backend: &BackendName, tool: &ToolName) -> Option<&ScopeName> {
        self.tool(backend, tool).map(|entry| &entry.scope)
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

    /// The approver who is `person`, revoked or not.
    #[must_use]
    pub fn approver_by_person(&self, person: &PersonId) -> Option<&ApproverEntry> {
        self.index
            .approvers_by_person
            .get(person)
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
        let scheduled: BTreeSet<&PersonId> = match &entry.schedule {
            RotaSchedule::AlwaysOn(people) => people.iter().collect(),
            RotaSchedule::Shifts(shifts) => shifts
                .iter()
                .filter(|shift| shift.from <= at && at < shift.until)
                .map(|shift| &shift.person)
                .collect(),
        };
        scheduled
            .into_iter()
            .filter(|person| {
                self.approver_by_person(person)
                    .is_some_and(|approver| !approver.revoked)
            })
            .collect()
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
