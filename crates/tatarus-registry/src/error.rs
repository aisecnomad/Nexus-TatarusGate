//! Why a Registry file was refused.

use std::fmt;

use serde::{Deserialize, Serialize};
use tatarus_canon::ParseAsError;
#[cfg(unix)]
use tatarus_trust::RollbackError;
use tatarus_trust::StatementError;

use crate::pin::PinError;

/// The kind of entry an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EntryKind {
    /// An agent.
    Agent,
    /// An edge.
    Edge,
    /// A backend (tool server).
    Backend,
    /// A third-party-hosted MCP server on the `remote_saas_mcp` track.
    RemoteSaasMcp,
    /// A route.
    Route,
    /// An approver.
    Approver,
    /// An approver group.
    Group,
    /// A rota.
    Rota,
}

impl EntryKind {
    /// The name of the kind, as the file's member names it.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Edge => "edge",
            Self::Backend => "backend",
            Self::RemoteSaasMcp => "remote_saas_mcp",
            Self::Route => "route",
            Self::Approver => "approver",
            Self::Group => "group",
            Self::Rota => "rota",
        }
    }
}

impl fmt::Display for EntryKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Which of a tool's two helper tools an error is about.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Helper {
    /// The tool that previews what the tool would change.
    Preview,
    /// The tool that says what became of an idempotency key.
    Status,
}

impl fmt::Display for Helper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Preview => "preview",
            Self::Status => "status",
        })
    }
}

/// A text member that is checked for length and alphabet.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextField {
    /// A backend's `address`.
    Address,
    /// An edge's `issuer`.
    Issuer,
    /// One of an edge's `client_ids`.
    ClientId,
    /// A tool's `record_argument`.
    RecordArgument,
    /// A tool's `idempotency_key_argument`.
    IdempotencyKeyArgument,
    /// A tool's cumulative-limit `argument`.
    LimitArgument,
    /// A credential's `rp_id`.
    RpId,
}

impl fmt::Display for TextField {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Address => "address",
            Self::Issuer => "issuer",
            Self::ClientId => "client_id",
            Self::RecordArgument => "record_argument",
            Self::IdempotencyKeyArgument => "idempotency_key_argument",
            Self::LimitArgument => "cumulative_limit argument",
            Self::RpId => "rp_id",
        })
    }
}

/// A rule of the Registry that a file breaks. Every field is an identifier that has been
/// parsed already, so a message never echoes free text from the file.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ValidationError {
    /// Workflow authority needs a dedicated key, review and registered field mappings.
    #[error("invalid task-grant workflow or provenance mapping")]
    InvalidWorkflow,
    /// A reviewer may not sign a file registering their own workflow.
    #[error("a workflow author or operator signed the Registry")]
    WorkflowSelfReview,
    /// Stage-two assurance validation rejects a grant that the runtime gate
    /// would refuse. Activation follows the one-release-cycle migration.
    #[error("assurance grant {subject} refused: {reason:?}")]
    AssuranceGrant {
        /// Agent/route/backend/tool path in the signed file.
        subject: String,
        /// The same denial the first-step runtime gate and lint report.
        reason: crate::assurance::AssuranceDeny,
    },
    /// The bounded read profile requires an idempotent, non-sensitive
    /// internal read on a non-agentic first-party backend.
    #[error("backend {backend} tool {tool}: ineligible for batched reads")]
    InvalidBatchedReads {
        /// Backend containing the declaration.
        backend: String,
        /// Tool claiming read eligibility.
        tool: String,
    },
    /// An undo declaration must identify a distinct write tool of this backend.
    #[error(
        "backend {backend} tool {tool}: undo_tool must name another write tool of the same backend"
    )]
    InvalidUndoTool {
        /// Backend containing the declaration.
        backend: String,
        /// Tool claiming an undo capability.
        tool: String,
    },
    /// The `schema` member is not `tatarusgate/registry/v1`.
    #[error("the registry has an unknown schema")]
    Schema,
    /// Two entries of one kind have the same name.
    #[error("two {kind} entries are named {name}")]
    DuplicateName {
        /// The kind of entry.
        kind: EntryKind,
        /// The name.
        name: String,
    },
    /// Two tools of one backend have the same name.
    #[error("backend {backend} has two tools named {tool}")]
    DuplicateTool {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// An agent, an edge and a backend share a name. A name identifies one entry in tokens
    /// and in receipts.
    #[error("an agent, an edge or a backend share the name {name}")]
    NameShared {
        /// The name.
        name: String,
    },
    /// Two entries have one SPIFFE ID. An identity must name exactly one entry.
    #[error("the SPIFFE ID {id} belongs to more than one entry")]
    SpiffeIdShared {
        /// The SPIFFE ID.
        id: String,
    },
    /// An agent and a backend, or two of one kind, have one resource. A token audience must
    /// name exactly one entry.
    #[error("the resource {resource} is the audience of more than one entry")]
    ResourceShared {
        /// The resource.
        resource: String,
    },
    /// An entry's SPIFFE ID is not in the file's trust domain.
    #[error("{kind} {name}: the SPIFFE ID is outside the trust domain")]
    SpiffeIdOutsideTrustDomain {
        /// The kind of entry.
        kind: EntryKind,
        /// The entry.
        name: String,
    },
    /// An entry's SPIFFE ID does not have the form `/ns/<namespace>/sa/<account>`, so it
    /// names no tenant.
    #[error("{kind} {name}: the SPIFFE ID names no namespace")]
    SpiffeIdWithoutNamespace {
        /// The kind of entry.
        kind: EntryKind,
        /// The entry.
        name: String,
    },
    /// A backend's namespace is not the namespace of its SPIFFE ID.
    #[error("backend {name}: the namespace differs from the namespace of its SPIFFE ID")]
    NamespaceMismatch {
        /// The backend.
        name: String,
    },
    /// An entry is in a namespace that the platform reserves.
    #[error("{kind} {name}: the namespace is reserved")]
    ReservedNamespace {
        /// The kind of entry.
        kind: EntryKind,
        /// The entry.
        name: String,
    },
    /// A tool's pin is not in the current scheme.
    #[error("backend {backend} tool {tool}: the pin is not in the current scheme")]
    ToolPinScheme {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// A backend's instruction pin is not in the current scheme.
    #[error("backend {backend}: the instruction pin is not in the current scheme")]
    InstructionsPinScheme {
        /// The backend.
        backend: String,
    },
    /// A tool's stored definition cannot be pinned.
    #[error("backend {backend} tool {tool}: the definition cannot be pinned: {source}")]
    DefinitionNotPinnable {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
        /// Why not.
        #[source]
        source: PinError,
    },
    /// A tool's pin is not the digest of its stored definition.
    #[error("backend {backend} tool {tool}: the pin is not the digest of the definition")]
    PinMismatch {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// A tool's stored definition has another name than the entry.
    #[error("backend {backend} tool {tool}: the definition has another name")]
    DefinitionNameMismatch {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// A destructive tool shares its scope with another tool. A destructive tool has a
    /// scope of its own (Architecture specification, "Delegation", exchange rule 11). A tool
    /// that records no effect is destructive.
    #[error("backend {backend} scope {scope}: a destructive tool shares the scope")]
    DestructiveToolSharesScope {
        /// The backend.
        backend: String,
        /// The scope.
        scope: String,
    },
    /// A tool names a preview or status tool that is not a tool of the same backend.
    #[error("backend {backend} tool {tool}: the {helper_kind} tool does not exist")]
    HelperToolMissing {
        /// The backend.
        backend: String,
        /// The tool that names the helper.
        tool: String,
        /// Which helper.
        helper_kind: Helper,
    },
    /// A tool names a preview or status tool whose effect is not read-only. A tool that
    /// records no effect is destructive.
    #[error("backend {backend} tool {tool}: the {helper_kind} tool is not read-only")]
    HelperToolNotReadOnly {
        /// The backend.
        backend: String,
        /// The tool that names the helper.
        tool: String,
        /// Which helper.
        helper_kind: Helper,
    },
    /// A tool names itself as its preview or status tool.
    #[error("backend {backend} tool {tool}: the {helper_kind} tool is the tool itself")]
    HelperToolIsSelf {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
        /// Which helper.
        helper_kind: Helper,
    },
    /// A tool in a class that needs a preview names no preview tool and does not say that
    /// the server previews or that it does not. "No preview is stated, never implied"
    /// (Architecture specification, "Preview and change control").
    #[error("backend {backend} tool {tool}: no preview is stated")]
    PreviewNotStated {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// A tool names a preview tool and also declares that it has no preview.
    #[error("backend {backend} tool {tool}: it names a preview tool and declares none")]
    PreviewContradiction {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// A cumulative limit has a window of no length, which would reset the total at every
    /// call.
    #[error("backend {backend} tool {tool}: the cumulative limit has no window")]
    LimitWindowEmpty {
        /// The backend.
        backend: String,
        /// The tool.
        tool: String,
    },
    /// A text member is empty, too long or has a character outside its alphabet.
    #[error("{field} of {entry} is not acceptable")]
    InvalidText {
        /// Which member.
        field: TextField,
        /// The entry it belongs to.
        entry: String,
    },
    /// An agent's hop budget is above the platform ceiling.
    #[error("agent {agent}: the hop budget {recorded} is above the ceiling")]
    HopBudgetAboveCeiling {
        /// The agent.
        agent: String,
        /// The recorded budget.
        recorded: u8,
    },
    /// An agent's taint window is shorter than the platform baseline.
    #[error("agent {agent}: the taint window of {recorded_secs} seconds is below the baseline")]
    TaintWindowBelowBaseline {
        /// The agent.
        agent: String,
        /// The recorded window in seconds.
        recorded_secs: u64,
    },
    /// An agent's grant names a backend that does not exist.
    #[error("agent {agent}: the grant names the unknown backend {backend}")]
    GrantUnknownBackend {
        /// The agent.
        agent: String,
        /// The backend.
        backend: String,
    },
    /// An agent's grant names a scope that no tool of the backend has.
    #[error("agent {agent}: the grant names the unknown scope {scope} of backend {backend}")]
    GrantUnknownScope {
        /// The agent.
        agent: String,
        /// The backend.
        backend: String,
        /// The scope.
        scope: String,
    },
    /// An agent's `may_delegate_to` names an entry that is not an agent.
    #[error("agent {agent}: it may delegate to the unknown agent {target}")]
    UnknownDelegate {
        /// The agent.
        agent: String,
        /// The target.
        target: String,
    },
    /// An edge's `may_start` names an entry that is not an agent.
    #[error("edge {edge}: it may start a root toward the unknown agent {target}")]
    UnknownStartTarget {
        /// The edge.
        edge: String,
        /// The target.
        target: String,
    },
    /// A route reaches a backend that does not exist.
    #[error("route {route}: the backend {backend} does not exist")]
    RouteBackendMissing {
        /// The route.
        route: String,
        /// The backend.
        backend: String,
    },
    /// A route's `behaviour` sets no threshold, or one that is zero or above
    /// its ceiling.
    #[error("route {route}: {member} is empty or outside its bounds")]
    InvalidRouteBehaviour {
        /// The route.
        route: String,
        /// The member that broke the rule.
        member: &'static str,
    },
    /// A route is in another namespace than the backend it reaches.
    #[error("route {route}: it is in another namespace than backend {backend}")]
    RouteNamespaceMismatch {
        /// The route.
        route: String,
        /// The backend.
        backend: String,
    },
    /// An approver has no credential, and so can sign nothing.
    #[error("approver {person} has no credential")]
    ApproverWithoutCredential {
        /// The person.
        person: String,
    },
    /// An approver has a credential whose key is not ES256.
    #[error("approver {person} has a credential that is not ES256")]
    CredentialNotEs256 {
        /// The person.
        person: String,
    },
    /// A credential ID is held by more than one credential.
    #[error("approver {person} has a credential ID that is already in use")]
    CredentialIdShared {
        /// The second holder.
        person: String,
    },
    /// A credential key is held by more than one credential.
    #[error("approver {person} has a credential key that is already in use")]
    CredentialKeyShared {
        /// The second holder.
        person: String,
    },
    /// An approver names a user handle that another approver already names. Two person
    /// identifiers for one user would let one human count as two approvers.
    #[error("approver {person}: the user handle belongs to another approver")]
    ApproverUserShared {
        /// The second approver to name the handle.
        person: String,
    },
    /// A group names a person who is not an approver.
    #[error("group {group}: the member {person} is not an approver")]
    GroupUnknownPerson {
        /// The group.
        group: String,
        /// The person.
        person: String,
    },
    /// A group names one person twice. A group's size is the number of its members, and a
    /// repeated entry would make one person count as two.
    #[error("group {group}: the member {person} is listed more than once")]
    GroupDuplicateMember {
        /// The group.
        group: String,
        /// The person.
        person: String,
    },
    /// A rota names a person who is not an approver.
    #[error("rota {rota}: {person} is not an approver")]
    RotaUnknownPerson {
        /// The rota.
        rota: String,
        /// The person.
        person: String,
    },
    /// A shift ends at or before the moment it starts.
    #[error("rota {rota}: a shift of {person} is empty")]
    ShiftEmpty {
        /// The rota.
        rota: String,
        /// The person.
        person: String,
    },
    /// A `remote_saas_mcp` entry's pinned origin is not a valid `https://<dns-name>[:<port>]`
    /// origin without path, query, fragment, userinfo, or IP literal (`SUP-046`).
    #[error("remote_saas_mcp {name}: pinned origin must be a valid HTTPS DNS origin")]
    RemoteOriginInvalid {
        /// The remote server name.
        name: String,
    },
    /// A `remote_saas_mcp` entry lacks both a pinned TLS public key digest and a pinned
    /// OAuth issuer (`SUP-046`).
    #[error(
        "remote_saas_mcp {name}: requires a pinned TLS public key digest or a pinned OAuth issuer"
    )]
    RemotePinMissing {
        /// The remote server name.
        name: String,
    },
    /// A `remote_saas_mcp` entry's pinned OAuth issuer is not an HTTPS DNS URL (`SUP-046`).
    #[error("remote_saas_mcp {name}: pinned OAuth issuer must use HTTPS with a DNS host")]
    RemoteOAuthIssuerInvalid {
        /// The remote server name.
        name: String,
    },
    /// A `remote_saas_mcp` entry's token audience URI does not belong to its pinned origin.
    #[error("remote_saas_mcp {name}: resource URI does not belong to its pinned origin")]
    RemoteResourceOriginMismatch {
        /// The remote server name.
        name: String,
    },
    /// A `remote_saas_mcp` entry was granted Trust Tier 0 or 1; only Tier 2 or 3 is allowed (`SUP-050`).
    #[error("remote_saas_mcp {name}: trust tier {tier} is forbidden; only tier 2 or 3 is allowed")]
    RemoteTrustTierTooHigh {
        /// The remote server name.
        name: String,
        /// The forbidden tier (0 or 1).
        tier: u8,
    },
    /// A tool on a `remote_saas_mcp` entry was granted Zone 1 or Zone 2 output; everything a
    /// remote server returns must be Zone 3 (`SUP-051`).
    #[error("remote_saas_mcp {name}, tool {tool}: output zone must be Zone 3")]
    RemoteOutputZoneNotZone3 {
        /// The remote server name.
        name: String,
        /// The tool name.
        tool: String,
    },
    /// An entry's `review.review_due_at` exceeds [`crate::MAX_REVIEW_WINDOW_DAYS`] past
    /// `generated_at` (`AG-AUD-007`).
    #[error("{kind} {name}: review_due_at exceeds maximum review window of {max_days} days")]
    ReviewWindowTooLong {
        /// The kind of entry.
        kind: EntryKind,
        /// The entry name.
        name: String,
        /// Maximum allowed horizon in days.
        max_days: u64,
    },
}

/// Why a Registry file was not loaded. Every variant is a refusal: nothing is partly
/// loaded.
#[derive(Debug, thiserror::Error)]
pub enum RegistryError {
    /// The envelope bytes are not a strict JSON DSSE envelope within the size limit.
    #[error("the envelope could not be read: {0}")]
    Envelope(#[from] ParseAsError),
    /// The signatures, the payload type or the payload were refused: too few reviewers,
    /// another payload type, a payload that is not canonical JSON of a Registry file.
    #[error("the statement was refused: {0}")]
    Statement(#[from] StatementError),
    /// Reading the payload and writing it again gives other bytes than were signed. The
    /// file spells something in two ways that mean the same to the reader, such as an
    /// explicit `null` for an absent member, or has a member the reader drops.
    #[error("the signed bytes are not the canonical form of the registry they describe")]
    NotExact,
    /// The file's trust domain is not the trust domain of the pinned roots.
    #[error("the registry is for another trust domain than the pinned roots")]
    TrustDomain,
    /// The file breaks a rule of the Registry.
    #[error("the registry breaks a rule: {0}")]
    Invalid(#[from] ValidationError),
    /// The version guard refused the version: a rollback, a second document with the same
    /// version, or a guard that cannot write.
    #[cfg(unix)]
    #[error("the version guard refused the registry: {0}")]
    Version(#[from] RollbackError),
}
