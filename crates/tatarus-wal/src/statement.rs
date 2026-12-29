//! The statements the Receipt WAL stores.
//!
//! Each is a typed value, written as RFC 8785 canonical JSON, inside a DSSE
//! envelope whose payload type names the kind (Architecture specification,
//! "Dispatch and outcomes" and "No record, no action"). The node that writes
//! one signs it with its node audit key.
//!
//! A statement is read with the strict parser of `tatarus-canon`, and it is
//! accepted only if writing the value back out gives exactly the bytes that
//! were signed. A statement therefore has one byte representation: `null`
//! and an absent member, a different member order or a different spelling of
//! a number cannot give two byte strings for one statement.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, ParseAsError, canonical_bytes_of, parse_as};
use tatarus_core::{
    BackendName, Jti, KeyId, Namespace, OperationId, Outcome, PersonId, PodUid, ResourceUri,
    ScopeName, Sha256Digest, SpiffeId, Subject, TicketId, ToolName, Txn, UnixMillis, UserHandle,
};

/// The payload type of every kind of statement the WAL stores.
pub mod payload_type {
    /// A dispatch intent. The same string as
    /// `tatarus_trust::payload_type::DISPATCH_INTENT`, which a test checks.
    pub const DISPATCH_INTENT: &str = "application/vnd.tatarusgate.dispatch-intent.v1+json";
    /// The outcome that closes a dispatch intent.
    pub const DISPATCH_OUTCOME: &str = "application/vnd.tatarusgate.dispatch-outcome.v1+json";
    /// A record of one token the Token Service minted.
    pub const MINT_RECORD: &str = "application/vnd.tatarusgate.mint-record.v1+json";
    /// The use of an approval at the mint.
    pub const APPROVAL_USE: &str = "application/vnd.tatarusgate.approval-use.v1+json";
    /// A revocation entry the Revocation service accepted.
    pub const REVOCATION_ACCEPTED: &str = "application/vnd.tatarusgate.revocation-accepted.v1+json";

    /// The issuer-signed grant used to authorize an operation.
    pub const TASK_GRANT: &str = "application/vnd.tatarusgate.task-grant.v1+json";

    /// Every payload type the WAL stores.
    pub const ALL: [&str; 6] = [
        TASK_GRANT,
        DISPATCH_INTENT,
        DISPATCH_OUTCOME,
        MINT_RECORD,
        APPROVAL_USE,
        REVOCATION_ACCEPTED,
    ];
}

/// The largest statement payload, in bytes. The largest statement the
/// bounded types below allow is under 12 KiB.
pub const MAX_PAYLOAD_BYTES: usize = 16 * 1024;
/// The longest backend reference, in bytes.
pub const MAX_BACKEND_REFERENCE_LEN: usize = 256;
/// The most approvers one approval use may name.
pub const MAX_APPROVERS: usize = 8;
/// The most scopes one mint record may name.
pub const MAX_SCOPES: usize = 32;
/// The most policy bundles one dispatch intent may name.
pub const MAX_POLICY_BUNDLES: usize = 32;

/// The limits applied to a statement payload while it is parsed.
const PAYLOAD_LIMITS: Limits = Limits::new(MAX_PAYLOAD_BYTES, 8, 4096);

// ---- Kinds ---------------------------------------------------------------

/// The kind of a statement. It is determined by the envelope's payload type,
/// before the payload is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StatementKind {
    /// The signed grant for an operation.
    TaskGrant,
    /// A [`DispatchIntent`].
    DispatchIntent,
    /// A [`DispatchOutcome`].
    DispatchOutcome,
    /// A [`MintRecord`].
    MintRecord,
    /// An [`ApprovalUse`].
    ApprovalUse,
    /// A [`RevocationAccepted`].
    RevocationAccepted,
}

impl StatementKind {
    /// Every kind, for code that must cover all of them.
    pub const ALL: [Self; 6] = [
        Self::TaskGrant,
        Self::DispatchIntent,
        Self::DispatchOutcome,
        Self::MintRecord,
        Self::ApprovalUse,
        Self::RevocationAccepted,
    ];

    /// The payload type of statements of this kind.
    #[must_use]
    pub const fn payload_type(self) -> &'static str {
        match self {
            Self::TaskGrant => payload_type::TASK_GRANT,
            Self::DispatchIntent => payload_type::DISPATCH_INTENT,
            Self::DispatchOutcome => payload_type::DISPATCH_OUTCOME,
            Self::MintRecord => payload_type::MINT_RECORD,
            Self::ApprovalUse => payload_type::APPROVAL_USE,
            Self::RevocationAccepted => payload_type::REVOCATION_ACCEPTED,
        }
    }

    /// The kind whose payload type is `payload_type`, or `None` for a type
    /// the WAL does not store. The comparison is exact.
    #[must_use]
    pub fn from_payload_type(payload_type: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|kind| kind.payload_type() == payload_type)
    }

    /// The snake_case name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TaskGrant => "task_grant",
            Self::DispatchIntent => "dispatch_intent",
            Self::DispatchOutcome => "dispatch_outcome",
            Self::MintRecord => "mint_record",
            Self::ApprovalUse => "approval_use",
            Self::RevocationAccepted => "revocation_accepted",
        }
    }
}

impl fmt::Display for StatementKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

// ---- Bounded values ------------------------------------------------------

/// Why a bounded value was refused. Never carries the value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BoundError {
    /// The text is empty or longer than the type allows.
    #[error("the value has a length outside the allowed range")]
    Length,
    /// The text has a byte outside printable ASCII.
    #[error("the value has a character outside printable ASCII")]
    Characters,
    /// The collection has no member or too many.
    #[error("the collection has too few or too many members")]
    Count,
    /// The collection names one member twice.
    #[error("the collection names a member twice")]
    Duplicate,
}

/// The backend's own reference for an effect, such as a payment ID: 1 to 256
/// printable ASCII characters.
///
/// The reference comes from a backend, which is untrusted. The alphabet
/// keeps it safe to put in a log line, a receipt or an operator's terminal.
#[derive(Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct BackendReference(String);

impl BackendReference {
    /// Parses a reference.
    ///
    /// # Errors
    /// Returns [`BoundError`] when the text is empty, longer than
    /// [`MAX_BACKEND_REFERENCE_LEN`], or has a byte outside `0x20..=0x7e`.
    pub fn parse(text: &str) -> Result<Self, BoundError> {
        if text.is_empty() || text.len() > MAX_BACKEND_REFERENCE_LEN {
            return Err(BoundError::Length);
        }
        if !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            return Err(BoundError::Characters);
        }
        Ok(Self(text.to_owned()))
    }

    /// The reference as text.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for BackendReference {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BackendReference({:?})", self.0)
    }
}

impl TryFrom<String> for BackendReference {
    type Error = BoundError;
    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::parse(&text)
    }
}

impl From<BackendReference> for String {
    fn from(value: BackendReference) -> Self {
        value.0
    }
}

/// One approver of an [`ApprovalUse`]: the person and the key that signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approver {
    /// The person.
    pub person: PersonId,
    /// The key that signed the approval.
    pub key_id: KeyId,
}

/// The approvers of one approval: between one and [`MAX_APPROVERS`] distinct
/// people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "Vec<Approver>", into = "Vec<Approver>")]
pub struct Approvers(Vec<Approver>);

impl Approvers {
    /// Checks the approvers.
    ///
    /// # Errors
    /// Returns [`BoundError::Count`] for none or too many, and
    /// [`BoundError::Duplicate`] when one person is named twice. The
    /// two-person rules count people, so a person with two keys is one
    /// approver.
    pub fn new(approvers: Vec<Approver>) -> Result<Self, BoundError> {
        if approvers.is_empty() || approvers.len() > MAX_APPROVERS {
            return Err(BoundError::Count);
        }
        let people: BTreeSet<&PersonId> = approvers.iter().map(|a| &a.person).collect();
        if people.len() != approvers.len() {
            return Err(BoundError::Duplicate);
        }
        Ok(Self(approvers))
    }

    /// The approvers, in the order they were written.
    #[must_use]
    pub fn as_slice(&self) -> &[Approver] {
        &self.0
    }
}

impl TryFrom<Vec<Approver>> for Approvers {
    type Error = BoundError;
    fn try_from(approvers: Vec<Approver>) -> Result<Self, Self::Error> {
        Self::new(approvers)
    }
}

impl From<Approvers> for Vec<Approver> {
    fn from(value: Approvers) -> Self {
        value.0
    }
}

/// The scopes of a minted token: at most [`MAX_SCOPES`], in sorted order.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "BTreeSet<ScopeName>", into = "BTreeSet<ScopeName>")]
pub struct Scopes(BTreeSet<ScopeName>);

impl Scopes {
    /// Checks the scopes.
    ///
    /// # Errors
    /// Returns [`BoundError::Count`] for more than [`MAX_SCOPES`].
    pub fn new(scopes: BTreeSet<ScopeName>) -> Result<Self, BoundError> {
        if scopes.len() > MAX_SCOPES {
            return Err(BoundError::Count);
        }
        Ok(Self(scopes))
    }

    /// The scopes.
    #[must_use]
    pub fn as_set(&self) -> &BTreeSet<ScopeName> {
        &self.0
    }
}

impl TryFrom<BTreeSet<ScopeName>> for Scopes {
    type Error = BoundError;
    fn try_from(scopes: BTreeSet<ScopeName>) -> Result<Self, Self::Error> {
        Self::new(scopes)
    }
}

impl From<Scopes> for BTreeSet<ScopeName> {
    fn from(value: Scopes) -> Self {
        value.0
    }
}

/// The version of each policy bundle a decision used, by the namespace that
/// owns the bundle. The platform floor is owned by `platform`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    try_from = "BTreeMap<Namespace, u64>",
    into = "BTreeMap<Namespace, u64>"
)]
pub struct BundleVersions(BTreeMap<Namespace, u64>);

impl BundleVersions {
    /// Checks the versions.
    ///
    /// # Errors
    /// Returns [`BoundError::Count`] for none or more than
    /// [`MAX_POLICY_BUNDLES`]: a decision always used at least the platform
    /// floor.
    pub fn new(versions: BTreeMap<Namespace, u64>) -> Result<Self, BoundError> {
        if versions.is_empty() || versions.len() > MAX_POLICY_BUNDLES {
            return Err(BoundError::Count);
        }
        Ok(Self(versions))
    }

    /// Digest of the exact policy snapshot in the dispatch decision.
    #[must_use]
    pub fn digest(&self) -> Option<Sha256Digest> {
        canonical_bytes_of(self)
            .ok()
            .map(|bytes| tatarus_crypto::sha256(&bytes))
    }

    /// The versions.
    #[must_use]
    pub fn as_map(&self) -> &BTreeMap<Namespace, u64> {
        &self.0
    }
}

impl TryFrom<BTreeMap<Namespace, u64>> for BundleVersions {
    type Error = BoundError;
    fn try_from(versions: BTreeMap<Namespace, u64>) -> Result<Self, Self::Error> {
        Self::new(versions)
    }
}

impl From<BundleVersions> for BTreeMap<Namespace, u64> {
    fn from(value: BundleVersions) -> Self {
        value.0
    }
}

// ---- The statements ------------------------------------------------------

/// The authority presented to the Engine for a single operation.
/// The node attests to the evidence it used. The original issuer's proof
/// stays intact for independent verification against the signed Registry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantRecord {
    /// Operation this grant was used for.
    pub operation_id: OperationId,
    /// Gateway that verified the issuer.
    pub node: SpiffeId,
    /// When the grant was recorded.
    pub time: UnixMillis,
    /// Signed subject and issuer evidence.
    pub grant: tatarus_core::SignedTaskGrant,
}

impl GrantRecord {
    /// The same canonical subject digest that the Engine decided on.
    #[must_use]
    pub fn subject_digest(&self) -> Option<Sha256Digest> {
        canonical_bytes_of(&self.grant.subject)
            .ok()
            .map(|bytes| tatarus_crypto::sha256(&bytes))
    }

    /// Whether this record explains the grant on this exact intent.
    /// This join checks consistency. Issuer verification is independent.
    #[must_use]
    pub fn covers(&self, intent: &DispatchIntent) -> bool {
        let subject = &self.grant.subject;
        self.operation_id == intent.operation_id
            && self.node == intent.node
            && subject.txn == intent.txn
            && subject.sub == intent.sub
            && subject.actor == intent.actor
            && subject.issued_at <= self.time
            && self.time <= intent.time
            && intent.time < subject.expires_at
            && intent.task_grant_digest.is_some()
            && intent.task_grant_digest == self.subject_digest()
    }
}

/// What a gateway is about to do, written before the call leaves it.
///
/// The Engine writes the intent before it asks the Token Service for a token,
/// signed with the node's audit key. The key of an idempotency header is not
/// stored, only its digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchIntent {
    /// The ID that joins the intent, the mint record and the receipt.
    pub operation_id: OperationId,
    /// The enforcement point that writes the intent. It must be the workload
    /// that signs the statement.
    pub node: SpiffeId,
    /// When the intent was written.
    pub time: UnixMillis,
    /// The delegation tree the call belongs to.
    pub txn: Txn,
    /// The originating principal.
    pub sub: Subject,
    /// The workload that made the call.
    pub actor: SpiffeId,
    /// The Registry entry of the target.
    pub backend: BackendName,
    /// The tool called.
    pub tool: ToolName,
    /// The target's resource URI.
    pub target: ResourceUri,
    /// The digest of the canonical request that will be sent.
    pub request_digest: Sha256Digest,
    /// The digest of the idempotency key, if the request has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idempotency_key_digest: Option<Sha256Digest>,
    /// The digest of the tool definition the call was checked against.
    pub tool_pin: Sha256Digest,
    /// The version of the Registry entry the decision used.
    pub registry_version: u64,
    /// The versions of the policy bundles the decision used.
    pub policy_bundle_versions: BundleVersions,
    /// The sequence number of the revocation list the node held.
    pub revocation_seq: u64,
    /// When the call must have ended. An intent with no outcome is reported
    /// five minutes after this.
    pub call_deadline: UnixMillis,
    /// Whether the call is high-impact.
    pub high_impact: bool,
    /// Canonical digest of the signed grant recorded before this operation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub task_grant_digest: Option<Sha256Digest>,
    /// The digest H of the approved request, if the call was approved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_h: Option<Sha256Digest>,
}

/// How an unknown outcome was resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Resolution {
    /// The stored request was sent again with the same idempotency key.
    Resend,
    /// The backend was asked what became of the idempotency key.
    StatusLookup,
    /// A person decided, with the receipt in hand. The statement is
    /// written by a workload that may record a person's decision, and not
    /// by an enforcement point.
    Person,
}

/// How a dispatched call ended. It closes the intent with the same operation
/// ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DispatchOutcome {
    /// The intent this closes.
    pub operation_id: OperationId,
    /// The workload that writes the outcome: the enforcement point that
    /// dispatched the call, or for a person's decision the workload that
    /// records it.
    pub node: SpiffeId,
    /// When the outcome was recorded.
    pub time: UnixMillis,
    /// How the call ended.
    pub outcome: Outcome,
    /// The backend's own reference for the effect, where the tool returned
    /// one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend_reference: Option<BackendReference>,
    /// Whether the response was withheld from the caller. A committed action
    /// whose response was withheld is recorded as both.
    pub response_withheld: bool,
    /// How an earlier unknown outcome was resolved, if this outcome is the
    /// resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resolved_by: Option<Resolution>,
}

impl DispatchOutcome {
    /// Whether the statement records what a person decided became of the
    /// call, and not what an enforcement point saw.
    ///
    /// The difference is who may say it. An enforcement point says what
    /// became of a call it dispatched: how the dispatch ended, and what a
    /// re-send or a status call found (Architecture specification,
    /// "Resolving an unknown outcome"). A person's decision is recorded,
    /// for any operation, by a workload that is granted to record one
    /// ([`crate::WalAccess::allow_resolver`]).
    #[must_use]
    pub const fn is_persons_decision(&self) -> bool {
        matches!(self.resolved_by, Some(Resolution::Person))
    }
}

/// The kind of mint a [`MintRecord`] records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MintKind {
    /// A token minted by an exchange (RFC 8693).
    Exchange,
    /// A token renewed within the tree's window.
    Renewal,
    /// A call handle for a sandboxed server.
    CallHandle,
    /// A token for sending a stored request again.
    Resend,
    /// A token for the status tool alone.
    StatusLookup,
}

/// One token the Token Service minted. It is written before the token is
/// issued, so a token that exists always has a record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MintRecord {
    /// The operation the token is for, when the call is dispatched. It joins
    /// the mint to the intent and the receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    /// The token's `jti`.
    pub jti: Jti,
    /// The delegation tree.
    pub txn: Txn,
    /// The Token Service instance that minted the token. It must be the
    /// workload that signs the statement.
    pub node: SpiffeId,
    /// When the token was minted.
    pub time: UnixMillis,
    /// The kind of mint.
    pub kind: MintKind,
    /// The originating principal.
    pub sub: Subject,
    /// The actor of the token: the verified caller.
    pub actor: SpiffeId,
    /// The one backend the token is for.
    pub audience: ResourceUri,
    /// What the token allows at that backend.
    pub scope: Scopes,
    /// The delegations to other agents the token still allows.
    pub hops_left: u8,
    /// The digest H of the approved request, on a token minted for an
    /// approved call.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approval_h: Option<Sha256Digest>,
    /// The digest of the canonical request, where the mint is for one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_digest: Option<Sha256Digest>,
}

/// The use of an approval at the mint: which approvers, for which request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApprovalUse {
    /// The ticket.
    pub ticket_id: TicketId,
    /// The digest H the approvers signed.
    pub h: Sha256Digest,
    /// The delegation tree.
    pub txn: Txn,
    /// Who approved.
    pub approvers: Approvers,
    /// When the approval was used.
    pub time: UnixMillis,
    /// The operation the approval was used for.
    pub operation_id: OperationId,
}

/// What a revocation entry names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "id", rename_all = "snake_case")]
pub enum RevocationTarget {
    /// A delegation tree.
    Txn(Txn),
    /// A workload.
    Workload(SpiffeId),
    /// One pod instance of a workload.
    PodInstance(PodUid),
    /// A user.
    User(UserHandle),
    /// A tool.
    Tool(ToolName),
    /// A backend.
    Backend(BackendName),
    /// A tenant.
    Tenant(Namespace),
}

/// A revocation entry the Revocation service accepted, written before the
/// acknowledgement is returned.
///
/// When the database is down the entry is accepted into the WAL alone, and
/// the acknowledgement says so with `stored_in_database: false`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RevocationAccepted {
    /// The digest of the signed revocation entry.
    pub entry_digest: Sha256Digest,
    /// The sequence number the entry has in the revocation list.
    pub sequence: u64,
    /// What the entry revokes.
    pub target: RevocationTarget,
    /// When the entry was accepted.
    pub time: UnixMillis,
    /// Whether the database has stored the entry yet.
    pub stored_in_database: bool,
}

/// What a statement is about, for the rule that a WAL holds one statement of
/// a kind for each subject (Architecture specification, "No record, no
/// action"; record 0010).
///
/// Two statements with the same key and different digests contradict each
/// other, and a replica refuses the second. A retry of a write is the same
/// bytes and so the same digest, which is not a contradiction.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum StatementKey {
    /// The signed grant for an operation.
    TaskGrant(OperationId),
    /// The dispatch intent of an operation.
    Intent(OperationId),
    /// An outcome of an operation: the one its dispatch ended with, or one
    /// that resolves an earlier `unknown`. There are three ways to resolve
    /// one and they are tried in order, so each has its own key: a re-send
    /// that itself ends `unknown` does not stop a person from deciding.
    Outcome {
        /// The operation.
        operation_id: OperationId,
        /// How the statement resolves an earlier outcome, if it does.
        resolved_by: Option<Resolution>,
    },
    /// The mint of one token.
    Mint(Jti),
    /// The use of an approval for an operation.
    ApprovalUse(OperationId),
    /// The acceptance of one revocation entry, as the database had or had
    /// not stored it.
    Revocation {
        /// The digest of the signed entry.
        entry_digest: Sha256Digest,
        /// Whether the database had stored the entry.
        stored_in_database: bool,
    },
}

// ---- The typed union -----------------------------------------------------

/// Why a statement payload could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatementError {
    /// The payload is not strict JSON of the statement's shape.
    #[error("the payload is not a statement of this kind")]
    Parse(#[from] ParseAsError),
    /// The payload is JSON of the right shape that is not written in RFC 8785
    /// canonical form, or that has an optional member written as `null`.
    #[error("the payload is not in canonical form")]
    NotCanonical,
    /// The statement cannot be written as canonical JSON.
    #[error("the statement cannot be written as canonical JSON")]
    Encode,
}

/// A statement of any kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Statement {
    /// The signed grant for an operation.
    TaskGrant(Box<GrantRecord>),
    /// See [`DispatchIntent`].
    Intent(DispatchIntent),
    /// See [`DispatchOutcome`].
    Outcome(DispatchOutcome),
    /// See [`MintRecord`].
    Mint(MintRecord),
    /// See [`ApprovalUse`].
    ApprovalUse(ApprovalUse),
    /// See [`RevocationAccepted`].
    RevocationAccepted(RevocationAccepted),
}

fn parse_exact<T: DeserializeOwned + Serialize>(payload: &[u8]) -> Result<T, StatementError> {
    let value: T = parse_as(payload, &PAYLOAD_LIMITS)?;
    // The bytes a signature covers must be the one spelling of the value.
    match canonical_bytes_of(&value) {
        Ok(again) if again == payload => Ok(value),
        Ok(_) | Err(_) => Err(StatementError::NotCanonical),
    }
}

impl Statement {
    /// Reads the payload of a statement of `kind`.
    ///
    /// # Errors
    /// Returns [`StatementError`] when the payload is not strict JSON of that
    /// kind's shape, has an unknown member, or is not in canonical form.
    pub fn parse(kind: StatementKind, payload: &[u8]) -> Result<Self, StatementError> {
        Ok(match kind {
            StatementKind::TaskGrant => Self::TaskGrant(parse_exact(payload)?),
            StatementKind::DispatchIntent => Self::Intent(parse_exact(payload)?),
            StatementKind::DispatchOutcome => Self::Outcome(parse_exact(payload)?),
            StatementKind::MintRecord => Self::Mint(parse_exact(payload)?),
            StatementKind::ApprovalUse => Self::ApprovalUse(parse_exact(payload)?),
            StatementKind::RevocationAccepted => Self::RevocationAccepted(parse_exact(payload)?),
        })
    }

    /// The RFC 8785 canonical bytes of the statement: the payload that is
    /// signed.
    ///
    /// # Errors
    /// Returns [`StatementError::Encode`] when a number cannot be written
    /// exactly, for example a version above 2^53 - 1, and
    /// [`StatementError::NotCanonical`] when the bytes are larger than
    /// [`MAX_PAYLOAD_BYTES`], so that nothing is signed that no replica
    /// would read.
    pub fn canonical_payload(&self) -> Result<Vec<u8>, StatementError> {
        let bytes = match self {
            Self::TaskGrant(s) => canonical_bytes_of(s),
            Self::Intent(s) => canonical_bytes_of(s),
            Self::Outcome(s) => canonical_bytes_of(s),
            Self::Mint(s) => canonical_bytes_of(s),
            Self::ApprovalUse(s) => canonical_bytes_of(s),
            Self::RevocationAccepted(s) => canonical_bytes_of(s),
        }
        .map_err(|_| StatementError::Encode)?;
        if bytes.len() > MAX_PAYLOAD_BYTES
            || (matches!(self, Self::TaskGrant(_))
                && tatarus_canon::parse(&bytes, &PAYLOAD_LIMITS).is_err())
        {
            return Err(StatementError::NotCanonical);
        }
        Ok(bytes)
    }

    /// The kind of the statement.
    #[must_use]
    pub const fn kind(&self) -> StatementKind {
        match self {
            Self::TaskGrant(_) => StatementKind::TaskGrant,
            Self::Intent(_) => StatementKind::DispatchIntent,
            Self::Outcome(_) => StatementKind::DispatchOutcome,
            Self::Mint(_) => StatementKind::MintRecord,
            Self::ApprovalUse(_) => StatementKind::ApprovalUse,
            Self::RevocationAccepted(_) => StatementKind::RevocationAccepted,
        }
    }

    /// The operation the statement belongs to, where it names one.
    #[must_use]
    pub fn operation_id(&self) -> Option<&OperationId> {
        match self {
            Self::TaskGrant(s) => Some(&s.operation_id),
            Self::Intent(s) => Some(&s.operation_id),
            Self::Outcome(s) => Some(&s.operation_id),
            Self::Mint(s) => s.operation_id.as_ref(),
            Self::ApprovalUse(s) => Some(&s.operation_id),
            Self::RevocationAccepted(_) => None,
        }
    }

    /// The key under which a replica holds exactly one statement.
    #[must_use]
    pub fn key(&self) -> StatementKey {
        match self {
            Self::TaskGrant(s) => StatementKey::TaskGrant(s.operation_id.clone()),
            Self::Intent(s) => StatementKey::Intent(s.operation_id.clone()),
            Self::Outcome(s) => StatementKey::Outcome {
                operation_id: s.operation_id.clone(),
                resolved_by: s.resolved_by,
            },
            Self::Mint(s) => StatementKey::Mint(s.jti.clone()),
            Self::ApprovalUse(s) => StatementKey::ApprovalUse(s.operation_id.clone()),
            Self::RevocationAccepted(s) => StatementKey::Revocation {
                entry_digest: s.entry_digest,
                stored_in_database: s.stored_in_database,
            },
        }
    }

    /// The token ID, for a mint record.
    #[must_use]
    pub fn jti(&self) -> Option<&Jti> {
        match self {
            Self::Mint(s) => Some(&s.jti),
            Self::TaskGrant(_)
            | Self::Intent(_)
            | Self::Outcome(_)
            | Self::ApprovalUse(_)
            | Self::RevocationAccepted(_) => None,
        }
    }

    /// When the writer says the statement was made.
    #[must_use]
    pub const fn time(&self) -> UnixMillis {
        match self {
            Self::TaskGrant(s) => s.time,
            Self::Intent(s) => s.time,
            Self::Outcome(s) => s.time,
            Self::Mint(s) => s.time,
            Self::ApprovalUse(s) => s.time,
            Self::RevocationAccepted(s) => s.time,
        }
    }

    /// The workload the statement says wrote it, where it says. A replica
    /// requires it to be the workload whose key signed the statement.
    #[must_use]
    pub fn node(&self) -> Option<&SpiffeId> {
        match self {
            Self::TaskGrant(s) => Some(&s.node),
            Self::Intent(s) => Some(&s.node),
            Self::Outcome(s) => Some(&s.node),
            Self::Mint(s) => Some(&s.node),
            Self::ApprovalUse(_) | Self::RevocationAccepted(_) => None,
        }
    }

    /// Whether the statement requires high-impact custody checks.
    ///
    /// An approval on an intent cannot be downgraded by clearing the
    /// high-impact flag. An approval use is for a high-impact
    /// action by definition. A mint is high-impact when it carries an
    /// approval: a high-impact call is approved before it is minted for, and
    /// a mint for a call that needed no approval is not decided on the
    /// strength of the key. Outcomes and revocations are not: an outcome
    /// closes what an intent opened, and a kill must always be recordable.
    #[must_use]
    pub fn is_high_impact(&self) -> bool {
        match self {
            Self::Intent(s) => s.high_impact || s.approval_h.is_some(),
            Self::TaskGrant(_) | Self::ApprovalUse(_) => true,
            Self::Mint(s) => s.approval_h.is_some(),
            Self::Outcome(_) | Self::RevocationAccepted(_) => false,
        }
    }
}
