//! Task authority (ADR 0030). These are wire types. Only a verifier that
//! checks the signed Registry, issuer evidence and validity interval can turn
//! a statement into a decision input.

use serde::{Deserialize, Serialize};

use crate::{
    ActionClass, ActionClasses, BackendName, PersonId, Sha256Digest, SpiffeId, Subject, TicketId,
    ToolName, Txn, UnixMillis,
};

/// Tool names are local to a backend. A class selector spans backends and
/// therefore requires an explicit owner's signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantSelector {
    /// One exact tool.
    Tool {
        /// Registry backend.
        backend: BackendName,
        /// Local tool name.
        tool: ToolName,
    },
    /// Every tool with this Registry classification.
    Class(ActionClass),
}

/// A restriction on a single argument. Equality values are canonical JSON
/// strings, so a JSON number and a string containing its digits stay distinct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantBound {
    /// Equality to one RFC 8785 value.
    Equals(String),
    /// Membership in a non-empty list of RFC 8785 values.
    OneOf(Vec<String>),
    /// Cumulative spend, including the proposed call.
    MaxMinorUnits {
        /// Greatest permitted total.
        max: u64,
        /// Duration of the accounting window in milliseconds.
        window_ms: u64,
    },
    /// Deliberately permit every value for the named argument.
    Unbounded,
}

/// Every matching clause must hold.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantClause {
    /// What the clause applies to.
    pub selector: GrantSelector,
    /// Exact argument name.
    pub argument: String,
    /// Restriction on the argument.
    pub bound: GrantBound,
}

impl GrantClause {
    /// Whether a Registry-resolved call must satisfy this clause.
    #[must_use]
    pub fn matches(&self, backend: &BackendName, tool: &ToolName, classes: &ActionClasses) -> bool {
        match &self.selector {
            GrantSelector::Tool {
                backend: b,
                tool: t,
            } => backend == b && tool == t,
            GrantSelector::Class(class) => classes.contains(*class),
        }
    }
}

/// Origins the system of record may attest for a structured field. Free text
/// and model-generated values have no representation here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FieldOrigin {
    /// Structured field completed by the authenticated person.
    Person,
    /// Field maintained by the system of record.
    SystemOfRecord,
}

/// Evidence for the clause at the same position in a workflow grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GrantSource {
    /// Reviewed structured field name.
    pub field: String,
    /// Who supplied it, attested by the system of record.
    pub origin: FieldOrigin,
}

/// The authority that issued a grant.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantIssuer {
    /// The task owner's Registry person identifier.
    Owner(PersonId),
    /// A registered workflow with independently attested input fields.
    Workflow {
        /// Exact workflow identity.
        workflow: SpiffeId,
        /// Digest of the source record.
        record: Sha256Digest,
        /// One source for each clause in order.
        sources: Vec<GrantSource>,
    },
}

/// A task grant's signature subject. Its RFC 8785 digest identifies this
/// grant, independently of the encoding of a signature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskGrant {
    /// Exact delegation tree.
    pub txn: Txn,
    /// Authenticated subject of that tree.
    pub sub: Subject,
    /// Workload allowed to use this grant.
    pub actor: SpiffeId,
    /// Signed Registry snapshot that defines the issuer and selector scope.
    pub registry_digest: Sha256Digest,
    /// Who issued the grant and on what basis.
    pub issuer: GrantIssuer,
    /// Inclusive start.
    pub issued_at: UnixMillis,
    /// Exclusive deadline.
    pub expires_at: UnixMillis,
    /// Unique grant ticket identifier.
    pub nonce: TicketId,
    /// An empty list authorizes no writes.
    pub clauses: Vec<GrantClause>,
}

/// Evidence carried with the grant for independent verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum GrantProof {
    /// Owner WebAuthn ceremony over this grant's digest.
    Owner {
        /// Random server challenge identifier.
        challenge_id: [u8; 32],
        /// Registered WebAuthn credential.
        credential_id: String,
        /// Signed authenticator data.
        authenticator_data: Vec<u8>,
        /// Original signed client data.
        client_data_json: Vec<u8>,
        /// Authenticator signature.
        signature: Vec<u8>,
    },
    /// Both signatures cover the entire subject with distinct domain tags.
    Workflow {
        /// Signature from the system that owns the structured record.
        provenance: Vec<u8>,
        /// Signature from the registered workflow.
        signature: Vec<u8>,
    },
}

/// A signed statement for transport and the Receipt WAL. Possession of
/// these bytes alone never proves authority.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedTaskGrant {
    /// Subject whose digest the issuer signed.
    pub subject: TaskGrant,
    /// Independently checkable issuer evidence.
    pub proof: GrantProof,
}

impl SignedTaskGrant {
    /// Delegation tree named by the statement.
    #[must_use]
    pub fn txn(&self) -> &Txn {
        &self.subject.txn
    }

    /// Exclusive deadline named by the statement.
    #[must_use]
    pub const fn expires_at(&self) -> UnixMillis {
        self.subject.expires_at
    }
}
