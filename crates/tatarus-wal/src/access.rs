//! Who may write which kind of statement, and who may read.
//!
//! One policy answers two questions. A replica asks it before it stores a
//! record: may this caller write this kind? A reader of stored records asks
//! it again before a record takes part in reconciliation: was the key that
//! signed this record certified for a workload that may write this kind?
//! (See [`crate::reconcile::VerifiedRecords::from_verified`].)
//!
//! The second question is what makes the grant a property of the evidence
//! and not only of the replica that admitted it. Reconciliation exists to
//! find a component that misbehaved, and a replica is a component.
//!
//! # A person's decision
//!
//! One statement is granted apart from its kind. An outcome that says what a
//! person decided became of a call
//! ([`DispatchOutcome::is_persons_decision`]) may be written only by a
//! resolver: a workload that is granted to record such decisions. The grant
//! of outcomes to an enforcement point does not cover it, and a resolver's
//! grant covers nothing else. Without the separation an enforcement point
//! could close any operation, its own or another's, by saying that a person
//! had decided.
//!
//! # Where a replica's grants come from
//!
//! A deployment writes the grants in a document that a platform
//! administrator signs ([`SignedAccess`]), and a replica process takes them
//! from that document. Its configuration has no setting that names a writer
//! or a reader, so a change to who may write the Token Service's mint
//! records is a signature and a version. The configuration still chooses
//! which trust roots are pinned and where the accepted version is kept, so
//! the document is no defence against whoever can replace that file.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{Sha256Digest, SpiffeId, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::dsse::Envelope;
use tatarus_trust::{
    ObservedVersions, Role, RollbackError, StatementError, TrustRoots, VersionGuard,
    sign_statement, verify_and_parse,
};

#[cfg(doc)]
use crate::statement::DispatchOutcome;
use crate::statement::{Statement, StatementKind};

/// Who may use the WAL, and for what. Deny by default.
///
/// A writer is granted the kinds of statement it may write: the Engine's
/// node writes intents and outcomes, the Token Service's writes mint records
/// and approval uses, and the Revocation service's writes its acceptances. A
/// node whose key is stolen then cannot forge the records of another
/// service: a replica refuses them, and a reader that is handed them by a
/// replica that did not refuse reports them and does not join them.
///
/// A resolver is granted one thing: to record what a person decided became
/// of a call whose outcome was unknown (see the [module](self)
/// documentation).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WalAccess {
    writers: BTreeMap<SpiffeId, BTreeSet<StatementKind>>,
    resolvers: BTreeSet<SpiffeId>,
    readers: BTreeSet<SpiffeId>,
}

impl WalAccess {
    /// Nobody may do anything.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Lets `workload` write statements of `kinds`. Calling it again for
    /// the same workload adds kinds.
    #[must_use]
    pub fn allow_writer(
        mut self,
        workload: SpiffeId,
        kinds: impl IntoIterator<Item = StatementKind>,
    ) -> Self {
        self.writers.entry(workload).or_default().extend(kinds);
        self
    }

    /// Lets `workload` record a person's decision on an outcome that was
    /// unknown. It is the only statement the grant covers.
    #[must_use]
    pub fn allow_resolver(mut self, workload: SpiffeId) -> Self {
        self.resolvers.insert(workload);
        self
    }

    /// Lets `workload` read records.
    #[must_use]
    pub fn allow_reader(mut self, workload: SpiffeId) -> Self {
        self.readers.insert(workload);
        self
    }

    /// Whether `workload` may write `statement`.
    ///
    /// A person's decision takes the resolver's grant and no other. Every
    /// other statement takes the grant of its kind.
    #[must_use]
    pub fn may_write(&self, workload: &SpiffeId, statement: &Statement) -> bool {
        match statement {
            Statement::Outcome(outcome) if outcome.is_persons_decision() => {
                self.resolvers.contains(workload)
            }
            Statement::TaskGrant(_)
            | Statement::Intent(_)
            | Statement::Outcome(_)
            | Statement::Mint(_)
            | Statement::ApprovalUse(_)
            | Statement::RevocationAccepted(_) => self.is_granted(workload, statement.kind()),
        }
    }

    /// Whether `workload` may write some statement of `kind`.
    ///
    /// A replica asks this before it reads a payload or checks a signature,
    /// so that a caller with no business writing the kind costs it nothing.
    /// It is not the decision: a `true` here is followed by
    /// [`may_write`](Self::may_write) on the statement.
    #[must_use]
    pub fn may_write_kind(&self, workload: &SpiffeId, kind: StatementKind) -> bool {
        self.is_granted(workload, kind)
            || (kind == StatementKind::DispatchOutcome && self.resolvers.contains(workload))
    }

    fn is_granted(&self, workload: &SpiffeId, kind: StatementKind) -> bool {
        self.writers
            .get(workload)
            .is_some_and(|kinds| kinds.contains(&kind))
    }

    /// Whether `workload` may read records.
    #[must_use]
    pub fn may_read(&self, workload: &SpiffeId) -> bool {
        self.readers.contains(workload)
    }

    /// Whether `workload` may write at least one statement.
    #[must_use]
    pub fn is_writer(&self, workload: &SpiffeId) -> bool {
        self.resolvers.contains(workload)
            || self
                .writers
                .get(workload)
                .is_some_and(|kinds| !kinds.is_empty())
    }

    /// Whether `workload` may ask for the health report: any workload that
    /// may write or read.
    #[must_use]
    pub fn may_see_health(&self, workload: &SpiffeId) -> bool {
        self.may_read(workload) || self.is_writer(workload)
    }
}

// ---- The signed document ---------------------------------------------------

/// The payload type of a signed access document. The form is the one
/// `tatarus_trust::payload_type` documents; a change that an older replica
/// must not read as this kind gets a new version in the name.
pub const ACCESS_PAYLOAD_TYPE: &str = "application/vnd.tatarusgate.wal-access.v1+json";

/// The most replicas, writers, resolvers or readers one document may name.
/// A deployment has a handful of each; a document with thousands is not a
/// grant that a person reviewed.
pub const MAX_ACCESS_ENTRIES: usize = 256;

/// The name the version guard files access documents under.
const VERSION_KIND: &str = "wal-access";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AccessDocument {
    version: u64,
    deployment: String,
    /// First instant the grants may be applied. Absent means no start bound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_before: Option<UnixMillis>,
    /// First instant the grants must no longer be applied. Absent means no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    not_after: Option<UnixMillis>,
    replicas: Vec<SpiffeId>,
    writers: Vec<WriterGrant>,
    resolvers: Vec<SpiffeId>,
    readers: Vec<SpiffeId>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct WriterGrant {
    workload: SpiffeId,
    kinds: Vec<StatementKind>,
}

/// Why an access document was refused.
#[derive(Debug, thiserror::Error)]
pub enum AccessDocumentError {
    /// The file is not one signed envelope in canonical JSON.
    #[error("the access document is not a signed envelope in canonical JSON")]
    Envelope,
    /// The signature, the signer's role or the canonical payload is wrong.
    #[error("the access document's signature or payload is invalid")]
    Statement(#[from] StatementError),
    /// A list is longer than [`MAX_ACCESS_ENTRIES`].
    #[error("the access document names more than {MAX_ACCESS_ENTRIES} entries in one list")]
    TooManyEntries,
    /// The document names no replica, so it is for no log.
    #[error("the access document names no replica")]
    NoReplicas,
    /// A workload or a replica is outside the trust domain of the pinned
    /// roots.
    #[error("the access document names a workload outside the deployment's trust domain")]
    ForeignTrustDomain,
    /// A workload is listed twice in one list, or a kind twice in one grant.
    /// Two entries for one workload are two places to read what it may do.
    #[error("the access document repeats a workload or a kind")]
    Repeated,
    /// A writer is granted no kind.
    #[error("the access document names a writer with no kind of statement")]
    EmptyGrant,
    /// A resolver is also a writer. A resolver records what a person decided
    /// and nothing else.
    #[error("the access document grants a resolver another kind of statement")]
    ResolverAlsoWrites,
    /// A replica is also a writer or a resolver. A replica admits statements;
    /// it does not make them.
    #[error("the access document grants a replica the writing of statements")]
    ReplicaAlsoWrites,
    /// The document is for another deployment's log.
    #[error("the access document is for another deployment")]
    OtherDeployment,
    /// The document does not name this replica.
    #[error("the access document does not name this replica")]
    NotAReplica,
    /// The version is lower than one this node accepted, shares a version
    /// with a different document, or could not be made durable.
    #[error("the access document's version was refused")]
    Version(#[from] RollbackError),
    /// `not_before` is not earlier than `not_after`.
    #[error("the access document's validity interval is empty")]
    Validity,
    /// The document's inclusive start time has not arrived.
    #[error("the access document is not yet valid")]
    NotYetValid,
    /// The document's exclusive end time has arrived.
    #[error("the access document has expired")]
    Expired,
}

/// An access document whose signature and structure were checked.
///
/// A value exists only as the result of [`SignedAccess::verify`]. It says
/// what a platform administrator signed. Whether it is the document for this
/// replica, and whether it is older than one already accepted, is decided by
/// [`check_for`](Self::check_for) or [`accept_for`](Self::accept_for), and
/// only the second hands out the [`WalAccess`].
#[derive(Debug, Clone)]
pub struct SignedAccess {
    version: u64,
    deployment: String,
    replicas: BTreeSet<SpiffeId>,
    access: WalAccess,
    digest: Sha256Digest,
    not_before: Option<UnixMillis>,
    not_after: Option<UnixMillis>,
}

fn distinct(ids: Vec<SpiffeId>) -> Result<BTreeSet<SpiffeId>, AccessDocumentError> {
    let count = ids.len();
    let set: BTreeSet<SpiffeId> = ids.into_iter().collect();
    if set.len() == count {
        Ok(set)
    } else {
        Err(AccessDocumentError::Repeated)
    }
}

/// Signs an access document and returns the bytes of the file a replica
/// reads: the envelope in canonical JSON.
///
/// `replicas` are the replicas of the log of `deployment`, and `access` the
/// grants every one of them applies. Each signer is a platform
/// administrator's key. The function writes what it is given: whether a
/// replica accepts the result is [`SignedAccess::load`]'s decision, so a
/// document that breaks a rule is signed here and refused there.
///
/// # Errors
/// Returns [`AccessDocumentError::Statement`] when there is no signer or a
/// signer fails, and [`AccessDocumentError::Envelope`] when the document
/// cannot be encoded.
pub fn sign_access_document(
    version: u64,
    deployment: &str,
    replicas: &BTreeSet<SpiffeId>,
    access: &WalAccess,
    signers: &[&dyn Signer],
) -> Result<Vec<u8>, AccessDocumentError> {
    let document = AccessDocument {
        version,
        deployment: deployment.to_owned(),
        replicas: replicas.iter().cloned().collect(),
        not_before: None,
        not_after: None,
        writers: access
            .writers
            .iter()
            .map(|(workload, kinds)| WriterGrant {
                workload: workload.clone(),
                kinds: kinds.iter().copied().collect(),
            })
            .collect(),
        resolvers: access.resolvers.iter().cloned().collect(),
        readers: access.readers.iter().cloned().collect(),
    };
    let payload = canonical_bytes_of(&document).map_err(|_| AccessDocumentError::Envelope)?;
    let envelope = sign_statement(ACCESS_PAYLOAD_TYPE, &payload, signers)?;
    canonical_bytes_of(&envelope).map_err(|_| AccessDocumentError::Envelope)
}

/// The largest access document file. 256 entries in each list, each a
/// SPIFFE ID, are well under it.
pub const MAX_ACCESS_FILE_BYTES: usize = 512 * 1024;

impl SignedAccess {
    /// Reads the file a replica is given and verifies it, as
    /// [`verify`](Self::verify) does.
    ///
    /// The file is one envelope in canonical JSON and nothing else. A file
    /// that parses but is not in canonical form is refused: two files for
    /// one document are two things to compare by eye.
    ///
    /// # Errors
    /// Returns [`AccessDocumentError::Envelope`] for a file that is too
    /// large, is not an envelope, or is not canonical, and otherwise what
    /// [`verify`](Self::verify) returns.
    pub fn load(
        bytes: &[u8],
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<Self, AccessDocumentError> {
        let limits = Limits {
            max_bytes: MAX_ACCESS_FILE_BYTES,
            ..Limits::DEFAULT
        };
        let envelope: Envelope =
            parse_as(bytes, &limits).map_err(|_| AccessDocumentError::Envelope)?;
        let canonical = canonical_bytes_of(&envelope).map_err(|_| AccessDocumentError::Envelope)?;
        if canonical != bytes {
            return Err(AccessDocumentError::Envelope);
        }
        Self::verify(&envelope, roots, now)
    }

    /// Verifies `envelope` against the pinned roots as of `now` and reads
    /// the grants.
    ///
    /// The envelope must carry [`ACCESS_PAYLOAD_TYPE`] and the signature of
    /// a platform administrator, over a payload in canonical form with no
    /// unknown member. Every identity is inside the roots' trust domain. No
    /// list repeats a workload, no writer has an empty grant, a resolver
    /// holds no other write grant, and a replica holds no grant to write.
    /// The document's validity window must include `now`.
    ///
    /// # Errors
    /// Returns [`AccessDocumentError`] for each of those, checked in that
    /// order: nothing of the payload is judged before the signature is.
    pub fn verify(
        envelope: &Envelope,
        roots: &TrustRoots,
        now: UnixMillis,
    ) -> Result<Self, AccessDocumentError> {
        let (document, statement) = verify_and_parse::<AccessDocument>(
            envelope,
            roots,
            ACCESS_PAYLOAD_TYPE,
            Role::PlatformAdmin,
            1,
            now,
        )?;
        let AccessDocument {
            version,
            deployment,
            not_before,
            not_after,
            replicas,
            writers,
            resolvers,
            readers,
        } = document;
        if let (Some(start), Some(end)) = (not_before, not_after)
            && start.0 >= end.0
        {
            return Err(AccessDocumentError::Validity);
        }
        if [
            replicas.len(),
            writers.len(),
            resolvers.len(),
            readers.len(),
        ]
        .into_iter()
        .any(|count| count > MAX_ACCESS_ENTRIES)
        {
            return Err(AccessDocumentError::TooManyEntries);
        }
        if replicas.is_empty() {
            return Err(AccessDocumentError::NoReplicas);
        }
        let domain = roots.trust_domain().as_str();
        let foreign = |id: &SpiffeId| id.trust_domain() != domain;
        if replicas.iter().any(foreign)
            || writers.iter().any(|grant| foreign(&grant.workload))
            || resolvers.iter().any(foreign)
            || readers.iter().any(foreign)
        {
            return Err(AccessDocumentError::ForeignTrustDomain);
        }

        let replicas = distinct(replicas)?;
        let resolvers = distinct(resolvers)?;
        let readers = distinct(readers)?;
        let mut access = WalAccess::new();
        for grant in writers {
            if grant.kinds.is_empty() {
                return Err(AccessDocumentError::EmptyGrant);
            }
            let kinds = grant.kinds.len();
            let granted: BTreeSet<StatementKind> = grant.kinds.into_iter().collect();
            if granted.len() != kinds || access.writers.contains_key(&grant.workload) {
                return Err(AccessDocumentError::Repeated);
            }
            if resolvers.contains(&grant.workload) {
                return Err(AccessDocumentError::ResolverAlsoWrites);
            }
            access.writers.insert(grant.workload, granted);
        }
        if replicas
            .iter()
            .any(|replica| access.writers.contains_key(replica) || resolvers.contains(replica))
        {
            return Err(AccessDocumentError::ReplicaAlsoWrites);
        }
        access.resolvers = resolvers;
        access.readers = readers;
        let signed = Self {
            version,
            deployment,
            replicas,
            access,
            digest: statement.payload_digest(),
            not_before,
            not_after,
        };
        signed.check_valid_at(now)?;
        Ok(signed)
    }

    /// Checks the signed validity bounds again before publishing the grants.
    /// A slow start can cross a boundary after signature verification.
    ///
    /// # Errors
    /// Returns [`AccessDocumentError::NotYetValid`] before `not_before` or
    /// [`AccessDocumentError::Expired`] at or after `not_after`.
    pub fn check_valid_at(&self, now: UnixMillis) -> Result<(), AccessDocumentError> {
        if self.not_before.is_some_and(|start| now.0 < start.0) {
            return Err(AccessDocumentError::NotYetValid);
        }
        if self.not_after.is_some_and(|end| now.0 >= end.0) {
            return Err(AccessDocumentError::Expired);
        }
        Ok(())
    }

    /// The version the document carries.
    #[must_use]
    pub fn version(&self) -> u64 {
        self.version
    }

    /// The deployment whose log the document is for.
    #[must_use]
    pub fn deployment(&self) -> &str {
        &self.deployment
    }

    /// The digest of the signed payload: what identifies the document.
    #[must_use]
    pub fn digest(&self) -> &Sha256Digest {
        &self.digest
    }

    /// Complete replica membership signed by the administrator. An auditor must
    /// read every member, not merely a write quorum or a subset of this set.
    #[must_use]
    pub fn replicas(&self) -> &BTreeSet<SpiffeId> {
        &self.replicas
    }

    /// First instant the grants may be applied, when the document names one.
    #[must_use]
    pub const fn not_before(&self) -> Option<UnixMillis> {
        self.not_before
    }

    /// First instant the grants must stop being applied, when the document names one.
    #[must_use]
    pub const fn not_after(&self) -> Option<UnixMillis> {
        self.not_after
    }

    fn scope(&self, deployment: &str, replica: &SpiffeId) -> Result<(), AccessDocumentError> {
        if self.deployment != deployment {
            return Err(AccessDocumentError::OtherDeployment);
        }
        if !self.replicas.contains(replica) {
            return Err(AccessDocumentError::NotAReplica);
        }
        Ok(())
    }

    /// Whether [`accept_for`](Self::accept_for) would hand out the grants,
    /// judged against what the guard's state file said when it was read.
    /// Nothing is recorded, so a pre-flight check does not make a candidate
    /// the version every later start is held to.
    ///
    /// # Errors
    /// The same as [`accept_for`](Self::accept_for), but for a failure to
    /// write.
    pub fn check_for(
        &self,
        deployment: &str,
        replica: &SpiffeId,
        observed: &ObservedVersions,
    ) -> Result<(), AccessDocumentError> {
        self.scope(deployment, replica)?;
        observed.would_accept(VERSION_KIND, deployment, self.version, &self.digest)?;
        Ok(())
    }

    /// The grants, for the replica `replica` of `deployment`.
    ///
    /// The document must be for that deployment and name that replica, and
    /// its version must not be lower than the highest `versions` has
    /// accepted for the deployment, nor equal to it with other content. A
    /// higher version is on stable storage before this returns.
    ///
    /// # Errors
    /// Returns [`AccessDocumentError::OtherDeployment`],
    /// [`AccessDocumentError::NotAReplica`] or
    /// [`AccessDocumentError::Version`].
    pub fn accept_for(
        self,
        deployment: &str,
        replica: &SpiffeId,
        versions: &VersionGuard,
    ) -> Result<WalAccess, AccessDocumentError> {
        self.scope(deployment, replica)?;
        versions.accept(VERSION_KIND, deployment, self.version, &self.digest)?;
        Ok(self.access)
    }
}
