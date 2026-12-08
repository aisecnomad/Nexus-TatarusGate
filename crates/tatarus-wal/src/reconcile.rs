//! Reconciliation: finding what the records say about each other.
//!
//! A dispatch intent, the mint log, an approval use, an outcome and a receipt
//! all carry the operation ID, and the Audit Ledger joins them on it
//! (Architecture specification, "Completeness is checked" and
//! "Reconciliation"). [`reconcile`] is that join as a pure function: it reads
//! no clock, no disk and no network, and takes what was read and verified,
//! and `now`.
//!
//! # What goes in
//!
//! The statements are [`Attested`], which can be made only from a
//! [`VerifiedRecord`]: nothing that has not been verified takes part in the
//! join. Records that did not verify are passed in separately as
//! [`UnverifiedRecord`] and are reported, never joined. A forged intent
//! therefore cannot hide a missing one.
//!
//! The input is the union of what the replicas hold. A record that two
//! replicas hold appears twice; it is counted once, by its digest.
//!
//! # What comes out
//!
//! Findings, each naming the operation and the records it concerns. A finding
//! describes what was not found and never says that an action failed: an
//! intent with no outcome is *unknown*, and a committed action is reported as
//! committed.

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{KeyId, OperationId, Outcome, PodUid, Sha256Digest, SpiffeId, UnixMillis};

use crate::record::{RecordError, VerifiedRecord, WalRecord};
use crate::server::WalAccess;
use crate::statement::{
    ApprovalUse, DispatchIntent, DispatchOutcome, MintRecord, RevocationAccepted, Statement,
    StatementKind,
};

/// How long a committed outcome may wait for its receipt before its absence
/// is reported. Receipts are shipped to the ledger continuously and not on
/// the request path (Architecture specification, "No record, no action"), so
/// a receipt that is moments behind its outcome is not missing.
pub const RECEIPT_GRACE: Duration = Duration::from_secs(30);

/// How long an `Outcome::Unknown` may remain without a resolution before
/// reconciliation emits [`FindingKind::UnresolvedOutcome`] (`CC-SWARM-043`).
pub const UNRESOLVED_OUTCOME_AFTER: Duration = INTENT_WITHOUT_OUTCOME_AFTER;

/// A statement whose record has been verified: the type that says a
/// signature and an attribution were checked.
///
/// There is no public constructor. Use [`VerifiedRecords::from_verified`] or
/// [`VerifiedRecords::from_verified_with_policy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested<T> {
    digest: Sha256Digest,
    signer: KeyId,
    subject: SpiffeId,
    pod_uid: Option<PodUid>,
    statement: T,
}

impl<T> Attested<T> {
    /// The digest of the record that carried the statement.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The certified node audit key ID that signed this record (`CC-SWARM-039`).
    #[must_use]
    pub fn signer_key_id(&self) -> &KeyId {
        &self.signer
    }

    /// The workload SPIFFE ID certified for the signing key (`CC-SWARM-025`).
    #[must_use]
    pub fn subject(&self) -> &SpiffeId {
        &self.subject
    }

    /// The optional attested pod UID bound to the signing certificate.
    #[must_use]
    pub fn pod_uid(&self) -> Option<&PodUid> {
        self.pod_uid.as_ref()
    }

    /// The statement.
    #[must_use]
    pub fn statement(&self) -> &T {
        &self.statement
    }
}

/// Verified statements sorted by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedRecords {
    /// The dispatch intents.
    pub intents: Vec<Attested<DispatchIntent>>,
    /// The dispatch outcomes.
    pub outcomes: Vec<Attested<DispatchOutcome>>,
    /// The mint records.
    pub mints: Vec<Attested<MintRecord>>,
    /// The approval uses.
    pub approval_uses: Vec<Attested<ApprovalUse>>,
    /// The accepted revocations. They do not join to an operation and take no
    /// part in [`reconcile`].
    pub revocations: Vec<Attested<RevocationAccepted>>,
}

impl VerifiedRecords {
    /// Sorts verified records by the kind of statement they hold.
    ///
    /// When reconciling untrusted replica unions or raw evidence feeds, prefer
    /// [`Self::from_verified_with_policy`] so statements signed by workloads
    /// lacking write authority for that [`StatementKind`] are rejected as
    /// [`UnverifiedRecord`] (`CC-SWARM-025`).
    #[must_use]
    pub fn from_verified(records: impl IntoIterator<Item = VerifiedRecord>) -> Self {
        let mut sorted = Self::default();
        for record in records {
            sorted.push_verified(record);
        }
        sorted
    }

    /// Partitions verified records through `access` (`CC-SWARM-025`).
    ///
    /// Any record whose certified signing workload is not authorised by
    /// `access` to write its [`StatementKind`] is routed into the returned
    /// `Vec<UnverifiedRecord>` with [`RecordError::UnauthorizedKind`] instead
    /// of joining as [`Attested`].
    #[must_use]
    pub fn from_verified_with_policy(
        records: impl IntoIterator<Item = VerifiedRecord>,
        access: &WalAccess,
    ) -> (Self, Vec<UnverifiedRecord>) {
        let mut sorted = Self::default();
        let mut rejected = Vec::new();
        for record in records {
            if let Err(err) = record.check_access(access) {
                rejected.push(UnverifiedRecord::new(record.record(), err));
            } else {
                sorted.push_verified(record);
            }
        }
        (sorted, rejected)
    }

    fn push_verified(&mut self, record: VerifiedRecord) {
        let digest = record.digest();
        let signer = record.signer_key_id().clone();
        let subject = record.subject().clone();
        let pod_uid = record.pod_uid().cloned();
        match record.into_statement() {
            Statement::Intent(statement) => self.intents.push(Attested {
                digest,
                signer,
                subject,
                pod_uid,
                statement,
            }),
            Statement::Outcome(statement) => self.outcomes.push(Attested {
                digest,
                signer,
                subject,
                pod_uid,
                statement,
            }),
            Statement::Mint(statement) => self.mints.push(Attested {
                digest,
                signer,
                subject,
                pod_uid,
                statement,
            }),
            Statement::ApprovalUse(statement) => self.approval_uses.push(Attested {
                digest,
                signer,
                subject,
                pod_uid,
                statement,
            }),
            Statement::RevocationAccepted(statement) => self.revocations.push(Attested {
                digest,
                signer,
                subject,
                pod_uid,
                statement,
            }),
        }
    }
}

/// A record that was read and did not verify.
///
/// Its contents are not trusted, so it is not joined to anything. What it
/// claims to be about is kept only to tell an operator where to look.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnverifiedRecord {
    digest: Sha256Digest,
    kind: StatementKind,
    claimed_operation_id: Option<OperationId>,
    error: RecordError,
}

impl UnverifiedRecord {
    /// Marks `record` as one that did not verify, for `error`.
    #[must_use]
    pub fn new(record: &WalRecord, error: RecordError) -> Self {
        // The payload is read without trusting it, only to say which
        // operation it claims. A payload that cannot be read claims none.
        let claimed_operation_id = Statement::parse(record.kind(), &record.envelope().payload)
            .ok()
            .and_then(|statement| statement.operation_id().cloned());
        Self {
            digest: record.digest(),
            kind: record.kind(),
            claimed_operation_id,
            error,
        }
    }

    /// Marks an already-parsed [`Attested`] statement as rejected under a
    /// [`WalAccess`] policy check (`CC-SWARM-025`).
    pub(crate) fn from_policy_rejection(
        digest: Sha256Digest,
        kind: StatementKind,
        claimed_operation_id: Option<OperationId>,
    ) -> Self {
        Self {
            digest,
            kind,
            claimed_operation_id,
            error: RecordError::UnauthorizedKind,
        }
    }

    /// The record's digest.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The kind of statement the payload type names.
    #[must_use]
    pub fn kind(&self) -> StatementKind {
        self.kind
    }

    /// The operation the record says it is about. Unverified: a forger can
    /// claim any.
    #[must_use]
    pub fn claimed_operation_id(&self) -> Option<&OperationId> {
        self.claimed_operation_id.as_ref()
    }

    /// Why the record did not verify.
    #[must_use]
    pub fn error(&self) -> &RecordError {
        &self.error
    }
}

/// The operations for which the ledger holds a receipt.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReceiptSummary {
    operations: BTreeSet<OperationId>,
}

impl ReceiptSummary {
    /// A summary of the receipts of `operations`.
    #[must_use]
    pub fn new(operations: impl IntoIterator<Item = OperationId>) -> Self {
        Self {
            operations: operations.into_iter().collect(),
        }
    }

    /// Whether a receipt exists for `operation_id`.
    #[must_use]
    pub fn contains(&self, operation_id: &OperationId) -> bool {
        self.operations.contains(operation_id)
    }
}

/// What a finding is about.
///
/// Every kind is listed wherever kinds are handled, so that a new one forces
/// a decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FindingKind {
    /// An intent has no outcome, and its call deadline passed more than
    /// [`INTENT_WITHOUT_OUTCOME_AFTER`] ago. The outcome is unknown.
    IntentWithoutOutcome,
    /// An `Outcome::Unknown` has no later resolution after
    /// [`UNRESOLVED_OUTCOME_AFTER`] (`CC-SWARM-043`).
    UnresolvedOutcome,
    /// An outcome has no intent. Nothing that was written first says what the
    /// call was.
    OutcomeWithoutIntent,
    /// A mint names an operation that has no intent: a token with no
    /// matching request.
    MintWithoutIntent,
    /// A high-impact intent has an outcome that says the call left the node,
    /// and no mint record. The token that made the call possible is not in
    /// the mint log.
    HighImpactWithoutMint,
    /// An approval was used and no outcome for its operation arrived in time.
    /// The approval is to be closed as unknown.
    ApprovalUseWithoutOutcome,
    /// Two different intents were written for one operation ID.
    ConflictingIntents,
    /// The intent, a mint, or an approval use for one operation name
    /// different delegation trees.
    TxnDisagreement,
    /// The intent and a mint for one operation name different request
    /// digests, or a mint bound to an operation omits `request_digest`
    /// (`CCA-049`).
    RequestDigestDisagreement,
    /// The intent, a mint, or an approval use for one operation name
    /// different approval digests, an approval was used for an intent
    /// that records none, or a mint omitted the intent's approval digest.
    ApprovalDigestDisagreement,
    /// An approved intent left the node or had a token minted without an
    /// approval use record.
    ApprovedWithoutApprovalUse,
    /// The intent and a mint for one operation name different subjects.
    SubjectDisagreement,
    /// A non-resolution outcome was written by another node or signing key
    /// than the operation's intent, or a resolution outcome appeared without
    /// a prior `Outcome::Unknown` (`CC-SWARM-039`, `CCA-051`).
    OutcomeNodeDisagreement,
    /// One approval ticket appears in more than one record. A ticket is
    /// single-use; a second record is a second use, including on another
    /// operation.
    ApprovalTicketReused,
    /// An outcome of `committed` has no receipt, after the grace period.
    CommittedWithoutReceipt,
    /// A record did not verify.
    UnverifiedRecord,
}

impl FindingKind {
    /// Every kind.
    pub const ALL: [Self; 16] = [
        Self::IntentWithoutOutcome,
        Self::UnresolvedOutcome,
        Self::OutcomeWithoutIntent,
        Self::MintWithoutIntent,
        Self::HighImpactWithoutMint,
        Self::ApprovalUseWithoutOutcome,
        Self::ConflictingIntents,
        Self::TxnDisagreement,
        Self::RequestDigestDisagreement,
        Self::ApprovalDigestDisagreement,
        Self::ApprovedWithoutApprovalUse,
        Self::SubjectDisagreement,
        Self::OutcomeNodeDisagreement,
        Self::ApprovalTicketReused,
        Self::CommittedWithoutReceipt,
        Self::UnverifiedRecord,
    ];

    /// A short sentence for an operator. It says what was not found, and it
    /// never says that a call failed: a record that is missing does not tell
    /// what the backend did.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::IntentWithoutOutcome => {
                "An intent has no outcome after its deadline; the outcome is unknown."
            }
            Self::UnresolvedOutcome => {
                "An operation has an unknown outcome that has not been resolved."
            }
            Self::OutcomeWithoutIntent => {
                "An outcome was recorded for an operation with no intent."
            }
            Self::MintWithoutIntent => "A token was minted for an operation with no intent.",
            Self::HighImpactWithoutMint => {
                "A high-impact call left the node and the mint log has no token for it."
            }
            Self::ApprovalUseWithoutOutcome => {
                "An approval was used and no outcome arrived; close it as unknown."
            }
            Self::ConflictingIntents => "Two different intents were written for one operation.",
            Self::TxnDisagreement => "Records for one operation name different delegation trees.",
            Self::RequestDigestDisagreement => {
                "Records for one operation name different or omitted request digests."
            }
            Self::ApprovalDigestDisagreement => {
                "Records for one operation name different approval digests."
            }
            Self::ApprovedWithoutApprovalUse => {
                "An approved intent left the node or had a token minted without an approval-use record."
            }
            Self::SubjectDisagreement => "Records for one operation name different subjects.",
            Self::OutcomeNodeDisagreement => {
                "An outcome was written by a different signer key than the intent writer or resolves without a prior unknown outcome."
            }
            Self::ApprovalTicketReused => "One approval ticket was used in more than one record.",
            Self::CommittedWithoutReceipt => {
                "The action committed and the ledger holds no receipt for it yet."
            }
            Self::UnverifiedRecord => "A record did not verify and was not used.",
        }
    }

    /// The outcome to record where the finding closes an operation: always
    /// [`Outcome::Unknown`], never a guess that the call ran or did not run.
    #[must_use]
    pub const fn close_as(self) -> Option<Outcome> {
        match self {
            Self::IntentWithoutOutcome | Self::ApprovalUseWithoutOutcome => Some(Outcome::Unknown),
            Self::UnresolvedOutcome
            | Self::OutcomeWithoutIntent
            | Self::MintWithoutIntent
            | Self::HighImpactWithoutMint
            | Self::ConflictingIntents
            | Self::TxnDisagreement
            | Self::RequestDigestDisagreement
            | Self::ApprovalDigestDisagreement
            | Self::ApprovedWithoutApprovalUse
            | Self::SubjectDisagreement
            | Self::OutcomeNodeDisagreement
            | Self::ApprovalTicketReused
            | Self::CommittedWithoutReceipt
            | Self::UnverifiedRecord => None,
        }
    }
}

/// One thing reconciliation found.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct Finding {
    /// What was found.
    pub kind: FindingKind,
    /// The operation. For [`FindingKind::UnverifiedRecord`] it is the one
    /// the record claims, which is not trusted, and may be absent.
    pub operation_id: Option<OperationId>,
    /// The digests of the records the finding is about, in order, without
    /// repeats.
    pub records: Vec<Sha256Digest>,
}

/// Groups attested records by operation, one entry per record digest.
fn by_operation<T>(
    records: &[Attested<T>],
    operation_of: impl Fn(&T) -> Option<&OperationId>,
) -> BTreeMap<OperationId, BTreeMap<Sha256Digest, &Attested<T>>> {
    let mut grouped: BTreeMap<OperationId, BTreeMap<Sha256Digest, &Attested<T>>> = BTreeMap::new();
    for record in records {
        if let Some(operation_id) = operation_of(&record.statement) {
            grouped
                .entry(operation_id.clone())
                .or_default()
                .insert(record.digest, record);
        }
    }
    grouped
}

fn digests<T>(records: &BTreeMap<Sha256Digest, T>) -> impl Iterator<Item = Sha256Digest> + '_ {
    records.keys().copied()
}

fn joined_digests(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    mints: Option<&BTreeMap<Sha256Digest, &Attested<MintRecord>>>,
    approvals: Option<&BTreeMap<Sha256Digest, &Attested<ApprovalUse>>>,
) -> Vec<Sha256Digest> {
    digests(intents)
        .chain(mints.into_iter().flat_map(digests))
        .chain(approvals.into_iter().flat_map(digests))
        .collect()
}

/// The delegation trees named by the records of one operation.
fn txns_disagree(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    mints: Option<&BTreeMap<Sha256Digest, &Attested<MintRecord>>>,
    approvals: Option<&BTreeMap<Sha256Digest, &Attested<ApprovalUse>>>,
) -> bool {
    let mut trees = BTreeSet::new();
    trees.extend(intents.values().map(|a| &a.statement.txn));
    if let Some(mints) = mints {
        trees.extend(mints.values().map(|a| &a.statement.txn));
    }
    if let Some(approvals) = approvals {
        trees.extend(approvals.values().map(|a| &a.statement.txn));
    }
    trees.len() > 1
}

/// Request digests named by the intents and by mints for that operation (`CCA-049`).
///
/// Any mint linked to an operation with an intent MUST carry a matching
/// `request_digest`; omitting `request_digest` is reported as disagreement.
fn request_digests_disagree(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    mints: Option<&BTreeMap<Sha256Digest, &Attested<MintRecord>>>,
) -> bool {
    let mut digests = BTreeSet::new();
    digests.extend(intents.values().map(|a| a.statement.request_digest));
    if let Some(mints) = mints {
        for attested in mints.values() {
            match attested.statement.request_digest {
                Some(digest) => {
                    digests.insert(digest);
                }
                None if !intents.is_empty() => return true,
                None => {}
            }
        }
    }
    digests.len() > 1
}

/// Subjects named by the intents and mints of one operation.
fn subjects_disagree(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    mints: Option<&BTreeMap<Sha256Digest, &Attested<MintRecord>>>,
) -> bool {
    let Some(mints) = mints else {
        return false;
    };
    let mut subjects = BTreeSet::new();
    subjects.extend(intents.values().map(|a| &a.statement.sub));
    subjects.extend(mints.values().map(|a| &a.statement.sub));
    subjects.len() > 1
}

/// Checks whether any non-resolution outcome was signed by a different certified
/// key (`KeyId`) or workload (`SpiffeId`) than the operation's intent (`CC-SWARM-039`),
/// or whether a resolution outcome appeared without a prior non-resolution
/// `Outcome::Unknown` (`CCA-051`).
fn outcome_nodes_disagree(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    outcomes: Option<&BTreeMap<Sha256Digest, &Attested<DispatchOutcome>>>,
) -> bool {
    let Some(outcomes) = outcomes else {
        return false;
    };
    let intent_nodes: BTreeSet<&SpiffeId> = intents.values().map(|a| &a.statement.node).collect();
    let intent_keys: BTreeSet<&KeyId> = intents.values().map(|a| &a.signer).collect();
    if intent_nodes.is_empty() {
        return false;
    }
    let has_valid_prior_unknown = outcomes.values().any(|a| {
        a.statement.resolved_by.is_none()
            && a.statement.outcome == Outcome::Unknown
            && intent_nodes.contains(&a.statement.node)
            && intent_keys.contains(&a.signer)
    });
    outcomes.values().any(|a| {
        if a.statement.resolved_by.is_none() {
            !intent_nodes.contains(&a.statement.node) || !intent_keys.contains(&a.signer)
        } else {
            !has_valid_prior_unknown
        }
    })
}

/// Returns `true` if `outcomes` contains at least one valid closing outcome for
/// the operation's intents — rejecting rogue cross-key outcomes (`CC-SWARM-039`)
/// and unanchored resolution outcomes lacking a prior `Outcome::Unknown`
/// (`CCA-051`) from suppressing `IntentWithoutOutcome` / `ApprovalUseWithoutOutcome`.
fn has_valid_closing_outcome(
    intents: Option<&BTreeMap<Sha256Digest, &Attested<DispatchIntent>>>,
    outcomes: Option<&BTreeMap<Sha256Digest, &Attested<DispatchOutcome>>>,
) -> bool {
    let Some(outcomes) = outcomes else {
        return false;
    };
    let Some(intents) = intents else {
        // No intent exists for this operation; any non-resolution outcome closes it.
        return outcomes.values().any(|a| a.statement.resolved_by.is_none());
    };
    let intent_nodes: BTreeSet<&SpiffeId> = intents.values().map(|a| &a.statement.node).collect();
    let intent_keys: BTreeSet<&KeyId> = intents.values().map(|a| &a.signer).collect();
    outcomes.values().any(|a| {
        a.statement.resolved_by.is_none()
            && intent_nodes.contains(&a.statement.node)
            && intent_keys.contains(&a.signer)
    })
}

/// Approval digests on the intent, a mint, and an approval use.
///
/// An approval use or mint must agree with every intent's approval digest.
/// An intent that specifies an approval digest disagrees with any mint that
/// omits `approval_h`.
fn approval_digests_disagree(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    mints: Option<&BTreeMap<Sha256Digest, &Attested<MintRecord>>>,
    approvals: Option<&BTreeMap<Sha256Digest, &Attested<ApprovalUse>>>,
) -> bool {
    let mut digests = BTreeSet::new();
    let mut intent_omits = false;
    let mut intent_binds = false;
    for attested in intents.values() {
        match attested.statement.approval_h {
            Some(digest) => {
                digests.insert(digest);
                intent_binds = true;
            }
            None => intent_omits = true,
        }
    }
    let mut bound_elsewhere = false;
    if let Some(approvals) = approvals {
        for attested in approvals.values() {
            digests.insert(attested.statement.h);
            bound_elsewhere = true;
        }
    }
    let mut mint_omits = false;
    if let Some(mints) = mints {
        for attested in mints.values() {
            match attested.statement.approval_h {
                Some(digest) => {
                    digests.insert(digest);
                    bound_elsewhere = true;
                }
                None => mint_omits = true,
            }
        }
    }
    digests.len() > 1 || (intent_omits && bound_elsewhere) || (intent_binds && mint_omits)
}

/// Whether an approved intent left the node or received a mint without an `ApprovalUse`.
fn approved_without_approval_use(
    intents: &BTreeMap<Sha256Digest, &Attested<DispatchIntent>>,
    outcomes: Option<&BTreeMap<Sha256Digest, &Attested<DispatchOutcome>>>,
    mints: Option<&BTreeMap<Sha256Digest, &Attested<MintRecord>>>,
    approvals: Option<&BTreeMap<Sha256Digest, &Attested<ApprovalUse>>>,
) -> bool {
    if !intents.values().any(|a| a.statement.approval_h.is_some()) {
        return false;
    }
    if approvals.is_some_and(|a| !a.is_empty()) {
        return false;
    }
    let has_mint = mints.is_some_and(|m| !m.is_empty());
    let left_node =
        outcomes.is_some_and(|os| os.values().any(|a| a.statement.outcome != Outcome::NotSent));
    has_mint || left_node
}

/// Reconciles verified WAL records while enforcing [`WalAccess`] statement-kind
/// authority end-to-end (`CC-SWARM-025`).
///
/// Any [`Attested`] statement whose certified signing workload is not permitted
/// by `access` to write that [`StatementKind`] is excluded from the join and
/// reported as [`FindingKind::UnverifiedRecord`], ensuring a compromised Engine
/// key cannot forge `MintRecord` or `ApprovalUse` records to suppress
/// `HighImpactWithoutMint` or `ApprovedWithoutApprovalUse`.
#[must_use]
#[allow(clippy::too_many_arguments)]
pub fn reconcile_with_policy(
    intents: &[Attested<DispatchIntent>],
    outcomes: &[Attested<DispatchOutcome>],
    mints: &[Attested<MintRecord>],
    approval_uses: &[Attested<ApprovalUse>],
    receipts: &ReceiptSummary,
    unverified: &[UnverifiedRecord],
    access: &WalAccess,
    now: UnixMillis,
) -> Vec<Finding> {
    let mut allowed_intents = Vec::with_capacity(intents.len());
    let mut allowed_outcomes = Vec::with_capacity(outcomes.len());
    let mut allowed_mints = Vec::with_capacity(mints.len());
    let mut allowed_approvals = Vec::with_capacity(approval_uses.len());
    let mut all_unverified = unverified.to_vec();

    for rec in intents {
        if access.may_write(&rec.subject, StatementKind::DispatchIntent) {
            allowed_intents.push(rec.clone());
        } else {
            all_unverified.push(UnverifiedRecord::from_policy_rejection(
                rec.digest,
                StatementKind::DispatchIntent,
                Some(rec.statement.operation_id.clone()),
            ));
        }
    }
    for rec in outcomes {
        if access.may_write(&rec.subject, StatementKind::DispatchOutcome) {
            allowed_outcomes.push(rec.clone());
        } else {
            all_unverified.push(UnverifiedRecord::from_policy_rejection(
                rec.digest,
                StatementKind::DispatchOutcome,
                Some(rec.statement.operation_id.clone()),
            ));
        }
    }
    for rec in mints {
        if access.may_write(&rec.subject, StatementKind::MintRecord) {
            allowed_mints.push(rec.clone());
        } else {
            all_unverified.push(UnverifiedRecord::from_policy_rejection(
                rec.digest,
                StatementKind::MintRecord,
                rec.statement.operation_id.clone(),
            ));
        }
    }
    for rec in approval_uses {
        if access.may_write(&rec.subject, StatementKind::ApprovalUse) {
            allowed_approvals.push(rec.clone());
        } else {
            all_unverified.push(UnverifiedRecord::from_policy_rejection(
                rec.digest,
                StatementKind::ApprovalUse,
                Some(rec.statement.operation_id.clone()),
            ));
        }
    }

    reconcile(
        &allowed_intents,
        &allowed_outcomes,
        &allowed_mints,
        &allowed_approvals,
        receipts,
        &all_unverified,
        now,
    )
}

/// Reconciles what was written for each operation.
///
/// The findings are returned in a fixed order, by kind and then by operation,
/// so that two runs over the same records give the same list.
///
/// Rules, with `deadline` the latest call deadline among an operation's
/// intents:
///
/// - **Intent without outcome**: no valid closing outcome for the operation,
///   and `now` is at or after `deadline` plus
///   [`INTENT_WITHOUT_OUTCOME_AFTER`].
/// - **Unresolved outcome**: an `Outcome::Unknown` has no later resolved
///   outcome after [`UNRESOLVED_OUTCOME_AFTER`] (`CC-SWARM-043`).
/// - **Outcome without intent**: an outcome for an operation with no intent.
/// - **Mint without intent**: a mint record that names an operation with no
///   intent. A mint with no operation ID is not for a dispatch and is not
///   joined.
/// - **High-impact without mint**: an operation with a high-impact intent, no
///   mint record, and an outcome other than `not_sent`. An operation with no
///   outcome yet is not reported here.
/// - **Approval use without outcome**: an approval use for an operation with
///   no valid closing outcome, once `now` is at or after the operation's
///   deadline plus [`INTENT_WITHOUT_OUTCOME_AFTER`], or, for an operation
///   with no intent, the approval's own time plus the same interval.
/// - **Conflicting intents**: more than one intent, by digest, for one
///   operation.
/// - **Txn disagreement**: the intents, mints and approval uses of one
///   operation do not all name the same delegation tree.
/// - **Request-digest disagreement**: an intent's request digest and a
///   mint's request digest for that operation differ, or a mint bound to
///   that operation omits `request_digest` (`CCA-049`).
/// - **Approval-digest disagreement**: the approval digests recorded on the
///   intent, on a mint, and on an approval use are not one value, an
///   approval was used where the intent records none, or a mint omits an
///   approval digest required by the intent.
/// - **Approved without approval use**: an approved intent executed or
///   minted without any corresponding `ApprovalUse` record.
/// - **Subject disagreement**: an intent and a mint for one operation name
///   different originating subjects.
/// - **Outcome node disagreement**: a non-resolution outcome was signed by a
///   different certified key or node than the operation's intent, or a
///   resolution outcome lacks a prior `Outcome::Unknown` (`CC-SWARM-039`,
///   `CCA-051`).
/// - **Approval ticket reused**: more than one record uses one ticket. The
///   same record read twice is one use.
/// - **Committed without receipt**: an outcome of `committed` that is at
///   least [`RECEIPT_GRACE`] old, for an operation `receipts` does not list.
/// - **Unverified record**: every record in `unverified`.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn reconcile(
    intents: &[Attested<DispatchIntent>],
    outcomes: &[Attested<DispatchOutcome>],
    mints: &[Attested<MintRecord>],
    approval_uses: &[Attested<ApprovalUse>],
    receipts: &ReceiptSummary,
    unverified: &[UnverifiedRecord],
    now: UnixMillis,
) -> Vec<Finding> {
    let intents = by_operation(intents, |s| Some(&s.operation_id));
    let outcomes = by_operation(outcomes, |s| Some(&s.operation_id));
    let mints = by_operation(mints, |s| s.operation_id.as_ref());
    let approvals = by_operation(approval_uses, |s| Some(&s.operation_id));
    let mut findings = Vec::new();
    let mut push =
        |kind: FindingKind, operation_id: Option<&OperationId>, mut records: Vec<Sha256Digest>| {
            // Sorted, so that the same findings read from the replicas in any
            // order compare equal.
            records.sort();
            records.dedup();
            findings.push(Finding {
                kind,
                operation_id: operation_id.cloned(),
                records,
            });
        };

    for (operation_id, operation_intents) in &intents {
        if operation_intents.len() > 1 {
            push(
                FindingKind::ConflictingIntents,
                Some(operation_id),
                digests(operation_intents).collect(),
            );
        }
        let operation_outcomes = outcomes.get(operation_id);
        let operation_mints = mints.get(operation_id);
        let operation_approvals = approvals.get(operation_id);
        if txns_disagree(operation_intents, operation_mints, operation_approvals) {
            push(
                FindingKind::TxnDisagreement,
                Some(operation_id),
                joined_digests(operation_intents, operation_mints, operation_approvals),
            );
        }
        if request_digests_disagree(operation_intents, operation_mints) {
            push(
                FindingKind::RequestDigestDisagreement,
                Some(operation_id),
                digests(operation_intents)
                    .chain(operation_mints.into_iter().flat_map(digests))
                    .collect(),
            );
        }
        if subjects_disagree(operation_intents, operation_mints) {
            push(
                FindingKind::SubjectDisagreement,
                Some(operation_id),
                digests(operation_intents)
                    .chain(operation_mints.into_iter().flat_map(digests))
                    .collect(),
            );
        }
        if outcome_nodes_disagree(operation_intents, operation_outcomes) {
            push(
                FindingKind::OutcomeNodeDisagreement,
                Some(operation_id),
                digests(operation_intents)
                    .chain(operation_outcomes.into_iter().flat_map(digests))
                    .collect(),
            );
        }
        if approval_digests_disagree(operation_intents, operation_mints, operation_approvals) {
            push(
                FindingKind::ApprovalDigestDisagreement,
                Some(operation_id),
                joined_digests(operation_intents, operation_mints, operation_approvals),
            );
        }
        if approved_without_approval_use(
            operation_intents,
            operation_outcomes,
            operation_mints,
            operation_approvals,
        ) {
            push(
                FindingKind::ApprovedWithoutApprovalUse,
                Some(operation_id),
                digests(operation_intents)
                    .chain(operation_mints.into_iter().flat_map(digests))
                    .chain(operation_outcomes.into_iter().flat_map(digests))
                    .collect(),
            );
        }
        let due = operation_intents
            .values()
            .map(|a| a.statement.call_deadline)
            .max()
            .map(|deadline| deadline.plus(INTENT_WITHOUT_OUTCOME_AFTER));
        let overdue = due.is_some_and(|due| now >= due);
        if !has_valid_closing_outcome(Some(operation_intents), operation_outcomes) && overdue {
            push(
                FindingKind::IntentWithoutOutcome,
                Some(operation_id),
                digests(operation_intents).collect(),
            );
        }
        let high_impact = operation_intents.values().any(|a| a.statement.high_impact);
        if let Some(operation_outcomes) = operation_outcomes
            && high_impact
            && operation_mints.is_none()
            && operation_outcomes
                .values()
                .any(|a| a.statement.outcome != Outcome::NotSent)
        {
            push(
                FindingKind::HighImpactWithoutMint,
                Some(operation_id),
                digests(operation_intents)
                    .chain(digests(operation_outcomes))
                    .collect(),
            );
        }
    }

    for (operation_id, operation_outcomes) in &outcomes {
        if !intents.contains_key(operation_id) {
            push(
                FindingKind::OutcomeWithoutIntent,
                Some(operation_id),
                digests(operation_outcomes).collect(),
            );
        }
        if !receipts.contains(operation_id) {
            for (digest, attested) in operation_outcomes {
                let outcome = &attested.statement;
                let settled = now >= outcome.time.plus(RECEIPT_GRACE);
                if outcome.outcome == Outcome::Committed && settled {
                    push(
                        FindingKind::CommittedWithoutReceipt,
                        Some(operation_id),
                        vec![*digest],
                    );
                }
            }
        }
        // CC-SWARM-043: report any `Outcome::Unknown` that remains unresolved past the bound.
        let has_resolution = operation_outcomes
            .values()
            .any(|a| a.statement.resolved_by.is_some() && a.statement.outcome != Outcome::Unknown);
        if !has_resolution {
            let mut unresolved_digests = Vec::new();
            let mut latest_unknown_time: Option<UnixMillis> = None;
            for (digest, attested) in operation_outcomes {
                let outcome = &attested.statement;
                if outcome.resolved_by.is_none() && outcome.outcome == Outcome::Unknown {
                    unresolved_digests.push(*digest);
                    latest_unknown_time = Some(
                        latest_unknown_time.map_or(outcome.time, |prev| prev.max(outcome.time)),
                    );
                }
            }
            if let Some(unknown_at) = latest_unknown_time
                && now >= unknown_at.plus(UNRESOLVED_OUTCOME_AFTER)
            {
                push(
                    FindingKind::UnresolvedOutcome,
                    Some(operation_id),
                    unresolved_digests,
                );
            }
        }
    }

    for (operation_id, operation_mints) in &mints {
        if !intents.contains_key(operation_id) {
            push(
                FindingKind::MintWithoutIntent,
                Some(operation_id),
                digests(operation_mints).collect(),
            );
        }
    }

    for (operation_id, operation_approvals) in &approvals {
        let operation_intents = intents.get(operation_id);
        let operation_outcomes = outcomes.get(operation_id);
        if has_valid_closing_outcome(operation_intents, operation_outcomes) {
            continue;
        }
        let reference = match operation_intents {
            Some(operation_intents) => operation_intents
                .values()
                .map(|a| a.statement.call_deadline)
                .max(),
            None => operation_approvals.values().map(|a| a.statement.time).max(),
        };
        let overdue =
            reference.is_some_and(|reference| now >= reference.plus(INTENT_WITHOUT_OUTCOME_AFTER));
        if overdue {
            push(
                FindingKind::ApprovalUseWithoutOutcome,
                Some(operation_id),
                digests(operation_approvals).collect(),
            );
        }
    }

    let mut tickets: BTreeMap<_, BTreeMap<Sha256Digest, OperationId>> = BTreeMap::new();
    for record in approval_uses {
        tickets
            .entry(record.statement.ticket_id.clone())
            .or_default()
            .insert(record.digest, record.statement.operation_id.clone());
    }
    for uses in tickets.values() {
        if uses.len() < 2 {
            continue;
        }
        let records: Vec<Sha256Digest> = uses.keys().copied().collect();
        let operations: BTreeSet<&OperationId> = uses.values().collect();
        // One finding per operation the ticket was spent on, each naming
        // every record, so a reuse across operations is visible on both.
        for operation_id in operations.iter().copied() {
            push(
                FindingKind::ApprovalTicketReused,
                Some(operation_id),
                records.clone(),
            );
        }
    }

    for record in unverified {
        push(
            FindingKind::UnverifiedRecord,
            record.claimed_operation_id.as_ref(),
            vec![record.digest],
        );
    }

    findings.sort();
    findings.dedup();
    findings
}
