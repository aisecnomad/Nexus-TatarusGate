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
//! [`VerifiedRecord`] whose signer is granted that kind of statement
//! ([`VerifiedRecords::from_verified`]): nothing that has not been verified
//! takes part in the join, and neither does a mint record or an approval use
//! that some other enrolled node signed. Records that did not verify, or
//! whose writer has no grant for their kind, are passed in separately as
//! [`UnverifiedRecord`] and are reported, never joined. A forged intent
//! therefore cannot hide a missing one, and a forged approval use cannot
//! make an unapproved call look approved.
//!
//! The grant is checked here as well as at the replica because the reader
//! does not take a replica's word for it. Reconciliation is what finds a
//! component that misbehaved, and a replica that stored what it should have
//! refused is one.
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

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::time::Duration;

use tatarus_core::limits::audit::INTENT_WITHOUT_OUTCOME_AFTER;
use tatarus_core::{OperationId, Outcome, Sha256Digest, UnixMillis};

use crate::access::WalAccess;
use crate::record::{RecordError, VerifiedRecord, WalRecord, Writer};
use crate::statement::{
    ApprovalUse, DispatchIntent, DispatchOutcome, MintKind, MintRecord, Resolution,
    RevocationAccepted, Statement, StatementKind,
};

/// How long a committed outcome may wait for its receipt before its absence
/// is reported. Receipts are shipped to the ledger continuously and not on
/// the request path (Architecture specification, "No record, no action"), so
/// a receipt that is moments behind its outcome is not missing.
pub const RECEIPT_GRACE: Duration = Duration::from_secs(30);

/// A statement whose record has been verified: the type that says a
/// signature and an attribution were checked, and that the workload that
/// signed is one that may write this kind of statement.
///
/// There is no public constructor. Use [`VerifiedRecords::from_verified`].
///
/// What the value proves is what its caller's configuration proved: the
/// signature was checked against the trust roots the caller pinned, at the
/// time the caller chose, and the grant against the [`WalAccess`] the
/// caller passed. The type stops code from using a statement nobody
/// checked. It does not stop a caller that builds roots or grants of its
/// own, so build both once, from the deployment's configuration, and pass
/// the same grants the replicas hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested<T> {
    digest: Sha256Digest,
    writer: Writer,
    statement: T,
}

impl<T> Attested<T> {
    /// The digest of the record that carried the statement.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The statement.
    #[must_use]
    pub fn statement(&self) -> &T {
        &self.statement
    }

    /// The instance of the workload that signed the record.
    #[must_use]
    pub fn writer(&self) -> &Writer {
        &self.writer
    }
}

/// Verified statements sorted by kind.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifiedRecords {
    /// Grants recorded for individual operations, including issuer evidence.
    pub task_grants: Vec<Attested<crate::statement::GrantRecord>>,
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
    /// Find the grant used for an intent, if present and consistent. A digest
    /// on the intent without matching evidence is a reconciliation failure.
    #[must_use]
    pub fn task_grant_for(
        &self,
        intent: &Attested<DispatchIntent>,
    ) -> Option<&Attested<crate::statement::GrantRecord>> {
        Self::matching_grant(
            intent,
            self.task_grants
                .iter()
                .filter(|grant| grant.statement.operation_id == intent.statement.operation_id),
        )
    }

    fn matching_grant<'a>(
        intent: &Attested<DispatchIntent>,
        mut matches: impl Iterator<Item = &'a Attested<crate::statement::GrantRecord>>,
    ) -> Option<&'a Attested<crate::statement::GrantRecord>> {
        let first = matches.next()?;
        (first.writer == intent.writer
            && first.statement.covers(&intent.statement)
            && matches.all(|other| other.digest == first.digest))
        .then_some(first)
    }

    /// Reconcile the full verified set, including grant evidence referenced by
    /// each intent. A grant can be durable without an intent if dispatch stopped
    /// between the two quorum appends.
    #[must_use]
    pub fn reconcile(
        &self,
        receipts: &ReceiptSummary,
        unverified: &[UnverifiedRecord],
        now: UnixMillis,
    ) -> Vec<Finding> {
        let mut findings = reconcile(
            &self.intents,
            &self.outcomes,
            &self.mints,
            &self.approval_uses,
            receipts,
            unverified,
            now,
        );
        let mut grants = BTreeMap::new();
        for grant in &self.task_grants {
            grants
                .entry(&grant.statement.operation_id)
                .or_insert_with(Vec::new)
                .push(grant);
        }
        for intent in &self.intents {
            if intent.statement.task_grant_digest.is_none() {
                continue;
            }
            let operation = &intent.statement.operation_id;
            let candidates = grants.get(operation).into_iter().flatten().copied();
            if Self::matching_grant(intent, candidates.clone()).is_none() {
                let mut records = vec![intent.digest];
                records.extend(candidates.map(|grant| grant.digest));
                records.sort();
                records.dedup();
                findings.push(Finding {
                    kind: FindingKind::TaskGrantDisagreement,
                    operation_id: Some(operation.clone()),
                    records,
                });
            }
        }
        findings.sort();
        findings.dedup();
        findings
    }

    /// Sorts verified records by the kind of statement they hold, keeping
    /// those whose signer `writers` grants that kind.
    ///
    /// A good signature under a certified node audit key says which workload
    /// signed, and not that the workload may say what the statement says.
    /// Every enrolled node has such a key, and an approval use and an
    /// accepted revocation name no writer at all. So a record is kept only
    /// if the workload its key is certified for is granted the statement in
    /// `writers`: the same grants the replicas are configured with. The
    /// grant is of the statement's kind, but for a person's decision on an
    /// unknown outcome, which only a resolver is granted
    /// ([`WalAccess::allow_resolver`]).
    ///
    /// The second value holds the records that were not kept, each as an
    /// [`UnverifiedRecord`] with [`RecordError::WriterNotGranted`]. Pass
    /// them to [`reconcile`] together with the records that did not verify,
    /// so that each is reported.
    #[must_use]
    pub fn from_verified(
        records: impl IntoIterator<Item = VerifiedRecord>,
        writers: &WalAccess,
    ) -> (Self, Vec<UnverifiedRecord>) {
        let mut sorted = Self::default();
        let mut refused = Vec::new();
        for record in records {
            if !writers.may_write(record.subject(), record.statement()) {
                refused.push(UnverifiedRecord::new(
                    record.record(),
                    RecordError::WriterNotGranted,
                ));
                continue;
            }
            let (digest, writer, statement) = record.into_attested();
            match statement {
                Statement::TaskGrant(statement) => sorted.task_grants.push(Attested {
                    digest,
                    writer,
                    statement: *statement,
                }),
                Statement::Intent(statement) => sorted.intents.push(Attested {
                    digest,
                    writer,
                    statement,
                }),
                Statement::Outcome(statement) => sorted.outcomes.push(Attested {
                    digest,
                    writer,
                    statement,
                }),
                Statement::Mint(statement) => sorted.mints.push(Attested {
                    digest,
                    writer,
                    statement,
                }),
                Statement::ApprovalUse(statement) => sorted.approval_uses.push(Attested {
                    digest,
                    writer,
                    statement,
                }),
                Statement::RevocationAccepted(statement) => sorted.revocations.push(Attested {
                    digest,
                    writer,
                    statement,
                }),
            }
        }
        (sorted, refused)
    }
}

/// A record that was read and did not verify, or that verified under the key
/// of a workload with no grant to write its kind.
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
    /// The outcomes of one operation contradict each other: two different
    /// statements of how the dispatch ended, or of what one way of
    /// resolving it found, or two resolutions that settle it differently.
    ConflictingOutcomes,
    /// The intent, a mint, or an approval use for one operation name
    /// different delegation trees.
    TxnDisagreement,
    /// The intent and a mint for one operation name different request
    /// digests, or the mint names none. A mint for a status call is for
    /// another request and is not compared.
    RequestDigestDisagreement,
    /// The intent, a mint, or an approval use for one operation name
    /// different approval digests, an approval was used for an intent
    /// that records none, or a mint omitted the intent's approval digest.
    ApprovalDigestDisagreement,
    /// An approved intent left the node or had a token minted without an
    /// approval use record.
    ApprovedWithoutApprovalUse,
    /// The intent cites a task grant with missing or inconsistent evidence.
    TaskGrantDisagreement,
    /// The intent and a mint for one operation name different subjects.
    SubjectDisagreement,
    /// An outcome that is not a person's decision was written by another
    /// node than the operation's intent: another workload, or another
    /// instance of the same workload (see [`Writer`]). It closes no intent
    /// and resolves nothing.
    OutcomeNodeDisagreement,
    /// One approval ticket appears in more than one record. A ticket is
    /// single-use; a second record is a second use, including on another
    /// operation.
    ApprovalTicketReused,
    /// An outcome of `committed` has no receipt, after the grace period.
    CommittedWithoutReceipt,
    /// An outcome of `unknown` was recorded more than
    /// [`INTENT_WITHOUT_OUTCOME_AFTER`] ago, and no later statement says
    /// what became of the call.
    UnresolvedOutcome,
    /// An outcome says it resolves an earlier one, and the operation's
    /// dispatch did not end `unknown`.
    ResolutionWithoutUnknown,
    /// A record did not verify, or its signer may not write its kind.
    UnverifiedRecord,
}

impl FindingKind {
    /// Every kind.
    pub const ALL: [Self; 19] = [
        Self::IntentWithoutOutcome,
        Self::OutcomeWithoutIntent,
        Self::MintWithoutIntent,
        Self::HighImpactWithoutMint,
        Self::ApprovalUseWithoutOutcome,
        Self::ConflictingIntents,
        Self::ConflictingOutcomes,
        Self::TxnDisagreement,
        Self::RequestDigestDisagreement,
        Self::ApprovalDigestDisagreement,
        Self::ApprovedWithoutApprovalUse,
        Self::TaskGrantDisagreement,
        Self::SubjectDisagreement,
        Self::OutcomeNodeDisagreement,
        Self::ApprovalTicketReused,
        Self::CommittedWithoutReceipt,
        Self::UnresolvedOutcome,
        Self::ResolutionWithoutUnknown,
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
            Self::ConflictingOutcomes => {
                "The outcomes recorded for one operation contradict each other."
            }
            Self::TxnDisagreement => "Records for one operation name different delegation trees.",
            Self::RequestDigestDisagreement => {
                "Records for one operation name different request digests, or a mint names none."
            }
            Self::ApprovalDigestDisagreement => {
                "Records for one operation name different approval digests."
            }
            Self::ApprovedWithoutApprovalUse => {
                "An approved intent left the node or had a token minted without an approval-use record."
            }
            Self::TaskGrantDisagreement => {
                "An intent names a task grant without matching evidence."
            }
            Self::SubjectDisagreement => "Records for one operation name different subjects.",
            Self::OutcomeNodeDisagreement => {
                "An outcome was written by a node different from the intent writer."
            }
            Self::UnresolvedOutcome => {
                "An outcome of unknown has not been resolved; what the call did is not known."
            }
            Self::ResolutionWithoutUnknown => {
                "An outcome resolves an operation whose outcome was not unknown."
            }
            Self::ApprovalTicketReused => "One approval ticket was used in more than one record.",
            Self::CommittedWithoutReceipt => {
                "The action committed and the ledger holds no receipt for it yet."
            }
            Self::UnverifiedRecord => {
                "A record did not verify, or its signer may not write its kind, and it was not used."
            }
        }
    }

    /// The outcome to record where the finding closes an operation: always
    /// [`Outcome::Unknown`], never a guess that the call ran or did not run.
    #[must_use]
    pub const fn close_as(self) -> Option<Outcome> {
        match self {
            Self::IntentWithoutOutcome | Self::ApprovalUseWithoutOutcome => Some(Outcome::Unknown),
            Self::OutcomeWithoutIntent
            | Self::MintWithoutIntent
            | Self::HighImpactWithoutMint
            | Self::ConflictingIntents
            | Self::ConflictingOutcomes
            | Self::TxnDisagreement
            | Self::RequestDigestDisagreement
            | Self::ApprovalDigestDisagreement
            | Self::ApprovedWithoutApprovalUse
            | Self::TaskGrantDisagreement
            | Self::SubjectDisagreement
            | Self::OutcomeNodeDisagreement
            | Self::ApprovalTicketReused
            | Self::CommittedWithoutReceipt
            // The operation is already recorded as unknown.
            | Self::UnresolvedOutcome
            | Self::ResolutionWithoutUnknown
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

/// Statements by operation, and for each operation by the digest of the
/// record that holds them.
type Grouped<'a, T> = BTreeMap<OperationId, BTreeMap<Sha256Digest, &'a T>>;

/// Groups records by operation, one entry for each digest.
fn by_operation<T>(
    records: &[Attested<T>],
    operation_of: impl Fn(&T) -> Option<&OperationId>,
) -> Grouped<'_, T> {
    let mut grouped: Grouped<'_, T> = BTreeMap::new();
    for record in records {
        if let Some(operation_id) = operation_of(&record.statement) {
            grouped
                .entry(operation_id.clone())
                .or_default()
                .insert(record.digest, &record.statement);
        }
    }
    grouped
}

fn digests<T>(records: &BTreeMap<Sha256Digest, T>) -> impl Iterator<Item = Sha256Digest> + '_ {
    records.keys().copied()
}

fn joined_digests(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>,
    approvals: Option<&BTreeMap<Sha256Digest, &ApprovalUse>>,
) -> Vec<Sha256Digest> {
    digests(intents)
        .chain(mints.into_iter().flat_map(digests))
        .chain(approvals.into_iter().flat_map(digests))
        .collect()
}

/// The delegation trees named by the records of one operation.
fn txns_disagree(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>,
    approvals: Option<&BTreeMap<Sha256Digest, &ApprovalUse>>,
) -> bool {
    let mut trees = BTreeSet::new();
    trees.extend(intents.values().map(|intent| &intent.txn));
    if let Some(mints) = mints {
        trees.extend(mints.values().map(|mint| &mint.txn));
    }
    if let Some(approvals) = approvals {
        trees.extend(approvals.values().map(|approval| &approval.txn));
    }
    trees.len() > 1
}

/// Whether a mint is for a status call: a token for the status tool alone,
/// to ask the backend what became of the operation.
///
/// Such a token is not for the operation's request and does not carry its
/// approval (Architecture specification, "Resolving an unknown outcome"),
/// so neither digest is expected on its mint.
fn for_status_call(mint: &MintRecord) -> bool {
    mint.kind == MintKind::StatusLookup
}

/// Whether the intents and mints of one operation disagree about the
/// request.
///
/// A mint that names an operation is for that operation's request and says
/// which. One that carries no digest has not said what its token was for,
/// and that is a disagreement: otherwise a token for another request could
/// be minted against the operation and never be compared. A mint for a
/// status call is for another request and is left out.
fn request_digests_disagree(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>,
) -> bool {
    let mut digests = BTreeSet::new();
    digests.extend(intents.values().map(|intent| intent.request_digest));
    let mut mint_omits = false;
    let mints = mints.into_iter().flat_map(BTreeMap::values);
    for mint in mints.filter(|mint| !for_status_call(mint)) {
        match mint.request_digest {
            Some(digest) => {
                digests.insert(digest);
            }
            None => mint_omits = true,
        }
    }
    digests.len() > 1 || mint_omits
}

/// Subjects named by the intents and mints of one operation.
fn subjects_disagree(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>,
) -> bool {
    let Some(mints) = mints else {
        return false;
    };
    let mut subjects = BTreeSet::new();
    subjects.extend(intents.values().map(|intent| &intent.sub));
    subjects.extend(mints.values().map(|mint| &mint.sub));
    subjects.len() > 1
}

/// Who signed each intent and outcome, by the digest of its record.
///
/// A digest names an envelope, and the chain that certifies the signing key
/// is not part of the envelope. One envelope read with two chains, which
/// certify its key for two pods, therefore has two writers. Both are kept,
/// so that what a reader concludes does not depend on which it met last.
type Writers<'a> = BTreeMap<Sha256Digest, BTreeSet<&'a Writer>>;

fn writers_of<'a>(
    intents: &'a [Attested<DispatchIntent>],
    outcomes: &'a [Attested<DispatchOutcome>],
) -> Writers<'a> {
    let intents = intents.iter().map(|record| (record.digest, &record.writer));
    let outcomes = outcomes
        .iter()
        .map(|record| (record.digest, &record.writer));
    let mut writers = Writers::new();
    for (digest, writer) in intents.chain(outcomes) {
        writers.entry(digest).or_default().insert(writer);
    }
    writers
}

/// Whether the instance that signed `intent` signed `outcome`: every writer
/// the outcome was read with is one the intent was read with.
///
/// The comparison is of who signed and not of the `node` the statements
/// name: every pod of one deployment names the same workload, and only the
/// certificate of the signing key tells them apart.
fn signed_by_the_writer_of(
    intent: &Sha256Digest,
    outcome: &Sha256Digest,
    writers: &Writers<'_>,
) -> bool {
    match (writers.get(intent), writers.get(outcome)) {
        (Some(of_intent), Some(of_outcome)) => of_outcome.is_subset(of_intent),
        _ => false,
    }
}

/// Whether an outcome was signed by another instance than the ones that
/// signed the operation's intents, and is not a person's decision.
///
/// The instance that dispatched a call says how the dispatch ended and what
/// a re-send or a status call found. A person's decision is written by a
/// resolver and is held to that grant instead, before it gets here
/// ([`VerifiedRecords::from_verified`]).
fn from_another_node(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    digest: &Sha256Digest,
    outcome: &DispatchOutcome,
    writers: &Writers<'_>,
) -> bool {
    !outcome.is_persons_decision()
        && !intents.is_empty()
        && !intents
            .keys()
            .any(|intent| signed_by_the_writer_of(intent, digest, writers))
}

/// For each operation, the outcomes that say what became of it: those
/// signed by an instance that signed one of its intents, and a person's
/// decision.
///
/// An outcome from another instance is reported as an outcome node
/// disagreement and is not among these, so it closes no intent and
/// resolves no `unknown`: a record that should not exist does not make a
/// finding go away. An operation with no intent has no instance to compare
/// with. Its outcomes are all kept, and it is reported as an outcome
/// without intent.
fn standing_outcomes<'a>(
    intents: &Grouped<'_, DispatchIntent>,
    outcomes: &Grouped<'a, DispatchOutcome>,
    writers: &Writers<'_>,
) -> Grouped<'a, DispatchOutcome> {
    let no_intents = BTreeMap::new();
    let mut standing = Grouped::new();
    for (operation_id, operation_outcomes) in outcomes {
        let operation_intents = intents.get(operation_id).unwrap_or(&no_intents);
        let kept: BTreeMap<Sha256Digest, &DispatchOutcome> = operation_outcomes
            .iter()
            .filter(|(digest, outcome)| {
                !from_another_node(operation_intents, digest, outcome, writers)
            })
            .map(|(digest, outcome)| (*digest, *outcome))
            .collect();
        if !kept.is_empty() {
            standing.insert(operation_id.clone(), kept);
        }
    }
    standing
}

/// The intents of one operation that nothing closes.
///
/// An outcome closes the intents of the instance that signed it, and a
/// person's decision closes every intent of the operation. Where two
/// instances each wrote an intent for one operation, the outcome of one
/// says nothing about the call the other dispatched: otherwise a second
/// intent and a `not_sent` would account for a call that was sent.
fn open_intents<'a>(
    intents: &BTreeMap<Sha256Digest, &'a DispatchIntent>,
    standing: Option<&BTreeMap<Sha256Digest, &DispatchOutcome>>,
    writers: &Writers<'_>,
) -> BTreeMap<Sha256Digest, &'a DispatchIntent> {
    let no_outcomes = BTreeMap::new();
    let standing = standing.unwrap_or(&no_outcomes);
    if standing
        .values()
        .any(|outcome| outcome.is_persons_decision())
    {
        return BTreeMap::new();
    }
    intents
        .iter()
        .filter(|(intent, _)| {
            !standing
                .keys()
                .any(|outcome| signed_by_the_writer_of(intent, outcome, writers))
        })
        .map(|(digest, intent)| (*digest, *intent))
        .collect()
}

/// The open intents whose calls must have ended [`INTENT_WITHOUT_OUTCOME_AFTER`]
/// ago: each is held to its own deadline, so that a second intent with a
/// later one does not put off the report of the first.
fn overdue(open: &BTreeMap<Sha256Digest, &DispatchIntent>, now: UnixMillis) -> Vec<Sha256Digest> {
    open.iter()
        .filter(|(_, intent)| now >= intent.call_deadline.plus(INTENT_WITHOUT_OUTCOME_AFTER))
        .map(|(digest, _)| *digest)
        .collect()
}

/// Whether the outcomes of one operation contradict each other.
///
/// Two different statements of how the dispatch ended, or of what one way
/// of resolving it found, are statements one replica would not hold
/// together: the replicas disagree. Two resolutions by different ways that
/// each settle the operation, differently, are a contradiction any replica
/// holds.
fn outcomes_conflict(outcomes: &BTreeMap<Sha256Digest, &DispatchOutcome>) -> bool {
    let mut ways = HashSet::new();
    let repeated_way = outcomes
        .values()
        .any(|outcome| !ways.insert(outcome.resolved_by));
    let mut settled = outcomes
        .values()
        .filter(|outcome| outcome.resolved_by.is_some() && outcome.outcome != Outcome::Unknown)
        .map(|outcome| outcome.outcome);
    let settled_differently = settled
        .next()
        .is_some_and(|first| settled.any(|other| other != first));
    repeated_way || settled_differently
}

/// The resolutions among the standing outcomes of one operation that had
/// nothing to resolve, together with the outcomes that show it.
///
/// A re-send or a status call answers an `unknown` that the dispatch ended
/// with. A person's decision does too, and it may also stand alone: where
/// the instance that dispatched the call is gone, it never recorded how the
/// dispatch ended, and a person decides (Architecture specification,
/// "Resolving an unknown outcome").
fn resolutions_without_unknown(
    outcomes: &BTreeMap<Sha256Digest, &DispatchOutcome>,
) -> Option<Vec<Sha256Digest>> {
    let ended = || {
        outcomes
            .iter()
            .filter(|(_, outcome)| outcome.resolved_by.is_none())
    };
    if ended().any(|(_, outcome)| outcome.outcome == Outcome::Unknown) {
        return None;
    }
    let dispatch_ended = ended().next().is_some();
    let baseless: Vec<Sha256Digest> = outcomes
        .iter()
        .filter(|(_, outcome)| match outcome.resolved_by {
            None => false,
            Some(Resolution::Person) => dispatch_ended,
            Some(Resolution::Resend | Resolution::StatusLookup) => true,
        })
        .map(|(digest, _)| *digest)
        .collect();
    if baseless.is_empty() {
        return None;
    }
    Some(ended().map(|(digest, _)| *digest).chain(baseless).collect())
}

/// The records of an operation whose outcome is still unknown, and when it
/// first became so: the outcomes of `unknown`, where no outcome that
/// resolves one says anything else.
fn unresolved_unknown(
    outcomes: &BTreeMap<Sha256Digest, &DispatchOutcome>,
) -> Option<(UnixMillis, Vec<Sha256Digest>)> {
    let resolved = outcomes
        .values()
        .any(|outcome| outcome.resolved_by.is_some() && outcome.outcome != Outcome::Unknown);
    if resolved {
        return None;
    }
    let unknown = || {
        outcomes
            .iter()
            .filter(|(_, outcome)| outcome.outcome == Outcome::Unknown)
    };
    let since = unknown().map(|(_, outcome)| outcome.time).min()?;
    Some((since, unknown().map(|(digest, _)| *digest).collect()))
}

/// Approval digests on the intent, a mint, and an approval use.
///
/// An approval use or mint must agree with every intent's approval digest.
/// An intent that specifies an approval digest disagrees with any mint that
/// omits `approval_h`, but for a mint for a status call, which carries no
/// approval.
fn approval_digests_disagree(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>,
    approvals: Option<&BTreeMap<Sha256Digest, &ApprovalUse>>,
) -> bool {
    let mut digests = BTreeSet::new();
    let mut intent_omits = false;
    let mut intent_binds = false;
    for intent in intents.values() {
        match intent.approval_h {
            Some(digest) => {
                digests.insert(digest);
                intent_binds = true;
            }
            None => intent_omits = true,
        }
    }
    let mut bound_elsewhere = false;
    if let Some(approvals) = approvals {
        for approval in approvals.values() {
            digests.insert(approval.h);
            bound_elsewhere = true;
        }
    }
    let mut mint_omits = false;
    if let Some(mints) = mints {
        for mint in mints.values() {
            match mint.approval_h {
                Some(digest) => {
                    digests.insert(digest);
                    bound_elsewhere = true;
                }
                None => mint_omits |= !for_status_call(mint),
            }
        }
    }
    digests.len() > 1 || (intent_omits && bound_elsewhere) || (intent_binds && mint_omits)
}

/// Whether a token was minted for the operation's own call. A token for a
/// status call is for another request ([`for_status_call`]) and is not one.
fn minted_for_the_call(mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>) -> bool {
    mints.is_some_and(|mints| mints.values().any(|mint| !for_status_call(mint)))
}

/// Whether an approved intent left the node or received a mint without an `ApprovalUse`.
fn approved_without_approval_use(
    intents: &BTreeMap<Sha256Digest, &DispatchIntent>,
    outcomes: Option<&BTreeMap<Sha256Digest, &DispatchOutcome>>,
    mints: Option<&BTreeMap<Sha256Digest, &MintRecord>>,
    approvals: Option<&BTreeMap<Sha256Digest, &ApprovalUse>>,
) -> bool {
    if !intents.values().any(|intent| intent.approval_h.is_some()) {
        return false;
    }
    if approvals.is_some_and(|a| !a.is_empty()) {
        return false;
    }
    let has_mint = minted_for_the_call(mints);
    let left_node = outcomes.is_some_and(|os| {
        os.values()
            .any(|outcome| outcome.outcome != Outcome::NotSent)
    });
    has_mint || left_node
}

/// Reconciles what was written for each operation.
///
/// The findings are returned in a fixed order, by kind and then by operation,
/// so that two runs over the same records give the same list.
///
/// Rules:
///
/// - **Intent without outcome**: an intent that no outcome closes, once
///   `now` is at or after its call deadline plus
///   [`INTENT_WITHOUT_OUTCOME_AFTER`]. An outcome stands if an instance
///   that signed one of the operation's intents signed it, or if it is a
///   person's decision. An outcome that stands closes the intents its own
///   instance signed, and a person's decision closes every intent of the
///   operation. An outcome from anyone else is reported (outcome node
///   disagreement) and closes nothing.
/// - **Outcome without intent**: an outcome for an operation with no intent.
/// - **Mint without intent**: a mint record that names an operation with no
///   intent. A mint with no operation ID is not for a dispatch and is not
///   joined.
/// - **High-impact without mint**: an operation with a high-impact intent, no
///   mint record for its call, and an outcome other than `not_sent`. A mint
///   for a status call ([`MintKind::StatusLookup`]) is not for the call. An
///   operation with no outcome yet is not reported here.
/// - **Approval use without outcome**: an approval use for an operation one
///   of whose intents is reported as an intent without outcome, or, for an
///   operation with no intent, with no outcome that stands once `now` is at
///   or after the approval's own time plus
///   [`INTENT_WITHOUT_OUTCOME_AFTER`].
/// - **Conflicting intents**: more than one intent, by digest, for one
///   operation.
/// - **Conflicting outcomes**: more than one statement, by digest, of how
///   an operation's dispatch ended or of what one way of resolving it
///   found; or two resolutions that settle the operation and do not name
///   the same outcome.
/// - **Txn disagreement**: the intents, mints and approval uses of one
///   operation do not all name the same delegation tree.
/// - **Request-digest disagreement**: an intent's request digest and a
///   mint's request digest for that operation are not the same value, or a
///   mint for the operation carries none. A mint for a status call
///   ([`MintKind::StatusLookup`]) is for another request and is not
///   compared.
/// - **Approval-digest disagreement**: the approval digests recorded on the
///   intent, on a mint, and on an approval use are not one value, an
///   approval was used where the intent records none, or a mint omits an
///   approval digest required by the intent. A mint for a status call
///   carries no approval and may omit it.
/// - **Approved without approval use**: an approved intent executed, or
///   minted for other than a status call, without any corresponding
///   `ApprovalUse` record.
/// - **Subject disagreement**: an intent and a mint for one operation name
///   different originating subjects.
/// - **Outcome node disagreement**: an outcome that is not a person's
///   decision was signed by a different node than the operation's intent.
///   Two pods of one deployment are different nodes: the comparison is of
///   the pod, or failing that the key, that each record's signing key is
///   certified for.
/// - **Approval ticket reused**: more than one record uses one ticket. The
///   same record read twice is one use.
/// - **Committed without receipt**: an outcome of `committed` that is at
///   least [`RECEIPT_GRACE`] old, for an operation `receipts` does not list.
/// - **Unresolved outcome**: an operation with an outcome of `unknown` and
///   no outcome that resolves it to anything else, once `now` is at or after
///   the time of its first `unknown` plus [`INTENT_WITHOUT_OUTCOME_AFTER`].
///   A resolution that itself says `unknown` resolves nothing. Only
///   outcomes that stand are counted, on either side.
/// - **Resolution without unknown**: among the outcomes that stand, one
///   that resolves an earlier outcome where the operation's dispatch did
///   not end `unknown`. A person's decision for an operation whose dispatch
///   has no recorded end is not reported: the instance that dispatched it
///   is gone.
/// - **Unverified record**: every record in `unverified`.
///
/// Use [`VerifiedRecords::reconcile`] for a full join that also checks task grants.
#[must_use]
pub fn reconcile(
    intents: &[Attested<DispatchIntent>],
    outcomes: &[Attested<DispatchOutcome>],
    mints: &[Attested<MintRecord>],
    approval_uses: &[Attested<ApprovalUse>],
    receipts: &ReceiptSummary,
    unverified: &[UnverifiedRecord],
    now: UnixMillis,
) -> Vec<Finding> {
    let writers = writers_of(intents, outcomes);
    let intents = by_operation(intents, |s| Some(&s.operation_id));
    let outcomes = by_operation(outcomes, |s| Some(&s.operation_id));
    let standing = standing_outcomes(&intents, &outcomes, &writers);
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
        let from_another_node = operation_outcomes.is_some_and(|operation_outcomes| {
            operation_outcomes.iter().any(|(digest, outcome)| {
                from_another_node(operation_intents, digest, outcome, &writers)
            })
        });
        if from_another_node {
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
        let open = open_intents(operation_intents, standing.get(operation_id), &writers);
        let unanswered = overdue(&open, now);
        if !unanswered.is_empty() {
            push(
                FindingKind::IntentWithoutOutcome,
                Some(operation_id),
                unanswered,
            );
        }
        let high_impact = operation_intents.values().any(|intent| intent.high_impact);
        if let Some(operation_outcomes) = operation_outcomes
            && high_impact
            && !minted_for_the_call(operation_mints)
            && operation_outcomes
                .values()
                .any(|outcome| outcome.outcome != Outcome::NotSent)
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
        if outcomes_conflict(operation_outcomes) {
            push(
                FindingKind::ConflictingOutcomes,
                Some(operation_id),
                digests(operation_outcomes).collect(),
            );
        }
        let operation_standing = standing.get(operation_id);
        if let Some((since, records)) = operation_standing.and_then(unresolved_unknown)
            && now >= since.plus(INTENT_WITHOUT_OUTCOME_AFTER)
        {
            push(FindingKind::UnresolvedOutcome, Some(operation_id), records);
        }
        if let Some(records) = operation_standing.and_then(resolutions_without_unknown) {
            push(
                FindingKind::ResolutionWithoutUnknown,
                Some(operation_id),
                records,
            );
        }
        if !receipts.contains(operation_id) {
            for (digest, outcome) in operation_outcomes {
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
        let operation_standing = standing.get(operation_id);
        // The approval was used for a call. With intents on record, it is
        // accounted for when each of them is closed; with none, when any
        // outcome stands.
        let unaccounted = match intents.get(operation_id) {
            Some(operation_intents) => {
                let open = open_intents(operation_intents, operation_standing, &writers);
                !overdue(&open, now).is_empty()
            }
            None => {
                let used = operation_approvals
                    .values()
                    .map(|approval| approval.time)
                    .max();
                operation_standing.is_none()
                    && used.is_some_and(|used| now >= used.plus(INTENT_WITHOUT_OUTCOME_AFTER))
            }
        };
        if unaccounted {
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
