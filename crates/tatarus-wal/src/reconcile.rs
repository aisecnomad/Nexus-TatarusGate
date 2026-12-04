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
//! Each statement carries the key that signed it, because a replica cannot
//! check what it was never sent: a replica that has not received an
//! operation's intent accepts an outcome from any node, and only the union
//! shows that the outcome and the intent were written by different keys.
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
use tatarus_core::{KeyId, OperationId, Outcome, Sha256Digest, UnixMillis};

use crate::record::{RecordError, VerifiedRecord, WalRecord};
use crate::statement::{
    ApprovalUse, DispatchIntent, DispatchOutcome, MintRecord, RevocationAccepted, Statement,
    StatementKind,
};

/// How long a committed outcome may wait for its receipt before its absence
/// is reported. Receipts are shipped to the ledger continuously and not on
/// the request path (Architecture specification, "No record, no action"), so
/// a receipt that is moments behind its outcome is not missing.
pub const RECEIPT_GRACE: Duration = Duration::from_secs(30);

/// How long an `unknown` outcome may stand before it is reported as
/// unresolved. A re-send and a status call are made by the enforcement point
/// that dispatched the call, within moments, and a person decides after
/// that. The specification gives no number for this; the interval is the one
/// it gives for an intent with no outcome, so that an operator has one
/// number to remember.
pub const UNRESOLVED_OUTCOME_AFTER: Duration = INTENT_WITHOUT_OUTCOME_AFTER;

/// A statement whose record has been verified: the type that says a
/// signature and an attribution were checked.
///
/// There is no public constructor. Use [`VerifiedRecords::from_verified`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attested<T> {
    digest: Sha256Digest,
    signer: KeyId,
    statement: T,
}

impl<T> Attested<T> {
    /// The digest of the record that carried the statement.
    #[must_use]
    pub fn digest(&self) -> Sha256Digest {
        self.digest
    }

    /// The node key that signed the record, which was checked when the
    /// record was verified.
    #[must_use]
    pub fn signer_key_id(&self) -> &KeyId {
        &self.signer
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
    #[must_use]
    pub fn from_verified(records: impl IntoIterator<Item = VerifiedRecord>) -> Self {
        let mut sorted = Self::default();
        for record in records {
            let digest = record.digest();
            let signer = record.signer_key_id().clone();
            match record.into_statement() {
                Statement::Intent(statement) => sorted.intents.push(Attested {
                    digest,
                    signer,
                    statement,
                }),
                Statement::Outcome(statement) => sorted.outcomes.push(Attested {
                    digest,
                    signer,
                    statement,
                }),
                Statement::Mint(statement) => sorted.mints.push(Attested {
                    digest,
                    signer,
                    statement,
                }),
                Statement::ApprovalUse(statement) => sorted.approval_uses.push(Attested {
                    digest,
                    signer,
                    statement,
                }),
                Statement::RevocationAccepted(statement) => sorted.revocations.push(Attested {
                    digest,
                    signer,
                    statement,
                }),
            }
        }
        sorted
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
    /// A first outcome was signed by a key that signed none of the
    /// operation's intents. Only the node that dispatched a call records how
    /// it ended, so this is another node's claim about a call it did not
    /// make. A replica that holds the intent refuses such an outcome; one
    /// that never received the intent cannot, and it may have refused the
    /// true outcome after it.
    OutcomeFromAnotherKey,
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
    /// Every outcome of an operation is `unknown`, and the last was recorded
    /// more than [`UNRESOLVED_OUTCOME_AFTER`] ago. Nobody has settled what
    /// the backend did, and the tree's further high-impact calls to that
    /// target stay held until someone does. The specification asks for these
    /// to be counted per target.
    UnresolvedOutcome,
    /// Two different intents were written for one operation ID.
    ConflictingIntents,
    /// An outcome of `committed` has no receipt, after the grace period.
    CommittedWithoutReceipt,
    /// A record did not verify.
    UnverifiedRecord,
}

impl FindingKind {
    /// Every kind.
    pub const ALL: [Self; 10] = [
        Self::IntentWithoutOutcome,
        Self::OutcomeWithoutIntent,
        Self::OutcomeFromAnotherKey,
        Self::MintWithoutIntent,
        Self::HighImpactWithoutMint,
        Self::ApprovalUseWithoutOutcome,
        Self::UnresolvedOutcome,
        Self::ConflictingIntents,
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
            Self::OutcomeWithoutIntent => {
                "An outcome was recorded for an operation with no intent."
            }
            Self::OutcomeFromAnotherKey => {
                "An outcome was signed by another key than the intent of its operation."
            }
            Self::MintWithoutIntent => "A token was minted for an operation with no intent.",
            Self::HighImpactWithoutMint => {
                "A high-impact call left the node and the mint log has no token for it."
            }
            Self::ApprovalUseWithoutOutcome => {
                "An approval was used and no outcome arrived; close it as unknown."
            }
            Self::UnresolvedOutcome => {
                "An outcome is still unknown after the time to resolve it; a person has to decide."
            }
            Self::ConflictingIntents => "Two different intents were written for one operation.",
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
            Self::OutcomeWithoutIntent
            | Self::OutcomeFromAnotherKey
            | Self::MintWithoutIntent
            | Self::HighImpactWithoutMint
            | Self::UnresolvedOutcome
            | Self::ConflictingIntents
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

/// Groups records by operation, one entry for each digest.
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

/// Reconciles what was written for each operation.
///
/// The findings are returned in a fixed order, by kind and then by operation,
/// so that two runs over the same records give the same list.
///
/// Rules, with `deadline` the latest call deadline among an operation's
/// intents:
///
/// - **Intent without outcome**: no outcome of any kind for the operation,
///   and `now` is at or after `deadline` plus
///   [`INTENT_WITHOUT_OUTCOME_AFTER`].
/// - **Outcome without intent**: an outcome for an operation with no intent.
/// - **Outcome from another key**: an outcome that does not resolve an earlier
///   one, for an operation with an intent, signed by a key that signed none
///   of the operation's intents. An outcome that resolves an earlier
///   `unknown` is written by a re-send, a status call or a person, and is not
///   held to the intent's key.
/// - **Mint without intent**: a mint record that names an operation with no
///   intent. A mint with no operation ID is not for a dispatch and is not
///   joined.
/// - **High-impact without mint**: an operation with a high-impact intent, no
///   mint record, and an outcome other than `not_sent`. An operation with no
///   outcome yet is not reported here.
/// - **Approval use without outcome**: an approval use for an operation with
///   no outcome, once `now` is at or after the operation's deadline plus
///   [`INTENT_WITHOUT_OUTCOME_AFTER`], or, for an operation with no intent,
///   the approval's own time plus the same interval.
/// - **Unresolved outcome**: an operation whose outcomes are all `unknown`,
///   once `now` is at or after the latest of them plus
///   [`UNRESOLVED_OUTCOME_AFTER`]. A resolution that is itself `unknown`
///   does not resolve it, and an operation with no intent is counted too.
/// - **Conflicting intents**: more than one intent, by digest, for one
///   operation.
/// - **Committed without receipt**: an outcome of `committed` that is at
///   least [`RECEIPT_GRACE`] old, for an operation `receipts` does not list.
/// - **Unverified record**: every record in `unverified`.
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
        let due = operation_intents
            .values()
            .map(|intent| intent.statement.call_deadline)
            .max()
            .map(|deadline| deadline.plus(INTENT_WITHOUT_OUTCOME_AFTER));
        let overdue = due.is_some_and(|due| now >= due);
        if operation_outcomes.is_none() && overdue {
            push(
                FindingKind::IntentWithoutOutcome,
                Some(operation_id),
                digests(operation_intents).collect(),
            );
        }
        let high_impact = operation_intents
            .values()
            .any(|intent| intent.statement.high_impact);
        if let Some(operation_outcomes) = operation_outcomes
            && high_impact
            && operation_mints.is_none()
            && operation_outcomes
                .values()
                .any(|outcome| outcome.statement.outcome != Outcome::NotSent)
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
        match intents.get(operation_id) {
            None => push(
                FindingKind::OutcomeWithoutIntent,
                Some(operation_id),
                digests(operation_outcomes).collect(),
            ),
            Some(operation_intents) => {
                // An outcome is from another key only if no intent of the
                // operation was signed by its key: two intents that conflict
                // are a finding of their own, and an outcome of either's key
                // is not a second one.
                let foreign: Vec<Sha256Digest> = operation_outcomes
                    .iter()
                    .filter(|(_, outcome)| {
                        !outcome.statement.is_resolution()
                            && operation_intents
                                .values()
                                .all(|intent| intent.signer != outcome.signer)
                    })
                    .map(|(digest, _)| *digest)
                    .collect();
                if !foreign.is_empty() {
                    push(
                        FindingKind::OutcomeFromAnotherKey,
                        Some(operation_id),
                        foreign
                            .into_iter()
                            .chain(digests(operation_intents))
                            .collect(),
                    );
                }
            }
        }
        let unresolved = operation_outcomes
            .values()
            .all(|outcome| outcome.statement.outcome == Outcome::Unknown);
        let latest = operation_outcomes
            .values()
            .map(|outcome| outcome.statement.time)
            .max();
        if unresolved && latest.is_some_and(|latest| now >= latest.plus(UNRESOLVED_OUTCOME_AFTER)) {
            push(
                FindingKind::UnresolvedOutcome,
                Some(operation_id),
                digests(operation_outcomes).collect(),
            );
        }
        if !receipts.contains(operation_id) {
            for (digest, outcome) in operation_outcomes {
                let outcome = &outcome.statement;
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
        if outcomes.contains_key(operation_id) {
            continue;
        }
        let reference = match intents.get(operation_id) {
            Some(operation_intents) => operation_intents
                .values()
                .map(|intent| intent.statement.call_deadline)
                .max(),
            None => operation_approvals
                .values()
                .map(|approval| approval.statement.time)
                .max(),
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
