//! What the verified Receipt WAL says happened, indexed by operation, by
//! ticket and by revocation sequence number.
//!
//! The only way in is [`Evidence::from_verified`], which takes the
//! [`VerifiedRecords`] the WAL's reader builds: statements whose signature
//! was checked under a certified node audit key, and whose signer is granted
//! to write that kind of statement. A record that did not verify, or whose
//! writer has no grant, is not in a [`VerifiedRecords`], so a forged intent or
//! mint cannot add a reservation to a total, and a forged outcome cannot
//! release one.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{OperationId, Sha256Digest, TicketId, UnixMillis};
use tatarus_wal::reconcile::{Attested, VerifiedRecords};
use tatarus_wal::statement::{
    ApprovalUse, DispatchIntent, DispatchOutcome, MintKind, MintRecord, RevocationAccepted,
};

/// The span of time for which the code that read the records asserts it read
/// all of them.
///
/// This crate cannot check the assertion. A reader that asked a quorum of
/// replicas, and that knows of no gap in any chain or in the log for the
/// span, may make it. A limit whose window begins before [`Coverage::from`]
/// is held, because spend in the part of its window the records do not cover
/// is unknown.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Coverage {
    from: UnixMillis,
    through: UnixMillis,
}

/// A [`Coverage`] that ends before it starts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a coverage cannot end before it starts")]
pub struct CoverageError;

impl Coverage {
    /// The span from `from` to `through`.
    ///
    /// # Errors
    /// [`CoverageError`] when `through` is before `from`.
    pub fn new(from: UnixMillis, through: UnixMillis) -> Result<Self, CoverageError> {
        if through < from {
            return Err(CoverageError);
        }
        Ok(Self { from, through })
    }

    /// The start of the span.
    #[must_use]
    pub const fn from(&self) -> UnixMillis {
        self.from
    }

    /// The end of the span. The records were read at or after this time.
    #[must_use]
    pub const fn through(&self) -> UnixMillis {
        self.through
    }
}

/// Two records that cannot both be what the writers meant.
///
/// A conflict is reported to the operator and held against what it touches,
/// and is never resolved by choosing one of the records.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Conflict {
    /// Two different intents were written for one operation.
    TwoIntents {
        /// The operation.
        operation: OperationId,
    },
    /// Two different exchange mints were recorded for one operation, which
    /// reserves once.
    TwoMints {
        /// The operation.
        operation: OperationId,
    },
    /// The records for one revocation sequence number name different entries,
    /// or different targets. The WAL keys a revocation record by the entry's
    /// digest and by whether the database had stored it, so the same entry
    /// recorded twice, once before the database had it and once after, is not
    /// a conflict.
    TwoRevocations {
        /// The sequence number.
        sequence: u64,
    },
    /// A revocation record names sequence number 0. The numbers of a list run
    /// from 1, so the record cannot be placed, and no store can hold an entry
    /// at it.
    RevocationAtSequenceZero,
    /// One revocation entry was recorded at more than one sequence number. A
    /// list never holds an entry twice.
    EntryAtTwoSequences {
        /// The digest of the entry.
        entry_digest: Sha256Digest,
    },
    /// One ticket was recorded as used more than once. It is single-use. The
    /// ticket stays consumed.
    TicketUsedTwice {
        /// The ticket.
        ticket: TicketId,
    },
}

impl Conflict {
    /// Whether the conflict stops a restore from opening.
    ///
    /// A conflict among revocation records does: which entries the list holds
    /// cannot be told, and a revocation not applied is a kill not honoured.
    /// The others are held against the limits they touch by the rebuild, and
    /// reported.
    #[must_use]
    pub const fn blocks_opening(&self) -> bool {
        match self {
            Self::TwoRevocations { .. }
            | Self::RevocationAtSequenceZero
            | Self::EntryAtTwoSequences { .. } => true,
            Self::TwoIntents { .. } | Self::TwoMints { .. } | Self::TicketUsedTwice { .. } => false,
        }
    }
}

/// The records of one operation, each kept once by its digest.
#[derive(Debug, Clone, Default)]
pub(crate) struct Operation {
    pub(crate) intents: Vec<Attested<DispatchIntent>>,
    pub(crate) mints: Vec<Attested<MintRecord>>,
    pub(crate) outcomes: Vec<Attested<DispatchOutcome>>,
}

impl Operation {
    /// The latest time any record of the operation was made at.
    ///
    /// A reservation is made at its mint, or at its intent when there is no
    /// mint, and neither is after the outcome that closes it. So when even the
    /// latest record is older than every window, nothing of the operation can
    /// count, and a defect in its records is not the restore's to hold a
    /// limit for.
    pub(crate) fn latest_time(&self) -> Option<UnixMillis> {
        let intents = self.intents.iter().map(|r| r.statement().time);
        let mints = self.mints.iter().map(|r| r.statement().time);
        let outcomes = self.outcomes.iter().map(|r| r.statement().time);
        intents.chain(mints).chain(outcomes).max()
    }
}

/// What the verified Receipt WAL records, as a restore reads it.
#[derive(Debug, Clone)]
pub struct Evidence {
    coverage: Coverage,
    operations: BTreeMap<OperationId, Operation>,
    approvals: BTreeMap<TicketId, Vec<Attested<ApprovalUse>>>,
    revocations: BTreeMap<u64, Vec<Attested<RevocationAccepted>>>,
}

impl Evidence {
    /// Indexes `records`. A record held by two replicas is kept once, by its
    /// digest.
    ///
    /// Keeping each record once is what separates a record read twice from
    /// two records that conflict, for intents, mints and approval uses. For
    /// an outcome and a revocation entry a second copy would change nothing
    /// that can be observed: repeating an outcome leaves a standing as it is
    /// ([`tatarus_token::Standing::after`]), and revocation records for one
    /// sequence agree when they name one entry and one target. The copy is
    /// dropped all the same, so that every kind has one rule.
    ///
    /// Only an exchange mint or a call-handle mint that names an operation is
    /// kept: a renewal, a re-send and a status lookup are not reservations. An
    /// intent that is not high-impact is kept too, and is left to the caller
    /// of the rebuild to skip.
    #[must_use]
    pub fn from_verified(records: &VerifiedRecords, coverage: Coverage) -> Self {
        let mut seen: BTreeSet<Sha256Digest> = BTreeSet::new();
        let mut operations: BTreeMap<OperationId, Operation> = BTreeMap::new();
        let mut approvals: BTreeMap<TicketId, Vec<Attested<ApprovalUse>>> = BTreeMap::new();
        let mut revocations: BTreeMap<u64, Vec<Attested<RevocationAccepted>>> = BTreeMap::new();

        for intent in &records.intents {
            if seen.insert(intent.digest()) {
                operations
                    .entry(intent.statement().operation_id.clone())
                    .or_default()
                    .intents
                    .push(intent.clone());
            }
        }
        for mint in &records.mints {
            let statement = mint.statement();
            // The Token Service reserves cumulative limits in the transaction
            // that mints the delegation token or the call handle (Architecture
            // specification, gate 7). A renewal, a re-send and a status
            // lookup belong to a call whose reservation exists already. Every
            // kind is decided here, so that a kind added later is a compile
            // error and never a mint that silently reserves nothing.
            match statement.kind {
                MintKind::Exchange | MintKind::CallHandle => {}
                MintKind::Renewal | MintKind::Resend | MintKind::StatusLookup => continue,
            }
            let Some(operation) = &statement.operation_id else {
                continue;
            };
            if seen.insert(mint.digest()) {
                operations
                    .entry(operation.clone())
                    .or_default()
                    .mints
                    .push(mint.clone());
            }
        }
        for outcome in &records.outcomes {
            if seen.insert(outcome.digest()) {
                operations
                    .entry(outcome.statement().operation_id.clone())
                    .or_default()
                    .outcomes
                    .push(outcome.clone());
            }
        }
        for used in &records.approval_uses {
            if seen.insert(used.digest()) {
                approvals
                    .entry(used.statement().ticket_id.clone())
                    .or_default()
                    .push(used.clone());
            }
        }
        for entry in &records.revocations {
            if seen.insert(entry.digest()) {
                revocations
                    .entry(entry.statement().sequence)
                    .or_default()
                    .push(entry.clone());
            }
        }
        Self {
            coverage,
            operations,
            approvals,
            revocations,
        }
    }

    /// The span the records are asserted to cover.
    #[must_use]
    pub const fn coverage(&self) -> Coverage {
        self.coverage
    }

    /// Every conflict among the records, in the order of the operations,
    /// sequence numbers and tickets they concern.
    #[must_use]
    pub fn conflicts(&self) -> Vec<Conflict> {
        let mut found = Vec::new();
        for (operation, record) in &self.operations {
            if record.intents.len() > 1 {
                found.push(Conflict::TwoIntents {
                    operation: operation.clone(),
                });
            }
            if record.mints.len() > 1 {
                found.push(Conflict::TwoMints {
                    operation: operation.clone(),
                });
            }
        }
        if self.revocations.contains_key(&0) {
            found.push(Conflict::RevocationAtSequenceZero);
        }
        let mut sequences_of: BTreeMap<Sha256Digest, BTreeSet<u64>> = BTreeMap::new();
        for (sequence, entries) in &self.revocations {
            if agreed(entries).is_none() {
                found.push(Conflict::TwoRevocations {
                    sequence: *sequence,
                });
            }
            for entry in entries {
                sequences_of
                    .entry(entry.statement().entry_digest)
                    .or_default()
                    .insert(*sequence);
            }
        }
        for (entry_digest, sequences) in sequences_of {
            if sequences.len() > 1 {
                found.push(Conflict::EntryAtTwoSequences { entry_digest });
            }
        }
        for (ticket, uses) in &self.approvals {
            if uses.len() > 1 {
                found.push(Conflict::TicketUsedTwice {
                    ticket: ticket.clone(),
                });
            }
        }
        found
    }

    pub(crate) fn operations(&self) -> impl Iterator<Item = (&OperationId, &Operation)> {
        self.operations.iter()
    }

    pub(crate) fn approvals(&self) -> impl Iterator<Item = &TicketId> {
        self.approvals.keys()
    }

    /// Each sequence number the records name, with the one entry the records
    /// at it agree on, or `None` when they do not.
    pub(crate) fn revocations(&self) -> impl Iterator<Item = (u64, Option<&RevocationAccepted>)> {
        self.revocations
            .iter()
            .map(|(sequence, entries)| (*sequence, agreed(entries)))
    }
}

/// The one revocation the records at a sequence number agree on, or `None`.
///
/// They agree when each names the same entry and the same target. When the
/// entry was recorded before and after the database stored it, the two
/// records differ in time and in `stored_in_database` and still agree.
fn agreed(entries: &[Attested<RevocationAccepted>]) -> Option<&RevocationAccepted> {
    let first = entries.first()?.statement();
    entries
        .iter()
        .all(|entry| {
            let statement = entry.statement();
            statement.entry_digest == first.entry_digest && statement.target == first.target
        })
        .then_some(first)
}
