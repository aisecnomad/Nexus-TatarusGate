//! What the restored store must hold before the cluster opens, and the check
//! that it does.
//!
//! A [`Plan`] is made from the verified records, the rebuilt reservations and
//! a reading of the restored store ([`RestoredStore`]). It says what to add,
//! and what stops the restore. It changes nothing: the operator's tooling
//! applies it to the store, and [`RestoreGate::open`](crate::RestoreGate::open)
//! reads the store again and opens only when the store holds what the plan
//! requires.
//!
//! The plan only ever adds. A reservation the backup holds and the records do
//! not show is kept, reported, and required of the store again when it is read
//! to open the cluster. A reservation that differs from the records takes the
//! larger amount and the later time, and a standing that counts beats one that
//! does not, but for a call the backup holds as made and not yet closed and the
//! records close as spending nothing. Where the plan and the backup disagree,
//! the total can only be too high, which refuses a call that a correct total
//! would admit, and never too low, unless the assumptions in the crate
//! documentation fail.

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{OperationId, Sha256Digest, TicketId, UnixMillis};
use tatarus_token::{LimitId, Reservation, Standing, Total, TotalKey};
use tatarus_wal::statement::RevocationTarget;

use crate::evidence::{Conflict, Evidence};
use crate::rebuild::Rebuilt;

/// How many entries of each list a refusal to open names.
pub const MAX_REPORTED: usize = 32;

/// How many findings that do not stop the restore a plan keeps. Findings that
/// stop it are never dropped.
pub const MAX_INFORMATIONAL_FINDINGS: usize = 1_000;

/// Why a [`RestoredStore`] could not be made.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StoreError {
    /// Two totals were given under one key.
    #[error("two totals under one key")]
    DuplicateTotal(TotalKey),
    /// Two reservations were given for one operation under one total.
    #[error("two reservations for one operation under one total")]
    DuplicateReservation {
        /// The total.
        key: TotalKey,
        /// The operation.
        operation: OperationId,
    },
    /// Two entries were given at one revocation sequence number.
    #[error("two revocation entries at one sequence number")]
    DuplicateRevocation(u64),
}

/// What a store holds that a restore has to check against the records: the
/// running totals, the approval tickets it will refuse, and the revocation
/// entries it holds.
///
/// The code that reads the store builds it. It is read twice: once after the
/// restore, to make the plan, and once after the plan was applied, to open.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RestoredStore {
    totals: BTreeMap<TotalKey, BTreeMap<OperationId, Reservation>>,
    consumed: BTreeSet<TicketId>,
    revocations: BTreeMap<u64, Sha256Digest>,
}

impl RestoredStore {
    /// What a store holds.
    ///
    /// `consumed_tickets` are the tickets the store will not redeem again. A
    /// tombstone that says a ticket is used is enough, for a ticket the store
    /// has no other record of. `revocations` is each sequence number the
    /// store's revocation list holds, with the digest of the entry at it.
    ///
    /// # Errors
    /// [`StoreError`] for a total, a reservation or a sequence number given
    /// twice.
    pub fn new(
        totals: Vec<Total>,
        consumed_tickets: impl IntoIterator<Item = TicketId>,
        revocations: impl IntoIterator<Item = (u64, Sha256Digest)>,
    ) -> Result<Self, StoreError> {
        let mut by_key: BTreeMap<TotalKey, BTreeMap<OperationId, Reservation>> = BTreeMap::new();
        for total in totals {
            let mut by_operation: BTreeMap<OperationId, Reservation> = BTreeMap::new();
            for reservation in total.reservations {
                match by_operation.entry(reservation.operation.clone()) {
                    std::collections::btree_map::Entry::Occupied(_) => {
                        return Err(StoreError::DuplicateReservation {
                            key: total.key,
                            operation: reservation.operation,
                        });
                    }
                    std::collections::btree_map::Entry::Vacant(slot) => {
                        slot.insert(reservation);
                    }
                }
            }
            match by_key.entry(total.key) {
                std::collections::btree_map::Entry::Occupied(taken) => {
                    return Err(StoreError::DuplicateTotal(taken.key().clone()));
                }
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(by_operation);
                }
            }
        }
        let mut entries: BTreeMap<u64, Sha256Digest> = BTreeMap::new();
        for (sequence, digest) in revocations {
            if entries.insert(sequence, digest).is_some() {
                return Err(StoreError::DuplicateRevocation(sequence));
            }
        }
        Ok(Self {
            totals: by_key,
            consumed: consumed_tickets.into_iter().collect(),
            revocations: entries,
        })
    }
}

/// Why a [`Plan`] could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// The records were read to a time before the restore. Spend between
    /// the two is not in them.
    #[error("the records end before the restore")]
    CoverageEndsBeforeRestore {
        /// Where the records end.
        through: UnixMillis,
        /// When the restore was made.
        restored_at: UnixMillis,
    },
    /// The totals were rebuilt as of a time before the restore.
    #[error("the totals were rebuilt as of a time before the restore")]
    RebuiltBeforeRestore {
        /// The time the totals were rebuilt as of.
        as_of: UnixMillis,
        /// When the restore was made.
        restored_at: UnixMillis,
    },
}

/// Something a restore found. Some stop the cluster from opening and the
/// rest are for the operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// Records that cannot both be what the writers meant.
    Conflict(Conflict),
    /// Revocation sequence numbers that neither the restored store nor the
    /// records hold. A revocation list has no gaps, so entries are missing
    /// and a kill may not be honoured. Stops the restore.
    RevocationsMissing {
        /// The first sequence number missing.
        from: u64,
        /// The last sequence number missing.
        to: u64,
    },
    /// The restored store holds a different entry at a sequence number than
    /// the records say was accepted there. Stops the restore.
    RevocationDiffers {
        /// The sequence number.
        sequence: u64,
    },
    /// The outcomes of an operation contradict each other. Its reservation
    /// counts as unknown.
    OutcomesContradict {
        /// The operation.
        operation: OperationId,
    },
    /// The backup and the records give different amounts for a reservation.
    /// The larger is planned.
    AmountDiffers {
        /// The total.
        key: TotalKey,
        /// The operation.
        operation: OperationId,
        /// The amount the records give.
        records: u64,
        /// The amount the backup gives.
        backup: u64,
    },
    /// A reservation the backup holds as released and the records show as
    /// counting, or one the backup holds as sent or confirmed and the
    /// records show as released. The one that counts is planned.
    StandingDiffers {
        /// The total.
        key: TotalKey,
        /// The operation.
        operation: OperationId,
    },
    /// A reservation that counts in the backup and that the records do not
    /// show. It is kept. The records may be incomplete, or the backup wrong.
    OnlyInBackup {
        /// The total.
        key: TotalKey,
        /// The operation.
        operation: OperationId,
    },
}

impl Finding {
    /// Whether the finding stops the cluster from opening.
    #[must_use]
    pub const fn blocks_opening(&self) -> bool {
        match self {
            Self::Conflict(conflict) => conflict.blocks_opening(),
            Self::RevocationsMissing { .. } | Self::RevocationDiffers { .. } => true,
            Self::OutcomesContradict { .. }
            | Self::AmountDiffers { .. }
            | Self::StandingDiffers { .. }
            | Self::OnlyInBackup { .. } => false,
        }
    }
}

/// A revocation entry the records show was accepted and the restored store
/// does not hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationStep {
    /// The sequence number the entry has in the list.
    pub sequence: u64,
    /// The digest of the signed entry. The operator's tooling fetches the
    /// entry that has this digest and applies it, and applies nothing else.
    pub entry_digest: Sha256Digest,
    /// What the entry revokes.
    pub target: RevocationTarget,
}

/// What a plan requires and a store does not yet hold.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Unapplied {
    /// Reservations that are missing from a total, are smaller than planned,
    /// or no longer count. At most [`MAX_REPORTED`].
    pub reservations: Vec<(TotalKey, OperationId)>,
    /// Tickets the records show were used and the store does not refuse. At
    /// most [`MAX_REPORTED`].
    pub tickets: Vec<TicketId>,
    /// Sequence numbers at which the store holds no entry, or another entry,
    /// than the records say. At most [`MAX_REPORTED`].
    pub revocations: Vec<u64>,
    /// Runs of sequence numbers the revocation list lacks. At most
    /// [`MAX_REPORTED`].
    pub gaps: Vec<(u64, u64)>,
    /// Whether any list above was cut short.
    pub more: bool,
}

impl Unapplied {
    /// Whether nothing is unapplied.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.reservations.is_empty()
            && self.tickets.is_empty()
            && self.revocations.is_empty()
            && self.gaps.is_empty()
    }

    fn cut<T>(list: &mut Vec<T>, more: &mut bool) {
        if list.len() > MAX_REPORTED {
            list.truncate(MAX_REPORTED);
            *more = true;
        }
    }
}

#[derive(Default)]
struct Findings {
    all: Vec<Finding>,
    informational: usize,
    omitted: usize,
}

impl Findings {
    fn push(&mut self, finding: Finding) {
        if finding.blocks_opening() {
            self.all.push(finding);
        } else if self.informational < MAX_INFORMATIONAL_FINDINGS {
            self.informational = self.informational.saturating_add(1);
            self.all.push(finding);
        } else {
            self.omitted = self.omitted.saturating_add(1);
        }
    }

    fn finish(mut self) -> (Vec<Finding>, usize) {
        // Findings that stop the restore come first. The sort is stable.
        self.all.sort_by_key(|finding| !finding.blocks_opening());
        (self.all, self.omitted)
    }
}

/// What the restored store must hold, and what stops the restore.
///
/// Made by [`Plan::new`] and read by
/// [`RestoreGate::open`](crate::RestoreGate::open). Nothing else makes one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    restored_at: UnixMillis,
    as_of: UnixMillis,
    served: BTreeSet<LimitId>,
    totals: BTreeMap<TotalKey, Vec<Reservation>>,
    tickets_required: BTreeSet<TicketId>,
    tickets_to_consume: Vec<TicketId>,
    revocations_required: BTreeMap<u64, Sha256Digest>,
    revocations_top: u64,
    revocations_to_apply: Vec<RevocationStep>,
    findings: Vec<Finding>,
    omitted_findings: usize,
}

impl Plan {
    /// Compares what the records show with what the restored store holds.
    ///
    /// `restored_at` is the time the restored store was brought up.
    ///
    /// # Errors
    /// [`PlanError`] when the records end, or the totals were rebuilt, before
    /// the restore.
    pub fn new(
        evidence: &Evidence,
        rebuilt: &Rebuilt,
        store: &RestoredStore,
        restored_at: UnixMillis,
    ) -> Result<Self, PlanError> {
        if evidence.coverage().through() < restored_at {
            return Err(PlanError::CoverageEndsBeforeRestore {
                through: evidence.coverage().through(),
                restored_at,
            });
        }
        if rebuilt.as_of() < restored_at {
            return Err(PlanError::RebuiltBeforeRestore {
                as_of: rebuilt.as_of(),
                restored_at,
            });
        }
        let mut findings = Findings::default();
        for conflict in evidence.conflicts() {
            findings.push(Finding::Conflict(conflict));
        }
        for operation in rebuilt.contradicted() {
            findings.push(Finding::OutcomesContradict {
                operation: operation.clone(),
            });
        }
        let totals = merge_totals(rebuilt, store, &mut findings);

        let tickets_required: BTreeSet<TicketId> = evidence.approvals().cloned().collect();
        let tickets_to_consume: Vec<TicketId> = tickets_required
            .iter()
            .filter(|ticket| !store.consumed.contains(*ticket))
            .cloned()
            .collect();

        let mut revocations_required: BTreeMap<u64, Sha256Digest> = BTreeMap::new();
        let mut revocations_to_apply: Vec<RevocationStep> = Vec::new();
        let mut present: BTreeSet<u64> = store.revocations.keys().copied().collect();
        for (sequence, agreed) in evidence.revocations() {
            present.insert(sequence);
            // A sequence number the records disagree on is a conflict, which
            // is reported above and stops the restore. So is sequence number
            // 0, which no list holds: asking the operator to apply an entry
            // there would never be satisfied.
            let Some(entry) = agreed else { continue };
            if sequence == 0 {
                continue;
            }
            revocations_required.insert(sequence, entry.entry_digest);
            match store.revocations.get(&sequence) {
                None => revocations_to_apply.push(RevocationStep {
                    sequence,
                    entry_digest: entry.entry_digest,
                    target: entry.target.clone(),
                }),
                Some(held) if *held == entry.entry_digest => {}
                Some(_) => findings.push(Finding::RevocationDiffers { sequence }),
            }
        }
        let revocations_top = present.last().copied().unwrap_or(0);
        for (from, to) in missing(present.iter().copied(), revocations_top) {
            findings.push(Finding::RevocationsMissing { from, to });
        }

        let (findings, omitted_findings) = findings.finish();
        Ok(Self {
            restored_at,
            as_of: rebuilt.as_of(),
            served: rebuilt.served().clone(),
            totals,
            tickets_required,
            tickets_to_consume,
            revocations_required,
            revocations_top,
            revocations_to_apply,
            findings,
            omitted_findings,
        })
    }

    /// When the restored store was brought up.
    #[must_use]
    pub const fn restored_at(&self) -> UnixMillis {
        self.restored_at
    }

    /// The time the windows of the totals were read at: the earlier of the
    /// time given to [`rebuild`](crate::rebuild) and the end of the records'
    /// coverage. A plan is good for [`MAX_PLAN_AGE`](crate::MAX_PLAN_AGE) from
    /// here, so it is as old as the records are.
    #[must_use]
    pub const fn as_of(&self) -> UnixMillis {
        self.as_of
    }

    /// The limits whose running totals the plan makes whole.
    #[must_use]
    pub const fn served(&self) -> &BTreeSet<LimitId> {
        &self.served
    }

    /// The reservations each running total must hold, in the order they were
    /// made: those the records show, merged with the backup's, and those that
    /// only the backup holds and that still count. The store may hold more,
    /// and may leave out a reservation that is released.
    #[must_use]
    pub const fn totals(&self) -> &BTreeMap<TotalKey, Vec<Reservation>> {
        &self.totals
    }

    /// The tickets the records show were used and the store does not refuse.
    #[must_use]
    pub fn tickets_to_consume(&self) -> &[TicketId] {
        &self.tickets_to_consume
    }

    /// The revocation entries the records show were accepted and the store
    /// does not hold, in sequence order.
    #[must_use]
    pub fn revocations_to_apply(&self) -> &[RevocationStep] {
        &self.revocations_to_apply
    }

    /// What was found, with the findings that stop the restore first.
    #[must_use]
    pub fn findings(&self) -> &[Finding] {
        &self.findings
    }

    /// How many findings that do not stop the restore were left out because
    /// there were more than [`MAX_INFORMATIONAL_FINDINGS`].
    #[must_use]
    pub const fn omitted_findings(&self) -> usize {
        self.omitted_findings
    }

    /// The findings that stop the cluster from opening.
    pub fn blockers(&self) -> impl Iterator<Item = &Finding> {
        self.findings
            .iter()
            .filter(|finding| finding.blocks_opening())
    }

    /// What `after`, a reading of the store after the plan was applied, still
    /// lacks.
    pub(crate) fn unapplied(&self, after: &RestoredStore) -> Unapplied {
        let mut found = Unapplied::default();
        for (key, planned) in &self.totals {
            let held = after.totals.get(key);
            for reservation in planned.iter().filter(|r| r.standing.counts()) {
                // A reservation that is smaller, that counts for less time,
                // or that does not count, lowers a total, which fails open.
                let present = held
                    .and_then(|total| total.get(&reservation.operation))
                    .is_some_and(|kept| {
                        kept.amount >= reservation.amount
                            && kept.at >= reservation.at
                            && kept.standing.counts()
                    });
                if !present {
                    found
                        .reservations
                        .push((key.clone(), reservation.operation.clone()));
                }
            }
        }
        found.tickets = self
            .tickets_required
            .iter()
            .filter(|ticket| !after.consumed.contains(*ticket))
            .cloned()
            .collect();
        found.revocations = self
            .revocations_required
            .iter()
            .filter(|(sequence, digest)| after.revocations.get(sequence) != Some(digest))
            .map(|(sequence, _)| *sequence)
            .collect();
        found.gaps = missing(after.revocations.keys().copied(), self.revocations_top);
        let mut more = false;
        Unapplied::cut(&mut found.reservations, &mut more);
        Unapplied::cut(&mut found.tickets, &mut more);
        Unapplied::cut(&mut found.revocations, &mut more);
        Unapplied::cut(&mut found.gaps, &mut more);
        found.more = more;
        found
    }
}

/// The runs of whole numbers from 1 to `top` that `present`, which is in
/// ascending order, lacks. Each run is its first and its last number.
///
/// Zero is not a sequence number and is never missing. The numbers up to
/// `u64::MAX` are handled without overflow.
fn missing(present: impl Iterator<Item = u64>, top: u64) -> Vec<(u64, u64)> {
    let mut runs = Vec::new();
    // The smallest number not yet accounted for, or `None` once every number
    // up to `u64::MAX` is.
    let mut next = Some(1_u64);
    for sequence in present {
        let Some(wanted) = next else { break };
        if sequence > top {
            break;
        }
        if sequence > wanted {
            runs.push((wanted, sequence.saturating_sub(1)));
        }
        if sequence >= wanted {
            next = sequence.checked_add(1);
        }
    }
    if let Some(wanted) = next
        && wanted <= top
    {
        runs.push((wanted, top));
    }
    runs
}

/// How far a reservation has got, for the reservations that count.
const fn progress(standing: Standing) -> u8 {
    match standing {
        Standing::Reserved => 0,
        Standing::Unknown => 1,
        Standing::Committed => 2,
        Standing::Released => 3,
    }
}

/// The standing of a reservation the backup and the records both show, and
/// whether they disagree in a way worth telling the operator.
///
/// A standing that counts beats one that does not, with one exception: a
/// backup that holds the reservation as made and not yet closed, and records
/// that close it as spending nothing. The call ended after the backup was
/// taken, and a verified outcome says it spent nothing.
fn merge_standing(backup: Standing, records: Standing) -> (Standing, bool) {
    match (backup.counts(), records.counts()) {
        (true, true) => {
            if progress(records) >= progress(backup) {
                (records, false)
            } else {
                (backup, false)
            }
        }
        (true, false) => {
            if backup == Standing::Reserved {
                (Standing::Released, false)
            } else {
                (backup, true)
            }
        }
        (false, true) => (records, true),
        (false, false) => (Standing::Released, false),
    }
}

fn merge_totals(
    rebuilt: &Rebuilt,
    store: &RestoredStore,
    findings: &mut Findings,
) -> BTreeMap<TotalKey, Vec<Reservation>> {
    let mut merged: BTreeMap<TotalKey, Vec<Reservation>> = BTreeMap::new();
    let mut shown: BTreeSet<(&TotalKey, &OperationId)> = BTreeSet::new();
    for (key, from_records) in rebuilt.reservations() {
        let backup = store.totals.get(key);
        let mut list: Vec<Reservation> = Vec::with_capacity(from_records.len());
        for records in from_records {
            shown.insert((key, &records.operation));
            let Some(kept) = backup.and_then(|total| total.get(&records.operation)) else {
                list.push(records.clone());
                continue;
            };
            if kept.amount != records.amount {
                findings.push(Finding::AmountDiffers {
                    key: key.clone(),
                    operation: records.operation.clone(),
                    records: records.amount,
                    backup: kept.amount,
                });
            }
            let (standing, differs) = merge_standing(kept.standing, records.standing);
            if differs {
                findings.push(Finding::StandingDiffers {
                    key: key.clone(),
                    operation: records.operation.clone(),
                });
            }
            list.push(Reservation {
                operation: records.operation.clone(),
                amount: records.amount.max(kept.amount),
                at: records.at.max(kept.at),
                standing,
            });
        }
        list.sort_by(|a, b| (a.at, &a.operation).cmp(&(b.at, &b.operation)));
        merged.insert(key.clone(), list);
    }
    for (key, backup) in &store.totals {
        let Some(window) = rebuilt.window(&key.limit) else {
            continue;
        };
        if !rebuilt.served().contains(&key.limit) {
            continue;
        }
        for (operation, kept) in backup {
            let counts = kept.standing.counts() && rebuilt.as_of().since(kept.at) < window;
            if counts && !shown.contains(&(key, operation)) {
                findings.push(Finding::OnlyInBackup {
                    key: key.clone(),
                    operation: operation.clone(),
                });
                // The records do not show it, and the store held it: a call
                // that may have spent, whose receipts are missing, is exactly
                // the kind of reservation a total must not lose. It is part
                // of what the total must hold, so that the second reading
                // refuses a store that dropped it.
                merged.entry(key.clone()).or_default().push(kept.clone());
            }
        }
    }
    for list in merged.values_mut() {
        list.sort_by(|a, b| (a.at, &a.operation).cmp(&(b.at, &b.operation)));
    }
    merged
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn a_standing_that_counts_beats_one_that_does_not_but_for_a_reservation_not_yet_closed() {
        use Standing::{Committed, Released, Reserved, Unknown};
        // (backup, records, merged, whether the operator is told)
        let table = [
            (Reserved, Reserved, Reserved, false),
            (Reserved, Unknown, Unknown, false),
            (Reserved, Committed, Committed, false),
            // The call ended after the backup was taken, and spent nothing.
            (Reserved, Released, Released, false),
            (Unknown, Reserved, Unknown, false),
            (Unknown, Unknown, Unknown, false),
            (Unknown, Committed, Committed, false),
            (Unknown, Released, Unknown, true),
            (Committed, Reserved, Committed, false),
            (Committed, Unknown, Committed, false),
            (Committed, Committed, Committed, false),
            (Committed, Released, Committed, true),
            (Released, Reserved, Reserved, true),
            (Released, Unknown, Unknown, true),
            (Released, Committed, Committed, true),
            (Released, Released, Released, false),
        ];
        for (backup, records, merged, told) in table {
            assert_eq!(
                merge_standing(backup, records),
                (merged, told),
                "backup {backup:?}, records {records:?}"
            );
        }
    }

    #[test]
    fn a_merged_standing_counts_unless_the_records_closed_a_call_the_backup_had_open() {
        use Standing::{Committed, Released, Reserved, Unknown};
        for backup in [Reserved, Unknown, Committed, Released] {
            for records in [Reserved, Unknown, Committed, Released] {
                let (merged, _) = merge_standing(backup, records);
                let allowed_to_stop_counting = backup == Reserved && records == Released;
                if backup.counts() || records.counts() {
                    assert!(
                        merged.counts() || allowed_to_stop_counting,
                        "{backup:?} and {records:?} gave {merged:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_runs_a_list_lacks_are_found() {
        let runs = |present: &[u64], top| missing(present.iter().copied(), top);
        assert_eq!(runs(&[], 0), vec![]);
        assert_eq!(runs(&[], 3), vec![(1, 3)]);
        assert_eq!(runs(&[1, 2, 3], 3), vec![]);
        assert_eq!(runs(&[2], 3), vec![(1, 1), (3, 3)]);
        assert_eq!(runs(&[1, 3, 5], 5), vec![(2, 2), (4, 4)]);
        assert_eq!(
            runs(&[1, 2, 9], 3),
            vec![(3, 3)],
            "numbers above the top are not looked at"
        );
        assert_eq!(runs(&[0, 1, 2], 2), vec![], "zero is not a sequence number");
        assert_eq!(runs(&[0], 3), vec![(1, 3)]);
        assert_eq!(runs(&[u64::MAX], u64::MAX), vec![(1, u64::MAX - 1)]);
        assert_eq!(runs(&[1, u64::MAX], u64::MAX), vec![(2, u64::MAX - 1)]);
    }

    proptest! {
        #[test]
        fn the_runs_a_list_lacks_are_the_numbers_not_in_it(
            present in prop::collection::btree_set(0_u64..60, 0..40),
            top in 0_u64..60,
        ) {
            let mut expected: Vec<(u64, u64)> = Vec::new();
            for n in 1..=top {
                if present.contains(&n) {
                    continue;
                }
                match expected.last_mut() {
                    Some((_, last)) if last.checked_add(1) == Some(n) => *last = n,
                    _ => expected.push((n, n)),
                }
            }
            prop_assert_eq!(missing(present.iter().copied(), top), expected);
        }
    }
}
