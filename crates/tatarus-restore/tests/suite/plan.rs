//! The plan that compares the records with a restored store.

use std::time::Duration;

use tatarus_core::{Outcome, UnixMillis};
use tatarus_restore::{
    Conflict, Coverage, Evidence, Finding, MAX_INFORMATIONAL_FINDINGS, Plan, PlanError, Rebuilt,
    RestoredStore, rebuild,
};
use tatarus_token::{Reservation, Standing};
use tatarus_wal::VerifiedRecord;

use super::common::{
    Archive, Call, HOUR, NOW, SECOND, WINDOW, World, agent_key, digest, empty_store, op_n,
    registry, revocation, store_with, ticket_id, total, user_key,
};

/// When the restored store was brought up.
fn restored_at() -> UnixMillis {
    NOW.minus(Duration::from_secs(10 * 60))
}

fn before(by: Duration) -> UnixMillis {
    NOW.minus(by)
}

fn minted(w: &World, call: &Call) -> Vec<VerifiedRecord> {
    vec![w.intent(call), w.mint(call)]
}

struct Run {
    evidence: Evidence,
    rebuilt: Rebuilt,
}

fn read(w: &World, records: Vec<VerifiedRecord>, calls: &[Call]) -> Run {
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(calls), NOW).unwrap();
    Run { evidence, rebuilt }
}

fn plan_of(run: &Run, store: &RestoredStore) -> Plan {
    Plan::new(&run.evidence, &run.rebuilt, store, restored_at()).unwrap()
}

fn reservation(call: &Call, standing: Standing) -> Reservation {
    call.reservation(standing)
}

fn amounts(plan: &Plan) -> Vec<u64> {
    plan.totals()[&user_key(1)]
        .iter()
        .map(|r| r.amount)
        .collect()
}

fn findings_of(plan: &Plan) -> Vec<Finding> {
    plan.findings().to_vec()
}

// ---- Totals ---------------------------------------------------------------

#[test]
fn a_call_the_backup_lacks_is_in_the_plan() {
    let w = World::new();
    let in_backup = Call::new(1, 3_000, before(HOUR.saturating_mul(5)));
    let since = Call::new(2, 2_500, before(HOUR));
    let mut records = minted(&w, &in_backup);
    records.extend(minted(&w, &since));
    let run = read(&w, records, &[in_backup.clone(), since.clone()]);
    let store = store_with(&[reservation(&in_backup, Standing::Committed)]);

    let plan = plan_of(&run, &store);
    assert_eq!(amounts(&plan), vec![3_000, 2_500]);
    assert_eq!(plan.totals()[&agent_key()].len(), 2);
    assert!(plan.findings().is_empty(), "{:?}", plan.findings());
    assert_eq!(plan.blockers().count(), 0);
    assert_eq!(plan.restored_at(), restored_at());
    assert_eq!(plan.as_of(), NOW);
}

#[test]
fn a_reservation_in_both_is_planned_once() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let run = read(&w, minted(&w, &call), std::slice::from_ref(&call));
    let store = store_with(&[reservation(&call, Standing::Reserved)]);
    let plan = plan_of(&run, &store);
    assert_eq!(
        plan.totals()[&user_key(1)],
        vec![reservation(&call, Standing::Reserved)]
    );
    assert!(plan.findings().is_empty());
}

#[test]
fn amounts_that_differ_take_the_larger_and_are_reported() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let run = read(&w, minted(&w, &call), std::slice::from_ref(&call));

    // The backup is smaller than the records.
    let mut small = reservation(&call, Standing::Reserved);
    small.amount = 100;
    let plan = plan_of(&run, &store_with(&[small]));
    assert_eq!(amounts(&plan), vec![3_000]);
    assert!(findings_of(&plan).contains(&Finding::AmountDiffers {
        key: user_key(1),
        operation: call.operation(),
        records: 3_000,
        backup: 100,
    }));
    assert_eq!(
        plan.blockers().count(),
        0,
        "it is for the operator, not a stop"
    );

    // The backup is larger than the records.
    let mut large = reservation(&call, Standing::Reserved);
    large.amount = 9_000;
    let plan = plan_of(&run, &store_with(&[large]));
    assert_eq!(amounts(&plan), vec![9_000]);
    assert!(findings_of(&plan).iter().any(|f| matches!(
        f,
        Finding::AmountDiffers {
            records: 3_000,
            backup: 9_000,
            ..
        }
    )));
}

#[test]
fn the_later_time_is_planned_so_that_the_reservation_counts_for_longer() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let run = read(&w, minted(&w, &call), std::slice::from_ref(&call));
    let from_records = reservation(&call, Standing::Reserved).at;

    let mut later = reservation(&call, Standing::Reserved);
    later.at = from_records.plus(SECOND);
    let plan = plan_of(&run, &store_with(std::slice::from_ref(&later)));
    assert_eq!(plan.totals()[&user_key(1)][0].at, later.at);

    let mut earlier = reservation(&call, Standing::Reserved);
    earlier.at = from_records.minus(SECOND);
    let plan = plan_of(&run, &store_with(&[earlier]));
    assert_eq!(plan.totals()[&user_key(1)][0].at, from_records);
    assert!(
        plan.findings().is_empty(),
        "a difference in time is not worth the operator's attention"
    );
}

#[test]
fn a_call_that_ended_after_the_backup_is_planned_as_it_ended() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::Rejected,
        call.at.plus(SECOND.saturating_mul(5)),
    ));
    let run = read(&w, records, std::slice::from_ref(&call));
    // The backup was taken while the call was open.
    let plan = plan_of(&run, &store_with(&[reservation(&call, Standing::Reserved)]));
    assert_eq!(plan.totals()[&user_key(1)][0].standing, Standing::Released);
    assert!(plan.findings().is_empty());
}

#[test]
fn a_backup_that_has_a_call_confirmed_and_records_that_release_it_keep_it_counting() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::NotSent,
        call.at.plus(SECOND.saturating_mul(5)),
    ));
    let run = read(&w, records, std::slice::from_ref(&call));
    let plan = plan_of(
        &run,
        &store_with(&[reservation(&call, Standing::Committed)]),
    );
    assert_eq!(plan.totals()[&user_key(1)][0].standing, Standing::Committed);
    assert!(findings_of(&plan).contains(&Finding::StandingDiffers {
        key: user_key(1),
        operation: call.operation(),
    }));
}

#[test]
fn a_backup_that_has_a_call_released_and_records_that_count_it_make_it_count() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let run = read(&w, minted(&w, &call), std::slice::from_ref(&call));
    let plan = plan_of(&run, &store_with(&[reservation(&call, Standing::Released)]));
    assert_eq!(plan.totals()[&user_key(1)][0].standing, Standing::Reserved);
    assert!(findings_of(&plan).contains(&Finding::StandingDiffers {
        key: user_key(1),
        operation: call.operation(),
    }));
}

#[test]
fn a_reservation_only_the_backup_holds_is_reported_when_it_counts() {
    let w = World::new();
    let known = Call::new(1, 100, before(HOUR));
    let unknown = Call::new(2, 7_000, before(HOUR));
    let run = read(&w, minted(&w, &known), std::slice::from_ref(&known));
    let store = store_with(&[
        reservation(&known, Standing::Reserved),
        reservation(&unknown, Standing::Committed),
    ]);
    let plan = plan_of(&run, &store);
    let mut required = amounts(&plan);
    required.sort_unstable();
    assert_eq!(
        required,
        vec![100, 7_000],
        "the plan requires what the records show and what only the backup holds"
    );
    let only_backup: Vec<_> = plan
        .findings()
        .iter()
        .filter(|f| matches!(f, Finding::OnlyInBackup { .. }))
        .collect();
    assert_eq!(
        only_backup.len(),
        2,
        "under the user's total and the agent's"
    );
    assert!(findings_of(&plan).contains(&Finding::OnlyInBackup {
        key: user_key(1),
        operation: unknown.operation(),
    }));
    assert_eq!(
        plan.blockers().count(),
        0,
        "the store keeps it; the plan never removes"
    );
}

#[test]
fn a_reservation_only_the_backup_holds_is_not_reported_when_it_cannot_count() {
    let w = World::new();
    let known = Call::new(1, 100, before(HOUR));
    let run = read(&w, minted(&w, &known), std::slice::from_ref(&known));
    let released = Call::new(2, 7_000, before(HOUR));
    let expired = Call::new(3, 7_000, before(WINDOW.saturating_mul(2)));
    let store = store_with(&[
        reservation(&known, Standing::Reserved),
        reservation(&released, Standing::Released),
        reservation(&expired, Standing::Committed),
    ]);
    let plan = plan_of(&run, &store);
    assert!(plan.findings().is_empty(), "{:?}", plan.findings());
}

#[test]
fn a_reservation_only_the_backup_holds_counts_for_exactly_its_window() {
    // The totals are read at NOW. A reservation made a window before that no
    // longer counts, and one made a millisecond later does.
    let w = World::new();
    let known = Call::new(1, 100, before(HOUR));
    let run = read(&w, minted(&w, &known), std::slice::from_ref(&known));
    let at_the_edge = Call::new(2, 7_000, before(WINDOW).minus(SECOND));
    let store = store_with(&[
        reservation(&known, Standing::Reserved),
        reservation(&at_the_edge, Standing::Committed),
    ]);
    assert_eq!(
        reservation(&at_the_edge, Standing::Committed).at,
        before(WINDOW)
    );
    assert!(
        plan_of(&run, &store).findings().is_empty(),
        "a reservation a whole window old cannot count"
    );

    let inside = Call::new(
        3,
        7_000,
        before(WINDOW).minus(SECOND).plus(Duration::from_millis(1)),
    );
    let store = store_with(&[
        reservation(&known, Standing::Reserved),
        reservation(&inside, Standing::Committed),
    ]);
    let plan = plan_of(&run, &store);
    assert!(findings_of(&plan).contains(&Finding::OnlyInBackup {
        key: user_key(1),
        operation: inside.operation(),
    }));
}

#[test]
fn a_limit_that_was_not_rebuilt_has_no_totals_in_the_plan() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    // The request is gone, so the limit is held.
    let run = read(&w, minted(&w, &call), &[]);
    assert!(run.rebuilt.served().is_empty());
    let plan = plan_of(&run, &store_with(&[reservation(&call, Standing::Reserved)]));
    assert!(plan.totals().is_empty());
    assert!(plan.served().is_empty());
    assert!(
        plan.findings().is_empty(),
        "a held limit is the rebuild's to report"
    );
}

#[test]
fn reservations_are_planned_in_the_order_they_were_made() {
    let w = World::new();
    let first = Call::new(1, 100, before(HOUR.saturating_mul(5)));
    let second = Call::new(2, 200, before(HOUR.saturating_mul(4)));
    let mut records = minted(&w, &second);
    records.extend(minted(&w, &first));
    let run = read(&w, records, &[first.clone(), second.clone()]);
    // The backup says the first was made later than the second.
    let mut shifted = reservation(&first, Standing::Committed);
    shifted.at = second.at.plus(HOUR);
    let plan = plan_of(&run, &store_with(&[shifted]));
    let order: Vec<_> = plan.totals()[&user_key(1)]
        .iter()
        .map(|r| r.amount)
        .collect();
    assert_eq!(order, vec![200, 100]);
}

// ---- The records must reach the restore -----------------------------------

#[test]
fn records_that_end_before_the_restore_make_no_plan() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let (sorted, _) = w.sort(minted(&w, &call));
    let short = restored_at().minus(Duration::from_millis(1));
    let evidence = Evidence::from_verified(
        &sorted,
        Coverage::new(NOW.minus(WINDOW.saturating_mul(2)), short).unwrap(),
    );
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    assert_eq!(
        Plan::new(&evidence, &rebuilt, &empty_store(), restored_at()),
        Err(PlanError::CoverageEndsBeforeRestore {
            through: short,
            restored_at: restored_at(),
        })
    );
}

#[test]
fn records_that_end_exactly_at_the_restore_are_enough() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let (sorted, _) = w.sort(minted(&w, &call));
    let evidence = Evidence::from_verified(
        &sorted,
        Coverage::new(NOW.minus(WINDOW.saturating_mul(2)), restored_at()).unwrap(),
    );
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    assert!(Plan::new(&evidence, &rebuilt, &empty_store(), restored_at()).is_ok());
}

#[test]
fn totals_rebuilt_as_of_a_time_before_the_restore_make_no_plan() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let later = NOW.plus(HOUR);
    let (sorted, _) = w.sort(minted(&w, &call));
    // Records read after the restore, and totals rebuilt before it.
    let evidence = Evidence::from_verified(
        &sorted,
        Coverage::new(NOW.minus(WINDOW.saturating_mul(2)), later.plus(HOUR)).unwrap(),
    );
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    assert_eq!(
        Plan::new(&evidence, &rebuilt, &empty_store(), later),
        Err(PlanError::RebuiltBeforeRestore {
            as_of: NOW,
            restored_at: later,
        })
    );
}

#[test]
fn totals_rebuilt_exactly_at_the_restore_are_enough() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let (sorted, _) = w.sort(minted(&w, &call));
    let evidence = Evidence::from_verified(
        &sorted,
        Coverage::new(NOW.minus(WINDOW.saturating_mul(2)), restored_at()).unwrap(),
    );
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), restored_at()).unwrap();
    assert_eq!(rebuilt.as_of(), restored_at());
    assert!(Plan::new(&evidence, &rebuilt, &empty_store(), restored_at()).is_ok());
}

// ---- Approvals ------------------------------------------------------------

#[test]
fn a_ticket_used_after_the_backup_must_be_consumed() {
    let w = World::new();
    let one = Call::new(1, 100, before(HOUR));
    let two = Call::new(2, 100, before(HOUR));
    let mut records = minted(&w, &one);
    records.extend(minted(&w, &two));
    records.push(w.approval_use(1, &one, one.at));
    records.push(w.approval_use(2, &two, two.at));
    let run = read(&w, records, &[one, two]);

    let none_consumed = plan_of(&run, &empty_store());
    assert_eq!(
        none_consumed.tickets_to_consume(),
        &[ticket_id(1), ticket_id(2)]
    );
    assert!(
        run.evidence.conflicts().is_empty() && none_consumed.findings().is_empty(),
        "a ticket used once is not a finding: {:?}",
        none_consumed.findings()
    );

    let one_consumed = RestoredStore::new(Vec::new(), [ticket_id(1)], []).unwrap();
    assert_eq!(
        plan_of(&run, &one_consumed).tickets_to_consume(),
        &[ticket_id(2)]
    );

    let both =
        RestoredStore::new(Vec::new(), [ticket_id(1), ticket_id(2), ticket_id(3)], []).unwrap();
    assert!(plan_of(&run, &both).tickets_to_consume().is_empty());
}

#[test]
fn one_use_read_from_two_replicas_is_one_use() {
    let w = World::new();
    let call = Call::new(1, 100, before(HOUR));
    let used = w.approval_use(1, &call, call.at);
    let run = read(&w, vec![used.clone(), used], &[]);
    assert!(
        run.evidence.conflicts().is_empty(),
        "{:?}",
        run.evidence.conflicts()
    );
    let plan = plan_of(&run, &empty_store());
    assert_eq!(plan.tickets_to_consume(), &[ticket_id(1)]);
    assert!(plan.findings().is_empty(), "{:?}", plan.findings());
}

#[test]
fn a_ticket_recorded_as_used_twice_is_reported_and_consumed_once() {
    let w = World::new();
    let one = Call::new(1, 100, before(HOUR));
    let two = Call::new(2, 100, before(HOUR));
    let records = vec![
        w.approval_use(1, &one, one.at),
        w.approval_use(1, &two, two.at),
    ];
    let run = read(&w, records, &[]);
    let plan = plan_of(&run, &empty_store());
    assert_eq!(plan.tickets_to_consume(), &[ticket_id(1)]);
    assert!(
        findings_of(&plan).contains(&Finding::Conflict(Conflict::TicketUsedTwice {
            ticket: ticket_id(1)
        }))
    );
    assert_eq!(
        plan.blockers().count(),
        0,
        "the ticket stays consumed either way"
    );
}

// ---- Revocations ----------------------------------------------------------

fn store_with_revocations(sequences: impl IntoIterator<Item = (u64, u8)>) -> RestoredStore {
    RestoredStore::new(
        Vec::new(),
        [],
        sequences
            .into_iter()
            .map(|(sequence, entry)| (sequence, digest(entry))),
    )
    .unwrap()
}

fn revocation_run(w: &World, records: Vec<VerifiedRecord>) -> Run {
    read(w, records, &[])
}

/// Entries 1 to `last`, each with the digest of its own number.
fn held_up_to(last: u64) -> Vec<(u64, u8)> {
    (1..=last).map(|n| (n, u8::try_from(n).unwrap())).collect()
}

#[test]
fn revocations_accepted_after_the_backup_are_to_be_applied_in_order() {
    let w = World::new();
    let records = vec![
        w.revocation(42, 42, NOW.minus(HOUR), true),
        w.revocation(41, 41, NOW.minus(HOUR), true),
    ];
    let run = revocation_run(&w, records);
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    let steps: Vec<_> = plan
        .revocations_to_apply()
        .iter()
        .map(|s| (s.sequence, s.entry_digest))
        .collect();
    assert_eq!(steps, vec![(41, digest(41)), (42, digest(42))]);
    assert_eq!(
        plan.revocations_to_apply()[0].target,
        super::common::revocation(41, 41, NOW, true).target
    );
    assert_eq!(plan.blockers().count(), 0);
}

#[test]
fn an_entry_the_store_already_holds_is_not_applied_again() {
    let w = World::new();
    let run = revocation_run(&w, vec![w.revocation(40, 40, NOW.minus(HOUR), true)]);
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    assert!(plan.revocations_to_apply().is_empty());
    assert_eq!(plan.blockers().count(), 0);
}

#[test]
fn a_store_ahead_of_the_records_needs_nothing_applied() {
    let w = World::new();
    let run = revocation_run(&w, Vec::new());
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    assert!(plan.revocations_to_apply().is_empty());
    assert_eq!(plan.blockers().count(), 0);
}

#[test]
fn a_gap_between_the_store_and_the_records_stops_the_restore() {
    let w = World::new();
    let run = revocation_run(&w, vec![w.revocation(43, 43, NOW.minus(HOUR), true)]);
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    let blockers: Vec<_> = plan.blockers().cloned().collect();
    assert_eq!(
        blockers,
        vec![Finding::RevocationsMissing { from: 41, to: 42 }]
    );
    assert!(blockers[0].blocks_opening());
}

#[test]
fn a_hole_inside_the_store_that_the_records_do_not_fill_stops_the_restore() {
    let w = World::new();
    let run = revocation_run(&w, Vec::new());
    let store = store_with_revocations([(1, 1), (2, 2), (4, 4)]);
    let plan = plan_of(&run, &store);
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::RevocationsMissing { from: 3, to: 3 }]
    );
}

#[test]
fn records_that_fill_a_hole_in_the_store_are_applied() {
    let w = World::new();
    let run = revocation_run(&w, vec![w.revocation(3, 3, NOW.minus(HOUR), true)]);
    let plan = plan_of(&run, &store_with_revocations([(1, 1), (2, 2), (4, 4)]));
    assert_eq!(plan.blockers().count(), 0);
    assert_eq!(plan.revocations_to_apply().len(), 1);
}

#[test]
fn an_empty_store_needs_the_records_to_start_at_one() {
    let w = World::new();
    let from_one = vec![
        w.revocation(1, 1, NOW.minus(HOUR), true),
        w.revocation(2, 2, NOW.minus(HOUR), true),
    ];
    let plan = plan_of(&revocation_run(&w, from_one), &empty_store());
    assert_eq!(plan.blockers().count(), 0);
    assert_eq!(plan.revocations_to_apply().len(), 2);

    let from_three = vec![w.revocation(3, 3, NOW.minus(HOUR), true)];
    let plan = plan_of(&revocation_run(&w, from_three), &empty_store());
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::RevocationsMissing { from: 1, to: 2 }]
    );
}

#[test]
fn a_different_entry_at_a_sequence_than_the_records_say_stops_the_restore() {
    let w = World::new();
    let run = revocation_run(&w, vec![w.revocation(40, 40, NOW.minus(HOUR), true)]);
    let mut held = held_up_to(40);
    held[39] = (40, 99);
    let plan = plan_of(&run, &store_with_revocations(held));
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::RevocationDiffers { sequence: 40 }]
    );
    assert!(
        plan.revocations_to_apply().is_empty(),
        "it is not replaced; a person decides"
    );
}

#[test]
fn two_entries_accepted_at_one_sequence_stop_the_restore() {
    let w = World::new();
    let records = vec![
        w.revocation(41, 41, NOW.minus(HOUR), true),
        w.revocation(41, 77, NOW.minus(HOUR), true),
    ];
    let run = revocation_run(&w, records);
    assert_eq!(
        run.evidence.conflicts(),
        vec![Conflict::TwoRevocations { sequence: 41 }]
    );
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::Conflict(Conflict::TwoRevocations { sequence: 41 })]
    );
    assert!(
        plan.revocations_to_apply().is_empty(),
        "neither entry is chosen"
    );
}

#[test]
fn one_entry_recorded_before_and_after_the_database_stored_it_is_one_entry() {
    let w = World::new();
    let records = vec![
        w.revocation(41, 41, NOW.minus(HOUR), false),
        w.revocation(41, 41, NOW.minus(HOUR).plus(SECOND), true),
    ];
    let run = revocation_run(&w, records);
    assert!(
        run.evidence.conflicts().is_empty(),
        "{:?}",
        run.evidence.conflicts()
    );
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    assert_eq!(plan.blockers().count(), 0);
    assert_eq!(plan.revocations_to_apply().len(), 1);
}

#[test]
fn the_same_entry_naming_two_targets_at_one_sequence_is_a_conflict() {
    let w = World::new();
    let one = super::common::revocation(41, 41, NOW.minus(HOUR), false);
    let mut another_target = super::common::revocation(41, 41, NOW.minus(HOUR), true);
    another_target.target = tatarus_wal::statement::RevocationTarget::Txn(super::common::txn(2));
    let records = vec![w.revocation_of(one), w.revocation_of(another_target)];
    let run = revocation_run(&w, records);
    assert_eq!(
        run.evidence.conflicts(),
        vec![Conflict::TwoRevocations { sequence: 41 }]
    );
}

#[test]
fn two_different_entries_at_one_sequence_are_a_conflict_even_when_they_name_one_target() {
    let w = World::new();
    let first = revocation(7, 7, before(HOUR), true);
    let mut second = first.clone();
    second.entry_digest = digest(8);
    assert_eq!(first.target, second.target);
    let run = read(
        &w,
        vec![w.revocation_of(first), w.revocation_of(second)],
        &[],
    );
    assert!(
        run.evidence
            .conflicts()
            .contains(&Conflict::TwoRevocations { sequence: 7 }),
        "{:?}",
        run.evidence.conflicts()
    );
}

#[test]
fn a_revocation_record_at_sequence_zero_stops_the_restore_and_is_not_a_step_to_apply() {
    // The numbers of a list run from 1. A step at 0 could never be applied,
    // and the gate would refuse for a reason no finding explains.
    let w = World::new();
    let run = read(
        &w,
        vec![w.revocation(0, 7, before(Duration::from_secs(60)), true)],
        &[],
    );
    assert_eq!(
        run.evidence.conflicts(),
        vec![Conflict::RevocationAtSequenceZero]
    );
    let plan = plan_of(&run, &empty_store());
    assert!(plan.revocations_to_apply().is_empty());
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::Conflict(Conflict::RevocationAtSequenceZero)]
    );
    let mut gate = tatarus_restore::RestoreGate::begin(restored_at());
    assert!(matches!(
        gate.open(&plan, &empty_store(), NOW),
        Err(tatarus_restore::OpenRefusal::Blocked { .. })
    ));
}

#[test]
fn one_revocation_read_from_two_replicas_is_one_revocation() {
    let w = World::new();
    let record = w.revocation(7, 7, before(HOUR), true);
    let run = read(&w, vec![record.clone(), record], &[]);
    assert!(
        run.evidence.conflicts().is_empty(),
        "{:?}",
        run.evidence.conflicts()
    );
}

#[test]
fn one_entry_at_two_sequences_stops_the_restore() {
    let w = World::new();
    let records = vec![
        w.revocation(41, 41, NOW.minus(HOUR), true),
        w.revocation(42, 41, NOW.minus(HOUR), true),
    ];
    let run = revocation_run(&w, records);
    let twice = Conflict::EntryAtTwoSequences {
        entry_digest: digest(41),
    };
    assert_eq!(run.evidence.conflicts(), vec![twice.clone()]);
    let plan = plan_of(&run, &store_with_revocations(held_up_to(40)));
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::Conflict(twice)]
    );
}

// ---- What is reported -----------------------------------------------------

#[test]
fn findings_that_stop_the_restore_come_first() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.revocation(43, 43, NOW.minus(HOUR), true));
    let run = read(&w, records, std::slice::from_ref(&call));
    let mut small = reservation(&call, Standing::Reserved);
    small.amount = 5;
    let store = RestoredStore::new(
        vec![total(user_key(1), vec![small])],
        [],
        held_up_to(40).into_iter().map(|(s, e)| (s, digest(e))),
    )
    .unwrap();
    let plan = plan_of(&run, &store);
    let all = findings_of(&plan);
    assert!(all.len() >= 2);
    assert!(all[0].blocks_opening());
    assert!(
        all.iter().skip(1).all(|f| !f.blocks_opening()),
        "informational findings follow: {all:?}"
    );
}

#[test]
fn informational_findings_are_capped_and_findings_that_stop_the_restore_are_not() {
    let w = World::new();
    let run = read(&w, vec![w.revocation(43, 43, NOW.minus(HOUR), true)], &[]);
    // More reservations that count than the plan will list.
    let extra = MAX_INFORMATIONAL_FINDINGS + 50;
    let reservations: Vec<Reservation> = (0..extra)
        .map(|n| Reservation {
            operation: op_n(1_000 + u32::try_from(n).unwrap()),
            amount: 1,
            at: before(HOUR),
            standing: Standing::Committed,
        })
        .collect();
    let store = RestoredStore::new(
        vec![total(user_key(1), reservations)],
        [],
        held_up_to(40).into_iter().map(|(s, e)| (s, digest(e))),
    )
    .unwrap();
    let plan = plan_of(&run, &store);
    let informational = plan
        .findings()
        .iter()
        .filter(|f| !f.blocks_opening())
        .count();
    assert_eq!(informational, MAX_INFORMATIONAL_FINDINGS);
    assert_eq!(plan.omitted_findings(), 50);
    assert_eq!(plan.blockers().count(), 1, "the gap is still there");
}

// ---- Coverage and readings of a store -------------------------------------

#[test]
fn a_coverage_cannot_end_before_it_starts() {
    let from = NOW;
    assert_eq!(
        Coverage::new(from, from.minus(Duration::from_millis(1))),
        Err(tatarus_restore::CoverageError)
    );
    let one_instant = Coverage::new(from, from).unwrap();
    assert_eq!((one_instant.from(), one_instant.through()), (from, from));
    let span = Coverage::new(from, from.plus(HOUR)).unwrap();
    assert_eq!((span.from(), span.through()), (from, from.plus(HOUR)));
}

#[test]
fn a_reading_of_a_store_with_something_twice_is_refused() {
    use tatarus_restore::StoreError;
    let call = Call::new(1, 100, before(HOUR));
    let kept = reservation(&call, Standing::Reserved);

    let twice = RestoredStore::new(
        vec![
            total(user_key(1), vec![kept.clone()]),
            total(user_key(1), Vec::new()),
        ],
        [],
        [],
    );
    assert_eq!(twice, Err(StoreError::DuplicateTotal(user_key(1))));

    let same_call_twice =
        RestoredStore::new(vec![total(user_key(1), vec![kept.clone(), kept])], [], []);
    assert_eq!(
        same_call_twice,
        Err(StoreError::DuplicateReservation {
            key: user_key(1),
            operation: call.operation(),
        })
    );

    let sequence_twice = RestoredStore::new(Vec::new(), [], [(7, digest(1)), (7, digest(2))]);
    assert_eq!(sequence_twice, Err(StoreError::DuplicateRevocation(7)));
}
