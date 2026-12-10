//! The gate: closed until the store holds what the plan requires, and open
//! only for the limits that were rebuilt.

use std::collections::BTreeSet;
use std::time::Duration;

use tatarus_core::{Outcome, Sha256Digest, TicketId, UnixMillis};
use tatarus_restore::{
    CallClass, Evidence, MAX_PLAN_AGE, MAX_REPORTED, OpenRefusal, Plan, Refusal, RestoreGate,
    RestoredStore, Unapplied, rebuild,
};
use tatarus_token::{Reservation, Standing, Total};
use tatarus_wal::VerifiedRecord;

use super::common::{
    Archive, Call, HOUR, NOW, SECOND, World, agent_key, digest, entry_digest, limit_id,
    refund_limit_id, registry, registry_with_refunds, ticket_id, total, user_key,
};

fn restored_at() -> UnixMillis {
    NOW.minus(Duration::from_secs(10 * 60))
}

fn before(by: Duration) -> UnixMillis {
    NOW.minus(by)
}

fn minted(w: &World, call: &Call) -> Vec<VerifiedRecord> {
    vec![w.intent(call), w.mint(call)]
}

/// What a store holds, in the parts [`RestoredStore::new`] takes.
#[derive(Clone)]
struct Parts {
    totals: Vec<Total>,
    consumed: Vec<TicketId>,
    revocations: Vec<(u64, Sha256Digest)>,
}

impl Parts {
    fn build(&self) -> RestoredStore {
        RestoredStore::new(
            self.totals.clone(),
            self.consumed.clone(),
            self.revocations.clone(),
        )
        .unwrap()
    }
}

/// A restore with one call in the backup and one since, a ticket used since,
/// and a revocation accepted since.
struct Fixture {
    world: World,
    /// The records the evidence was made of, to read again later.
    records: Vec<VerifiedRecord>,
    evidence: Evidence,
    calls: Vec<Call>,
    /// The store as restored from the backup.
    before: Parts,
    /// The store after the plan was applied to it.
    applied: Parts,
    plan: Plan,
}

fn fixture() -> Fixture {
    let w = World::new();
    let in_backup = Call::new(1, 3_000, before(HOUR.saturating_mul(5)));
    let since = Call::new(2, 2_500, before(HOUR));
    let mut records = minted(&w, &in_backup);
    records.extend(minted(&w, &since));
    records.push(w.outcome(
        &since,
        Outcome::Committed,
        since.at.plus(SECOND.saturating_mul(2)),
    ));
    records.push(w.approval_use(7, &since, since.at));
    records.push(w.revocation(41, 41, before(HOUR), true));
    let evidence = w.evidence(records.clone(), NOW);
    let calls = vec![in_backup.clone(), since];
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&calls), NOW).unwrap();

    let held = |reservations: Vec<Reservation>| {
        vec![
            total(user_key(1), reservations.clone()),
            total(agent_key(), reservations),
        ]
    };
    let before = Parts {
        totals: held(vec![in_backup.reservation(Standing::Committed)]),
        consumed: Vec::new(),
        revocations: (1..=40).map(|n| (n, entry_digest(n))).collect(),
    };
    let plan = Plan::new(&evidence, &rebuilt, &before.build(), restored_at()).unwrap();
    assert_eq!(plan.blockers().count(), 0, "{:?}", plan.findings());
    let mut applied = before.clone();
    applied.totals = vec![
        total(user_key(1), plan.totals()[&user_key(1)].clone()),
        total(agent_key(), plan.totals()[&agent_key()].clone()),
    ];
    applied.consumed = plan.tickets_to_consume().to_vec();
    applied.revocations.extend(
        plan.revocations_to_apply()
            .iter()
            .map(|s| (s.sequence, s.entry_digest)),
    );
    Fixture {
        world: w,
        records,
        evidence,
        calls,
        before,
        applied,
        plan,
    }
}

fn open_at(
    gate: &mut RestoreGate,
    fixture: &Fixture,
    after: &Parts,
    now: UnixMillis,
) -> Result<(), OpenRefusal> {
    gate.open(&fixture.plan, &after.build(), now)
}

fn unapplied(refusal: OpenRefusal) -> Unapplied {
    let OpenRefusal::NotApplied(unapplied) = refusal else {
        panic!("refused for another reason: {refusal:?}");
    };
    unapplied
}

fn high_impact<'a>(limits: &'a [tatarus_token::LimitId]) -> CallClass<'a> {
    CallClass::HighImpact { limits }
}

// ---- Closed ---------------------------------------------------------------

#[test]
fn a_gate_that_has_not_opened_serves_no_high_impact_call_and_no_new_delegation() {
    let gate = RestoreGate::begin(restored_at());
    assert!(!gate.is_open());
    assert_eq!(gate.opened_at(), None);
    assert_eq!(gate.restored_at(), restored_at());
    assert_eq!(
        gate.admit(high_impact(&[limit_id()])),
        Err(Refusal::Restoring)
    );
    assert_eq!(gate.admit(high_impact(&[])), Err(Refusal::Restoring));
    assert_eq!(
        gate.admit(CallClass::NewDelegation),
        Err(Refusal::Restoring)
    );
    assert_eq!(
        gate.admit(CallClass::Other),
        Ok(()),
        "the rest of the traffic is not stopped"
    );
    assert!(!gate.serves_totals(&limit_id()));
}

#[test]
fn a_gate_that_has_not_opened_lets_no_tree_or_ticket_go_on() {
    let gate = RestoreGate::begin(restored_at());
    for created in [before(HOUR.saturating_mul(9)), restored_at(), NOW] {
        assert!(!gate.may_continue_tree(created, NOW));
        assert!(!gate.may_redeem_ticket(created, NOW));
    }
}

// ---- Opening --------------------------------------------------------------

#[test]
fn the_gate_opens_when_the_store_holds_what_the_plan_requires() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    assert_eq!(open_at(&mut gate, &f, &f.applied, NOW), Ok(()));
    assert!(gate.is_open());
    assert_eq!(gate.opened_at(), Some(NOW));
    assert_eq!(gate.admit(high_impact(&[limit_id()])), Ok(()));
    assert_eq!(
        gate.admit(high_impact(&[])),
        Ok(()),
        "a call under no limit has no total to rebuild"
    );
    assert_eq!(gate.admit(CallClass::NewDelegation), Ok(()));
    assert_eq!(gate.admit(CallClass::Other), Ok(()));
    assert!(gate.serves_totals(&limit_id()));
    assert!(!gate.serves_totals(&refund_limit_id()));
}

#[test]
fn the_store_as_restored_is_not_enough() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    let refusal = open_at(&mut gate, &f, &f.before, NOW).unwrap_err();
    let u = unapplied(refusal);
    let missing: BTreeSet<_> = u.reservations.iter().cloned().collect();
    assert_eq!(
        missing,
        BTreeSet::from([
            (user_key(1), f.calls[1].operation()),
            (agent_key(), f.calls[1].operation()),
        ])
    );
    assert_eq!(u.tickets, vec![ticket_id(7)]);
    assert_eq!(u.revocations, vec![41]);
    assert_eq!(u.gaps, vec![(41, 41)]);
    assert!(!u.more);
    assert!(!gate.is_open(), "a refused open changes nothing");
    assert_eq!(
        gate.admit(high_impact(&[limit_id()])),
        Err(Refusal::Restoring)
    );
}

#[test]
fn a_reservation_that_is_smaller_than_planned_is_not_applied() {
    let f = fixture();
    let mut after = f.applied.clone();
    for total in &mut after.totals {
        for r in &mut total.reservations {
            if r.amount == 2_500 {
                r.amount = 2_499;
            }
        }
    }
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(open_at(&mut gate, &f, &after, NOW).unwrap_err());
    assert_eq!(u.reservations.len(), 2);
    assert!(u.tickets.is_empty() && u.revocations.is_empty() && u.gaps.is_empty());
}

#[test]
fn a_reservation_that_counts_for_less_time_than_planned_is_not_applied() {
    let f = fixture();
    let mut after = f.applied.clone();
    for total in &mut after.totals {
        for r in &mut total.reservations {
            r.at = r.at.minus(SECOND);
        }
    }
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(open_at(&mut gate, &f, &after, NOW).unwrap_err());
    // Both calls' reservations are earlier than the plan's, under both totals.
    assert_eq!(u.reservations.len(), 4);
}

#[test]
fn a_reservation_released_in_the_store_that_the_plan_counts_is_not_applied() {
    let f = fixture();
    let mut after = f.applied.clone();
    for total in &mut after.totals {
        for r in &mut total.reservations {
            r.standing = Standing::Released;
        }
    }
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(open_at(&mut gate, &f, &after, NOW).unwrap_err());
    assert_eq!(u.reservations.len(), 4);
}

#[test]
fn a_store_may_hold_more_than_the_plan_requires() {
    let f = fixture();
    let mut after = f.applied.clone();
    after.consumed.push(ticket_id(8));
    after.revocations.push((42, digest(42)));
    let extra = Call::new(9, 10, before(HOUR));
    for total in &mut after.totals {
        total
            .reservations
            .push(extra.reservation(Standing::Reserved));
    }
    let mut gate = RestoreGate::begin(restored_at());
    assert_eq!(open_at(&mut gate, &f, &after, NOW), Ok(()));
}

#[test]
fn a_reservation_only_the_backup_held_is_required_of_the_store_again() {
    let f = fixture();
    let rebuilt = rebuild(&f.evidence, &registry(), &Archive::of(&f.calls), NOW).unwrap();
    // A call the receipts do not show, which the backup held as committed.
    let only_backup = Call::new(9, 6_000, before(HOUR));
    let mut backup = f.before.clone();
    for total in &mut backup.totals {
        total
            .reservations
            .push(only_backup.reservation(Standing::Committed));
    }
    let plan = Plan::new(&f.evidence, &rebuilt, &backup.build(), restored_at()).unwrap();
    assert_eq!(plan.blockers().count(), 0, "{:?}", plan.findings());

    // A store that holds what the records show and not that reservation: a
    // total that fell from 9,000 to 3,000 between the two readings.
    let mut gate = RestoreGate::begin(restored_at());
    let refused = gate
        .open(&plan, &f.applied.build(), NOW)
        .expect_err("a store that lost a reservation must not open the gate");
    let missing = unapplied(refused);
    assert_eq!(
        missing.reservations,
        vec![
            (user_key(1), only_backup.operation()),
            (agent_key(), only_backup.operation())
        ]
    );

    // A store that keeps it opens.
    let mut kept = f.applied.clone();
    kept.totals = vec![
        total(user_key(1), plan.totals()[&user_key(1)].clone()),
        total(agent_key(), plan.totals()[&agent_key()].clone()),
    ];
    assert_eq!(gate.open(&plan, &kept.build(), NOW), Ok(()));
}

#[test]
fn a_ticket_the_store_does_not_refuse_is_not_applied() {
    let f = fixture();
    let mut after = f.applied.clone();
    after.consumed.clear();
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(open_at(&mut gate, &f, &after, NOW).unwrap_err());
    assert_eq!(u.tickets, vec![ticket_id(7)]);
}

#[test]
fn a_revocation_the_store_lacks_or_holds_differently_is_not_applied() {
    let f = fixture();
    let mut lacks = f.applied.clone();
    lacks.revocations.retain(|(sequence, _)| *sequence != 41);
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(open_at(&mut gate, &f, &lacks, NOW).unwrap_err());
    assert_eq!(u.revocations, vec![41]);
    assert_eq!(u.gaps, vec![(41, 41)]);

    let mut differs = f.applied.clone();
    for (sequence, entry) in &mut differs.revocations {
        if *sequence == 41 {
            *entry = digest(99);
        }
    }
    let u = unapplied(open_at(&mut gate, &f, &differs, NOW).unwrap_err());
    assert_eq!(u.revocations, vec![41]);
    assert!(u.gaps.is_empty(), "the number is there, with another entry");
}

#[test]
fn a_gap_in_the_revocation_list_after_the_plan_was_applied_is_not_applied() {
    let f = fixture();
    let mut after = f.applied.clone();
    after.revocations.retain(|(sequence, _)| *sequence != 12);
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(open_at(&mut gate, &f, &after, NOW).unwrap_err());
    assert_eq!(u.gaps, vec![(12, 12)]);
    assert!(u.revocations.is_empty());
}

#[test]
fn what_a_refusal_names_is_cut_short_and_says_so() {
    let w = World::new();
    let calls: Vec<Call> = (1..=40).map(|n| Call::new(n, 1, before(HOUR))).collect();
    let mut records = Vec::new();
    for call in &calls {
        records.extend(minted(&w, call));
    }
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&calls), NOW).unwrap();
    let empty = RestoredStore::new(Vec::new(), [], []).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &empty, restored_at()).unwrap();
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(gate.open(&plan, &empty, NOW).unwrap_err());
    assert_eq!(
        u.reservations.len(),
        MAX_REPORTED,
        "80 are missing and 32 are named"
    );
    assert!(u.more);
}

// ---- A plan that does not fit ---------------------------------------------

#[test]
fn a_plan_for_another_restore_does_not_open_the_gate() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at().plus(Duration::from_millis(1)));
    assert_eq!(
        open_at(&mut gate, &f, &f.applied, NOW),
        Err(OpenRefusal::PlanForAnotherRestore)
    );
    assert!(!gate.is_open());
}

#[test]
fn a_plan_from_the_future_does_not_open_the_gate() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    let earlier = NOW.minus(Duration::from_millis(1));
    assert_eq!(
        open_at(&mut gate, &f, &f.applied, earlier),
        Err(OpenRefusal::PlanFromTheFuture)
    );
}

#[test]
fn a_plan_is_good_for_exactly_its_age_limit() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    let too_late = NOW.plus(MAX_PLAN_AGE).plus(Duration::from_millis(1));
    assert_eq!(
        open_at(&mut gate, &f, &f.applied, too_late),
        Err(OpenRefusal::PlanTooOld)
    );
    assert!(!gate.is_open());
    assert_eq!(
        open_at(&mut gate, &f, &f.applied, NOW.plus(MAX_PLAN_AGE)),
        Ok(())
    );
    assert_eq!(gate.opened_at(), Some(NOW.plus(MAX_PLAN_AGE)));
}

#[test]
fn a_plan_made_from_records_read_hours_ago_is_too_old_however_recently_it_was_made() {
    // The age bound exists because a second writer could have recorded what
    // the plan does not show. It is measured from the records.
    let f = fixture();
    let six_hours = HOUR.saturating_mul(6);
    let stale_through = NOW.minus(six_hours);
    let evidence = f.world.evidence(f.records.clone(), stale_through);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&f.calls), NOW).unwrap();
    // The restore was brought up before the records were read.
    let restored = stale_through.minus(Duration::from_secs(60));
    let plan = Plan::new(&evidence, &rebuilt, &f.applied.build(), restored).unwrap();
    assert_eq!(plan.as_of(), stale_through);
    let mut gate = RestoreGate::begin(restored);
    assert_eq!(
        gate.open(&plan, &f.applied.build(), NOW),
        Err(OpenRefusal::PlanTooOld)
    );
}

#[test]
fn a_plan_with_a_finding_that_stops_the_restore_does_not_open_the_gate() {
    let w = World::new();
    let records = vec![w.revocation(43, 43, before(HOUR), true)];
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::default(), NOW).unwrap();
    let store = RestoredStore::new(Vec::new(), [], (1..=40).map(|n| (n, entry_digest(n)))).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &store, restored_at()).unwrap();
    let mut gate = RestoreGate::begin(restored_at());
    // Even a store that holds everything the plan lists is refused.
    let refusal = gate.open(&plan, &store, NOW).unwrap_err();
    let OpenRefusal::Blocked { blockers, more } = refusal else {
        panic!("refused for another reason: {refusal:?}");
    };
    assert_eq!(blockers.len(), 1);
    assert!(!more);
    assert!(!gate.is_open());
}

#[test]
fn the_findings_that_stop_the_restore_are_listed_up_to_a_limit() {
    let w = World::new();
    let evidence = w.evidence(Vec::new(), NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::default(), NOW).unwrap();
    // Every other sequence number is held, so every other one is missing.
    let store = RestoredStore::new(
        Vec::new(),
        [],
        (1..=100_u64).step_by(2).map(|n| (n, entry_digest(n))),
    )
    .unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &store, restored_at()).unwrap();
    assert!(plan.blockers().count() > MAX_REPORTED);
    let mut gate = RestoreGate::begin(restored_at());
    let refusal = gate.open(&plan, &store, NOW).unwrap_err();
    let OpenRefusal::Blocked { blockers, more } = refusal else {
        panic!("refused for another reason: {refusal:?}");
    };
    assert_eq!(blockers.len(), MAX_REPORTED);
    assert!(more);
}

// ---- What an open gate serves ---------------------------------------------

#[test]
fn a_limit_the_restore_does_not_know_stays_closed_once_the_gate_is_open() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    open_at(&mut gate, &f, &f.applied, NOW).unwrap();
    // A limit a policy rule sets, or a tool the snapshot does not limit.
    let unknown = tatarus_token::LimitId::parse("policy:velocity").unwrap();
    assert_eq!(
        gate.admit(high_impact(&[limit_id(), unknown.clone()])),
        Err(Refusal::TotalNotRebuilt(unknown))
    );
    assert_eq!(
        gate.admit(high_impact(&[refund_limit_id(), limit_id()])),
        Err(Refusal::TotalNotRebuilt(refund_limit_id())),
        "one limit not rebuilt is enough, wherever it is in the list"
    );
}

#[test]
fn a_limit_that_was_held_is_closed_and_the_others_are_open() {
    let w = World::new();
    let pay = Call::new(1, 100, before(HOUR));
    let refund = Call::new(2, 200, before(HOUR)).tool("refund.create");
    let mut records = minted(&w, &pay);
    records.extend(minted(&w, &refund));
    let evidence = w.evidence(records, NOW);
    // The refund's request is gone.
    let rebuilt = rebuild(
        &evidence,
        &registry_with_refunds(),
        &Archive::of(&[pay]),
        NOW,
    )
    .unwrap();
    let empty = RestoredStore::new(Vec::new(), [], []).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &empty, restored_at()).unwrap();
    let applied = RestoredStore::new(
        vec![
            total(user_key(1), plan.totals()[&user_key(1)].clone()),
            total(agent_key(), plan.totals()[&agent_key()].clone()),
        ],
        [],
        [],
    )
    .unwrap();
    let mut gate = RestoreGate::begin(restored_at());
    gate.open(&plan, &applied, NOW).unwrap();
    assert_eq!(gate.admit(high_impact(&[limit_id()])), Ok(()));
    assert_eq!(
        gate.admit(high_impact(&[refund_limit_id()])),
        Err(Refusal::TotalNotRebuilt(refund_limit_id()))
    );
}

// ---- Opening again --------------------------------------------------------

/// The fixture's plan, made again from the records read `later` after the
/// first reading, with `registry`. A plan is as new as the records it was made
/// from, so the records are read again.
fn replan(
    f: &Fixture,
    later: Duration,
    registry: &tatarus_restore::RegistrySnapshot,
    archive: &Archive,
) -> Plan {
    let now = NOW.plus(later);
    let evidence = f.world.evidence(f.records.clone(), now);
    let rebuilt = rebuild(&evidence, registry, archive, now).unwrap();
    Plan::new(&evidence, &rebuilt, &f.applied.build(), restored_at()).unwrap()
}

#[test]
fn an_open_gate_does_not_open_again_on_the_plan_it_opened_on_or_an_older_one() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    open_at(&mut gate, &f, &f.applied, NOW).unwrap();
    assert_eq!(
        open_at(&mut gate, &f, &f.applied, NOW),
        Err(OpenRefusal::PlanNotNewer)
    );
    let older = replan(&f, Duration::ZERO, &registry(), &Archive::of(&f.calls));
    assert_eq!(
        gate.open(&older, &f.applied.build(), NOW),
        Err(OpenRefusal::PlanNotNewer),
        "a plan of the same time is not newer"
    );
}

#[test]
fn a_plan_is_newer_than_the_plan_the_gate_opened_on_not_than_the_time_it_opened() {
    let f = fixture();
    let minute = Duration::from_secs(60);
    let mut gate = RestoreGate::begin(restored_at());
    // Opened five minutes after its plan was made.
    let first = replan(&f, Duration::ZERO, &registry(), &Archive::of(&f.calls));
    assert_eq!(
        gate.open(
            &first,
            &f.applied.build(),
            NOW.plus(minute.saturating_mul(5))
        ),
        Ok(())
    );
    // A plan made after that one, and before the gate opened, is newer.
    let second = replan(&f, minute, &registry(), &Archive::of(&f.calls));
    assert_eq!(
        gate.open(
            &second,
            &f.applied.build(),
            NOW.plus(minute.saturating_mul(6))
        ),
        Ok(())
    );
    // And one made no later than the one it opened on is not.
    assert_eq!(
        gate.open(
            &second,
            &f.applied.build(),
            NOW.plus(minute.saturating_mul(6))
        ),
        Err(OpenRefusal::PlanNotNewer)
    );
}

#[test]
fn a_newer_plan_replaces_the_limits_served_and_keeps_the_time_the_gate_opened() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    open_at(&mut gate, &f, &f.applied, NOW).unwrap();
    assert!(gate.serves_totals(&limit_id()));

    // Later, the archive has lost a request: the limit is held now.
    let minute = Duration::from_secs(60);
    let mut archive = Archive::of(&f.calls);
    archive.forget(&f.calls[1]);
    let newer = replan(&f, minute, &registry(), &archive);
    assert!(newer.served().is_empty());
    assert_eq!(
        gate.open(&newer, &f.applied.build(), NOW.plus(minute)),
        Ok(())
    );
    assert!(!gate.serves_totals(&limit_id()));
    assert_eq!(
        gate.admit(high_impact(&[limit_id()])),
        Err(Refusal::TotalNotRebuilt(limit_id()))
    );
    assert_eq!(gate.opened_at(), Some(NOW), "the gate opened once");

    // And later still, with the request found again, it is served again.
    let newest = replan(
        &f,
        minute.saturating_mul(2),
        &registry(),
        &Archive::of(&f.calls),
    );
    assert_eq!(
        gate.open(
            &newest,
            &f.applied.build(),
            NOW.plus(minute.saturating_mul(2))
        ),
        Ok(())
    );
    assert!(gate.serves_totals(&limit_id()));
}

#[test]
fn a_newer_plan_must_still_be_applied_before_the_gate_takes_it() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    open_at(&mut gate, &f, &f.applied, NOW).unwrap();
    let minute = Duration::from_secs(60);
    let newer = replan(&f, minute, &registry(), &Archive::of(&f.calls));
    let refusal = gate
        .open(&newer, &f.before.build(), NOW.plus(minute))
        .unwrap_err();
    assert!(matches!(refusal, OpenRefusal::NotApplied(_)));
    assert!(gate.is_open(), "the earlier opening stands");
    assert!(gate.serves_totals(&limit_id()));
}

// ---- Trees and tickets from before ----------------------------------------

#[test]
fn a_tree_or_ticket_from_before_the_gate_opened_ends() {
    let f = fixture();
    let mut gate = RestoreGate::begin(restored_at());
    let opened = NOW.plus(Duration::from_secs(30));
    open_at(&mut gate, &f, &f.applied, opened).unwrap();
    let now = opened.plus(HOUR);
    for (created, may) in [
        (before(HOUR.saturating_mul(9)), false),
        (restored_at(), false),
        (opened.minus(Duration::from_millis(1)), false),
        (opened, true),
        (opened.plus(Duration::from_millis(1)), true),
        (now, true),
        (now.plus(Duration::from_millis(1)), false),
    ] {
        assert_eq!(
            gate.may_continue_tree(created, now),
            may,
            "tree created at {created:?}"
        );
        assert_eq!(
            gate.may_redeem_ticket(created, now),
            may,
            "ticket created at {created:?}"
        );
    }
}

// ---- The edges of what is reported ----------------------------------------

/// A plan for `count` calls and an empty store, and the store as it was
/// restored (empty), for the tests of what a refusal names.
fn plan_of_calls(count: u8) -> (Plan, RestoredStore) {
    let w = World::new();
    let calls: Vec<Call> = (1..=count).map(|n| Call::new(n, 1, before(HOUR))).collect();
    let mut records = Vec::new();
    for call in &calls {
        records.extend(minted(&w, call));
    }
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&calls), NOW).unwrap();
    let empty = RestoredStore::new(Vec::new(), [], []).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &empty, restored_at()).unwrap();
    (plan, empty)
}

#[test]
fn a_refusal_names_exactly_as_many_as_it_can_without_saying_more() {
    // Each call is missing from the user's total and the agent's.
    let (plan, empty) = plan_of_calls(16);
    let mut gate = RestoreGate::begin(restored_at());
    let u = unapplied(gate.open(&plan, &empty, NOW).unwrap_err());
    assert_eq!(u.reservations.len(), MAX_REPORTED);
    assert!(!u.more, "all 32 are named");

    let (plan, empty) = plan_of_calls(17);
    let u = unapplied(gate.open(&plan, &empty, NOW).unwrap_err());
    assert_eq!(u.reservations.len(), MAX_REPORTED);
    assert!(u.more, "34 are missing and 32 are named");
}

#[test]
fn findings_that_stop_the_restore_are_listed_exactly_up_to_the_limit() {
    let w = World::new();
    let evidence = w.evidence(Vec::new(), NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::default(), NOW).unwrap();
    for (held_every_other, more) in [(MAX_REPORTED, false), (MAX_REPORTED + 1, true)] {
        // Sequence numbers 2, 4, 6, ... are held, so 1, 3, 5, ... are missing:
        // one run each, and one run too few for the last held number.
        let numbers = u64::try_from(held_every_other).unwrap();
        let store = RestoredStore::new(
            Vec::new(),
            [],
            (1..=numbers).map(|n| (n.saturating_mul(2), entry_digest(n.saturating_mul(2)))),
        )
        .unwrap();
        let plan = Plan::new(&evidence, &rebuilt, &store, restored_at()).unwrap();
        let mut gate = RestoreGate::begin(restored_at());
        let refusal = gate.open(&plan, &store, NOW).unwrap_err();
        let OpenRefusal::Blocked {
            blockers,
            more: said,
        } = refusal
        else {
            panic!("refused for another reason: {refusal:?}");
        };
        assert_eq!(blockers.len(), MAX_REPORTED);
        assert_eq!(said, more, "{held_every_other} held numbers");
    }
}

#[test]
fn a_reservation_the_plan_releases_need_not_be_in_the_store() {
    let w = World::new();
    let call = Call::new(1, 3_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.outcome(
        &call,
        Outcome::Rejected,
        call.at.plus(SECOND.saturating_mul(5)),
    ));
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    let empty = RestoredStore::new(Vec::new(), [], []).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &empty, restored_at()).unwrap();
    assert_eq!(plan.totals()[&user_key(1)][0].standing, Standing::Released);
    let mut gate = RestoreGate::begin(restored_at());
    assert_eq!(
        gate.open(&plan, &empty, NOW),
        Ok(()),
        "a released reservation lowers no total"
    );
}
