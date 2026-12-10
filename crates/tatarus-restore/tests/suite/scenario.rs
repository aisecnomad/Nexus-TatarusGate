//! The restore scenarios the specification names: totals rebuilt from
//! receipts (`DEP-081`), a store destroyed and restored (`RMP-074`), and
//! revocations applied before the cluster serves (`REV-147`, `REV-148`).
//!
//! Each runs the whole path: signed records, the reader's sorting, the
//! rebuild, the plan, the application of the plan to a store, and the gate.
//! The application of a plan to a store is done here by hand, as the
//! operator's tooling would do it, from the plan's public lists.

use std::time::Duration;

use tatarus_core::{Outcome, UnixMillis};
use tatarus_restore::{
    CallClass, Coverage, Evidence, Finding, OpenRefusal, Plan, Refusal, RestoreGate, RestoredStore,
    rebuild,
};
use tatarus_token::{Reservation, Standing, Total, Version};
use tatarus_wal::VerifiedRecord;

use super::common::{
    Archive, CEILING, Call, HOUR, NOW, SECOND, World, agent_key, entry_digest, limit_id, registry,
    total, user_key, user_limit,
};

fn before(by: Duration) -> UnixMillis {
    NOW.minus(by)
}

fn minted(w: &World, call: &Call) -> Vec<VerifiedRecord> {
    vec![
        w.intent(call),
        w.mint(call),
        w.outcome(
            call,
            Outcome::Committed,
            call.at.plus(SECOND.saturating_mul(2)),
        ),
    ]
}

fn restored_at() -> UnixMillis {
    NOW.minus(Duration::from_secs(10 * 60))
}

/// The running total of user 1 in `reservations` at [`NOW`], as the mint reads
/// it.
fn running_total(reservations: Vec<Reservation>) -> Total {
    Total {
        key: user_key(1),
        version: Version(1),
        reservations,
    }
}

/// The calls of the scenario: two before the backup and two between the
/// backup and the restore, each receipted, together under the ceiling.
fn calls() -> [Call; 4] {
    [
        Call::new(1, 3_000, before(HOUR.saturating_mul(8))),
        Call::new(2, 2_000, before(HOUR.saturating_mul(7))),
        Call::new(3, 2_500, before(HOUR.saturating_mul(3))),
        Call::new(4, 2_000, before(HOUR.saturating_mul(2))),
    ]
}

/// The store as it is applied: the totals of `plan`, with the store's other
/// reservations, the tickets consumed, and the revocations held.
fn applied(plan: &Plan, backup: &[Total]) -> RestoredStore {
    let mut totals: Vec<Total> = backup
        .iter()
        .filter(|t| !plan.totals().contains_key(&t.key))
        .cloned()
        .collect();
    for (key, planned) in plan.totals() {
        let mut reservations = planned.clone();
        if let Some(held) = backup.iter().find(|t| &t.key == key) {
            for kept in &held.reservations {
                if !reservations.iter().any(|r| r.operation == kept.operation) {
                    reservations.push(kept.clone());
                }
            }
        }
        totals.push(total(key.clone(), reservations));
    }
    RestoredStore::new(
        totals,
        plan.tickets_to_consume().iter().cloned(),
        plan.revocations_to_apply()
            .iter()
            .map(|step| (step.sequence, step.entry_digest)),
    )
    .unwrap()
}

#[test]
fn a_restore_from_a_backup_taken_before_receipted_payments_rebuilds_the_totals_before_it_serves() {
    let w = World::new();
    let [a, b, c, d] = calls();
    let mut records = Vec::new();
    for call in [&a, &b, &c, &d] {
        records.extend(minted(&w, call));
    }
    let evidence = w.evidence(records, NOW);

    // The backup, taken seven and a half hours ago, has the first two.
    let stale = vec![
        total(
            user_key(1),
            vec![
                a.reservation(Standing::Committed),
                b.reservation(Standing::Committed),
            ],
        ),
        total(
            agent_key(),
            vec![
                a.reservation(Standing::Committed),
                b.reservation(Standing::Committed),
            ],
        ),
    ];
    let backup = RestoredStore::new(stale.clone(), [], []).unwrap();

    // Until the gate opens, a high-impact call is refused as an outage.
    let mut gate = RestoreGate::begin(restored_at());
    assert_eq!(
        gate.admit(CallClass::HighImpact {
            limits: &[limit_id()]
        }),
        Err(Refusal::Restoring),
        "before the rebuild has finished"
    );

    let archive = Archive::of(&[a.clone(), b.clone(), c.clone(), d.clone()]);
    let rebuilt = rebuild(&evidence, &registry(), &archive, NOW).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &backup, restored_at()).unwrap();
    assert_eq!(plan.blockers().count(), 0, "{:?}", plan.findings());
    assert_eq!(
        gate.open(&plan, &backup, NOW)
            .map_err(|e| matches!(e, OpenRefusal::NotApplied(_))),
        Err(true),
        "the store as restored is short of what the receipts show"
    );
    assert_eq!(
        gate.admit(CallClass::HighImpact {
            limits: &[limit_id()]
        }),
        Err(Refusal::Restoring)
    );

    let store = applied(&plan, &stale);
    gate.open(&plan, &store, NOW).unwrap();
    assert_eq!(
        gate.admit(CallClass::HighImpact {
            limits: &[limit_id()]
        }),
        Ok(())
    );

    // After the rebuild the total is the sum of the receipts.
    let from_receipts: u64 = [&a, &b, &c, &d].iter().map(|call| call.amount).sum();
    assert_eq!(from_receipts, 9_500);
    let limit = user_limit();
    let rebuilt_total = running_total(plan.totals()[&user_key(1)].clone());
    assert_eq!(
        limit.running_total(&rebuilt_total, NOW),
        Some(from_receipts)
    );

    // A call that would pass the ceiling on the backup's stale total is
    // refused on the rebuilt one.
    let stale_total = running_total(stale[0].reservations.clone());
    assert_eq!(limit.running_total(&stale_total, NOW), Some(5_000));
    assert!(
        limit.admits(&stale_total, 800, NOW),
        "the stale total would admit it"
    );
    assert!(
        !limit.admits(&rebuilt_total, 800, NOW),
        "the rebuilt total does not"
    );
    assert!(
        limit.admits(&rebuilt_total, CEILING - from_receipts, NOW),
        "what is left still fits"
    );
    assert!(!limit.admits(&rebuilt_total, CEILING - from_receipts + 1, NOW));
}

#[test]
fn the_agents_total_is_rebuilt_too() {
    let w = World::new();
    let [a, b, c, d] = calls();
    let mut records = Vec::new();
    for call in [&a, &b, &c, &d] {
        // Two users' calls count against the one agent.
        let call = if call.n % 2 == 0 {
            call.clone().by(2)
        } else {
            call.clone()
        };
        records.extend(minted(&w, &call));
    }
    let evidence = w.evidence(records, NOW);
    let all = [a, b.clone().by(2), c, d.clone().by(2)];
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&all), NOW).unwrap();
    let empty = RestoredStore::new(Vec::new(), [], []).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &empty, restored_at()).unwrap();

    let [_, agent_limit] = super::common::limits();
    let agent_total = Total {
        key: agent_key(),
        version: Version(1),
        reservations: plan.totals()[&agent_key()].clone(),
    };
    assert_eq!(agent_limit.running_total(&agent_total, NOW), Some(9_500));
    let user_one = running_total(plan.totals()[&user_key(1)].clone());
    assert_eq!(
        user_limit().running_total(&user_one, NOW),
        Some(5_500),
        "user 1 made calls 1 and 3"
    );
}

#[test]
fn a_store_destroyed_and_restored_empty_is_rebuilt_from_the_receipts() {
    // The runbook of `RMP-074`: destroy a store, restore it, and check that
    // what the receipts show is present in it and verifies.
    let w = World::new();
    let [a, b, c, d] = calls();
    let mut records = Vec::new();
    for call in [&a, &b, &c, &d] {
        records.extend(minted(&w, call));
    }
    let (sorted, refused) = w.sort(records);
    assert!(
        refused.is_empty(),
        "every receipt verified under a pinned root and a grant"
    );
    assert_eq!(sorted.intents.len(), 4);
    assert_eq!(sorted.mints.len(), 4);
    let evidence = Evidence::from_verified(&sorted, super::common::covering(NOW));

    let restored = RestoredStore::new(Vec::new(), [], []).unwrap();
    let archive = Archive::of(&[a, b, c, d]);
    let rebuilt = rebuild(&evidence, &registry(), &archive, NOW).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &restored, restored_at()).unwrap();
    assert!(plan.findings().is_empty(), "{:?}", plan.findings());

    let mut gate = RestoreGate::begin(restored_at());
    let store = applied(&plan, &[]);
    gate.open(&plan, &store, NOW).unwrap();
    let kept = &plan.totals()[&user_key(1)];
    assert_eq!(kept.len(), 4, "every receipted payment is present");
    assert!(kept.iter().all(|r| r.standing == Standing::Committed));
    assert_eq!(
        user_limit().running_total(&running_total(kept.clone()), NOW),
        Some(9_500)
    );
}

#[test]
fn a_receipt_that_does_not_verify_is_not_a_payment() {
    // A workload with a certificate and no grant writes an intent and a mint
    // for a large payment. The reader refuses both, so nothing counts and
    // nothing is held.
    let w = World::new();
    let [a, ..] = calls();
    let forged = Call::new(9, 9_000, before(HOUR));
    let mut records = minted(&w, &a);
    records.push(w.forged_intent(&forged));
    records.push(w.forged_mint(&forged));
    let (sorted, refused) = w.sort(records);
    assert_eq!(refused.len(), 2);
    let evidence = Evidence::from_verified(&sorted, super::common::covering(NOW));
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[a, forged]), NOW).unwrap();
    let total = running_total(rebuilt.reservations()[&user_key(1)].clone());
    assert_eq!(user_limit().running_total(&total, NOW), Some(3_000));
}

#[test]
fn a_call_in_flight_at_the_restore_counts_until_a_person_says_it_did_not_happen() {
    let w = World::new();
    let call = Call::new(1, 4_000, before(Duration::from_secs(5 * 60)));
    // Dispatched, no answer: unknown.
    let records = vec![
        w.intent(&call),
        w.mint(&call),
        w.outcome(
            &call,
            Outcome::Unknown,
            call.at.plus(SECOND.saturating_mul(30)),
        ),
    ];
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    let total = running_total(rebuilt.reservations()[&user_key(1)].clone());
    assert_eq!(user_limit().running_total(&total, NOW), Some(4_000));
}

// ---- Revocations ----------------------------------------------------------

fn revocation_world(store_up_to: u64, records: &[(u64, u8)]) -> (Evidence, RestoredStore, Plan) {
    let w = World::new();
    let accepted: Vec<VerifiedRecord> = records
        .iter()
        .map(|(sequence, entry)| w.revocation(*sequence, *entry, before(HOUR), true))
        .collect();
    let evidence = w.evidence(accepted, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::default(), NOW).unwrap();
    let store = RestoredStore::new(
        Vec::new(),
        [],
        (1..=store_up_to).map(|n| (n, entry_digest(n))),
    )
    .unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &store, restored_at()).unwrap();
    (evidence, store, plan)
}

#[test]
fn a_cluster_restored_from_a_backup_serves_nothing_until_the_revocations_since_are_applied() {
    let (_, _, plan) = revocation_world(40, &[(41, 41), (42, 42)]);
    let mut gate = RestoreGate::begin(restored_at());

    // Before: no high-impact call and no new delegation.
    assert_eq!(
        gate.admit(CallClass::HighImpact { limits: &[] }),
        Err(Refusal::Restoring)
    );
    assert_eq!(
        gate.admit(CallClass::NewDelegation),
        Err(Refusal::Restoring)
    );

    // The store as restored lacks 41 and 42, and the gate says so.
    let as_restored =
        RestoredStore::new(Vec::new(), [], (1..=40_u64).map(|n| (n, entry_digest(n)))).unwrap();
    let refusal = gate.open(&plan, &as_restored, NOW).unwrap_err();
    let OpenRefusal::NotApplied(unapplied) = refusal else {
        panic!("refused for another reason: {refusal:?}");
    };
    assert_eq!(unapplied.revocations, vec![41, 42]);
    assert_eq!(
        gate.admit(CallClass::NewDelegation),
        Err(Refusal::Restoring)
    );

    // After: applied from the plan, the gate opens.
    let with_both =
        RestoredStore::new(Vec::new(), [], (1..=42_u64).map(|n| (n, entry_digest(n)))).unwrap();
    gate.open(&plan, &with_both, NOW).unwrap();
    assert_eq!(gate.admit(CallClass::NewDelegation), Ok(()));
    assert_eq!(gate.admit(CallClass::HighImpact { limits: &[] }), Ok(()));
}

#[test]
fn a_kill_whose_receipt_was_lost_keeps_the_cluster_closed() {
    // The receipts show 41 and 43. Number 42 is in neither the store nor the
    // records: a kill may not be honoured. A person gets it from the global
    // tier, or accepts the loss, outside this crate.
    let (_, _, plan) = revocation_world(40, &[(41, 41), (43, 43)]);
    assert_eq!(
        plan.blockers().cloned().collect::<Vec<_>>(),
        vec![Finding::RevocationsMissing { from: 42, to: 42 }]
    );
    let mut gate = RestoreGate::begin(restored_at());
    let everything_known = RestoredStore::new(
        Vec::new(),
        [],
        [41, 43]
            .into_iter()
            .chain(1..=40)
            .map(|n| (n, entry_digest(n))),
    )
    .unwrap();
    assert!(matches!(
        gate.open(&plan, &everything_known, NOW),
        Err(OpenRefusal::Blocked { .. })
    ));
    assert_eq!(
        gate.admit(CallClass::NewDelegation),
        Err(Refusal::Restoring)
    );
}

#[test]
fn records_that_stop_short_of_the_restore_leave_the_restore_unplanned() {
    // A reader that could only read to a time before the restore may not
    // assert that nothing happened between.
    let w = World::new();
    let evidence = Evidence::from_verified(
        &w.sort(Vec::new()).0,
        Coverage::new(before(HOUR.saturating_mul(48)), restored_at().minus(SECOND)).unwrap(),
    );
    let rebuilt = rebuild(&evidence, &registry(), &Archive::default(), NOW).unwrap();
    let store = RestoredStore::new(Vec::new(), [], []).unwrap();
    assert!(Plan::new(&evidence, &rebuilt, &store, restored_at()).is_err());
}

// ---- Approvals and trees --------------------------------------------------

#[test]
fn a_ticket_used_after_the_backup_cannot_be_used_again_and_older_trees_end() {
    let w = World::new();
    let call = Call::new(1, 1_000, before(HOUR));
    let mut records = minted(&w, &call);
    records.push(w.approval_use(5, &call, call.at));
    let evidence = w.evidence(records, NOW);
    let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&[call]), NOW).unwrap();
    let backup = RestoredStore::new(Vec::new(), [], []).unwrap();
    let plan = Plan::new(&evidence, &rebuilt, &backup, restored_at()).unwrap();
    assert_eq!(plan.tickets_to_consume().len(), 1);

    let mut gate = RestoreGate::begin(restored_at());
    let store = applied(&plan, &[]);
    gate.open(&plan, &store, NOW).unwrap();

    // The ticket and the tree that held it were made before the restore.
    let made = before(HOUR);
    assert!(!gate.may_redeem_ticket(made, NOW));
    assert!(!gate.may_continue_tree(made, NOW));
    // New ones, after the gate opened, are served.
    let later = NOW.plus(Duration::from_secs(60));
    assert!(gate.may_continue_tree(later, later));
}
