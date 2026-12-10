//! Properties of the rebuild, the plan and the gate, over generated calls,
//! backups and revocation lists, each checked against a model written
//! separately from the code under test.

use std::collections::BTreeSet;
use std::sync::LazyLock;
use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{Outcome, UnixMillis};
use tatarus_restore::{Finding, Plan, Rebuilt, RestoreGate, RestoredStore, rebuild};
use tatarus_token::{Reservation, Standing, Total, TotalKey, Version};
use tatarus_wal::VerifiedRecord;

use super::common::{
    Archive, Call, NOW, SECOND, WINDOW, World, agent_key, digest, registry, user_key, user_limit,
};

/// One signing authority for every case: making one is the slow part.
static WORLD: LazyLock<World> = LazyLock::new(World::new);

fn restored_at() -> UnixMillis {
    NOW.minus(Duration::from_secs(10 * 60))
}

#[derive(Debug, Clone)]
struct Spec {
    user: u8,
    amount: u64,
    age_minutes: u64,
    minted: bool,
    outcome: Option<Outcome>,
    high_impact: bool,
}

fn spec() -> impl Strategy<Value = Spec> {
    (
        1_u8..=3,
        1_u64..=5_000,
        0_u64..(2 * 24 * 60),
        any::<bool>(),
        prop_oneof![
            Just(None),
            Just(Some(Outcome::Committed)),
            Just(Some(Outcome::Unknown)),
            Just(Some(Outcome::Rejected)),
            Just(Some(Outcome::NotSent)),
        ],
        prop::bool::weighted(0.85),
    )
        .prop_map(
            |(user, amount, age_minutes, minted, outcome, high_impact)| Spec {
                user,
                amount,
                age_minutes,
                minted,
                outcome,
                high_impact,
            },
        )
}

fn call_of(index: usize, spec: &Spec) -> Call {
    let n = u8::try_from(index.saturating_add(1)).unwrap();
    let at = NOW.minus(Duration::from_secs(spec.age_minutes.saturating_mul(60)));
    let call = Call::new(n, spec.amount, at).by(spec.user);
    if spec.high_impact {
        call
    } else {
        call.not_high_impact()
    }
}

fn records_of(call: &Call, spec: &Spec) -> Vec<VerifiedRecord> {
    let mut records = vec![WORLD.intent(call)];
    if spec.minted {
        records.push(WORLD.mint(call));
    }
    if let Some(result) = spec.outcome {
        records.push(WORLD.outcome(call, result, call.at.plus(SECOND.saturating_mul(5))));
    }
    records
}

/// A deterministic shuffle, so that the order records are read in is part of
/// what is generated.
fn shuffle<T>(items: &mut [T], mut seed: u64) {
    for i in (1..items.len()).rev() {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        let bound = u64::try_from(i).unwrap().saturating_add(1);
        let j = usize::try_from(seed.checked_rem(bound).unwrap()).unwrap();
        items.swap(i, j);
    }
}

/// What a call reserves, as the specification of the rebuild says and not as
/// the code is written: the time and the amount, when it counts at [`NOW`].
fn model(call: &Call, spec: &Spec) -> Option<(UnixMillis, u64)> {
    if !spec.high_impact {
        return None;
    }
    let spent = matches!(spec.outcome, Some(Outcome::Committed | Outcome::Unknown));
    if !spec.minted && !spent {
        return None;
    }
    let released = matches!(spec.outcome, Some(Outcome::Rejected | Outcome::NotSent));
    if released {
        return None;
    }
    // The mint's time, or with no mint record the latest it could have been:
    // the call's deadline, a minute after the intent.
    let at = if spec.minted {
        call.at.plus(SECOND)
    } else {
        call.at.plus(Duration::from_secs(60))
    };
    (NOW.since(at) < WINDOW).then_some((at, call.amount))
}

fn total_of(key: &TotalKey, reservations: &[Reservation]) -> Total {
    Total {
        key: key.clone(),
        version: Version(1),
        reservations: reservations.to_vec(),
    }
}

/// The running total of each of the three users, then of the agent.
fn running_totals(rebuilt: &Rebuilt) -> Vec<u64> {
    let mut totals = Vec::new();
    for user in 1..=3_u8 {
        let key = user_key(user);
        let kept = rebuilt
            .reservations()
            .get(&key)
            .cloned()
            .unwrap_or_default();
        totals.push(
            user_limit()
                .running_total(&total_of(&key, &kept), NOW)
                .unwrap(),
        );
    }
    let [_, agent_limit] = super::common::limits();
    let kept = rebuilt
        .reservations()
        .get(&agent_key())
        .cloned()
        .unwrap_or_default();
    totals.push(
        agent_limit
            .running_total(&total_of(&agent_key(), &kept), NOW)
            .unwrap(),
    );
    totals
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// The rebuilt running total of every holder is the sum of what the calls
    /// that count reserved, in whatever order the records were read.
    #[test]
    fn the_rebuilt_totals_are_the_sums_of_the_receipts(
        specs in prop::collection::vec(spec(), 1..=12),
        seed in any::<u64>(),
    ) {
        let calls: Vec<Call> = specs.iter().enumerate().map(|(i, s)| call_of(i, s)).collect();
        let mut records: Vec<VerifiedRecord> = Vec::new();
        for (call, spec) in calls.iter().zip(&specs) {
            records.extend(records_of(call, spec));
        }
        shuffle(&mut records, seed);
        let evidence = WORLD.evidence(records, NOW);
        let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&calls), NOW).unwrap();
        prop_assert!(rebuilt.held().is_empty());
        prop_assert!(rebuilt.held_all().is_empty());

        let limit = user_limit();
        for user in 1..=3_u8 {
            let expected: u64 = calls
                .iter()
                .zip(&specs)
                .filter(|(_, spec)| spec.user == user)
                .filter_map(|(call, spec)| model(call, spec))
                .map(|(_, amount)| amount)
                .sum();
            let key = user_key(user);
            let kept = rebuilt.reservations().get(&key).cloned().unwrap_or_default();
            prop_assert_eq!(limit.running_total(&total_of(&key, &kept), NOW), Some(expected));
        }
        let everyone: u64 = calls
            .iter()
            .zip(&specs)
            .filter_map(|(call, spec)| model(call, spec))
            .map(|(_, amount)| amount)
            .sum();
        let [_, agent_limit] = super::common::limits();
        let kept = rebuilt.reservations().get(&agent_key()).cloned().unwrap_or_default();
        prop_assert_eq!(
            agent_limit.running_total(&total_of(&agent_key(), &kept), NOW),
            Some(everyone)
        );
    }

    /// Records from another instance of the engine workload, which may not
    /// say how a call that it did not dispatch ended, can add to a total and
    /// cannot take from one, whatever they say and in whatever order.
    #[test]
    fn outcomes_from_another_instance_never_lower_a_total(
        specs in prop::collection::vec(spec(), 1..=10),
        foreign in prop::collection::vec(
            prop_oneof![
                Just(None),
                Just(Some(Outcome::Committed)),
                Just(Some(Outcome::Unknown)),
                Just(Some(Outcome::Rejected)),
                Just(Some(Outcome::NotSent)),
            ],
            10,
        ),
        seed in any::<u64>(),
    ) {
        let calls: Vec<Call> = specs.iter().enumerate().map(|(i, s)| call_of(i, s)).collect();
        let mut records: Vec<VerifiedRecord> = Vec::new();
        for (call, spec) in calls.iter().zip(&specs) {
            records.extend(records_of(call, spec));
        }
        let mut with_foreign = records.clone();
        for (call, result) in calls.iter().zip(&foreign) {
            if let Some(result) = result {
                with_foreign.push(WORLD.outcome_by_other_instance(
                    call,
                    *result,
                    call.at.plus(SECOND.saturating_mul(9)),
                ));
            }
        }
        shuffle(&mut with_foreign, seed);
        let archive = Archive::of(&calls);
        let before = rebuild(&WORLD.evidence(records, NOW), &registry(), &archive, NOW).unwrap();
        let after = rebuild(&WORLD.evidence(with_foreign, NOW), &registry(), &archive, NOW).unwrap();
        for (without, with) in running_totals(&before).into_iter().zip(running_totals(&after)) {
            prop_assert!(with >= without, "a total fell from {without} to {with}");
        }
    }

    /// Applying a plan to a backup gives a store the gate opens on, a total
    /// no lower than the records alone give, and a plan that comes out the
    /// same when made again from that store, with no amount below the
    /// records.
    #[test]
    fn a_plan_is_satisfied_by_its_own_application_and_never_lowers_a_total(
        specs in prop::collection::vec(spec(), 1..=10),
        in_backup in prop::collection::vec(any::<bool>(), 10),
        perturb in prop::collection::vec(0_u8..4, 10),
        extras in 0_u8..3,
    ) {
        let calls: Vec<Call> = specs.iter().enumerate().map(|(i, s)| call_of(i, s)).collect();
        let mut records: Vec<VerifiedRecord> = Vec::new();
        for (call, spec) in calls.iter().zip(&specs) {
            records.extend(records_of(call, spec));
        }
        let evidence = WORLD.evidence(records, NOW);
        let rebuilt = rebuild(&evidence, &registry(), &Archive::of(&calls), NOW).unwrap();

        // A backup that has some of the calls, some of them wrong, and some
        // reservations the records do not show. Each is held under its
        // user's total and the agent's.
        let mut held: Vec<(u8, Reservation)> = Vec::new();
        for (index, call) in calls.iter().enumerate() {
            if !in_backup[index] || !specs[index].high_impact {
                continue;
            }
            let mut reservation = call.reservation(Standing::Reserved);
            match perturb[index] {
                1 => reservation.amount = reservation.amount.saturating_add(7),
                2 => reservation.amount = 1,
                3 => reservation.standing = Standing::Released,
                _ => {}
            }
            held.push((specs[index].user, reservation));
        }
        for extra in 0..extras {
            let unseen = Call::new(200_u8.saturating_add(extra), 50, NOW.minus(Duration::from_secs(60)));
            held.push((1, unseen.reservation(Standing::Committed)));
        }
        let user_total = |user: u8| -> Total {
            let mine: Vec<Reservation> = held
                .iter()
                .filter(|(holder, _)| *holder == user)
                .map(|(_, reservation)| reservation.clone())
                .collect();
            total_of(&user_key(user), &mine)
        };
        let everyone: Vec<Reservation> = held.iter().map(|(_, r)| r.clone()).collect();
        let backup_totals = vec![
            user_total(1),
            user_total(2),
            user_total(3),
            total_of(&agent_key(), &everyone),
        ];
        let backup = RestoredStore::new(backup_totals.clone(), [], []).unwrap();
        let plan = Plan::new(&evidence, &rebuilt, &backup, restored_at()).unwrap();
        prop_assert_eq!(plan.blockers().count(), 0);

        // Apply: the plan's reservations, and whatever else the backup held.
        let mut applied_totals: Vec<Total> = Vec::new();
        for backup_total in &backup_totals {
            let mut reservations = plan.totals().get(&backup_total.key).cloned().unwrap_or_default();
            for kept in &backup_total.reservations {
                if !reservations.iter().any(|r| r.operation == kept.operation) {
                    reservations.push(kept.clone());
                }
            }
            applied_totals.push(total_of(&backup_total.key, &reservations));
        }
        for (key, planned) in plan.totals() {
            if !applied_totals.iter().any(|t| &t.key == key) {
                applied_totals.push(total_of(key, planned));
            }
        }
        let applied = RestoredStore::new(applied_totals.clone(), [], []).unwrap();
        let mut gate = RestoreGate::begin(restored_at());
        prop_assert_eq!(gate.open(&plan, &applied, NOW), Ok(()));

        // The plan alone is what the store must hold, whatever the operator's
        // tooling does with it: a reservation the backup held and the records
        // do not show is in it, and so is every other one that counted, but
        // for a call the backup held as made and the records say spent
        // nothing.
        for backup_total in &backup_totals {
            let planned = plan.totals().get(&backup_total.key);
            let shown = rebuilt.reservations().get(&backup_total.key);
            for kept in backup_total
                .reservations
                .iter()
                .filter(|r| r.standing.counts() && NOW.since(r.at) < WINDOW)
            {
                let closed_by_the_records = shown
                    .and_then(|list| list.iter().find(|r| r.operation == kept.operation))
                    .is_some_and(|r| !r.standing.counts());
                if kept.standing == Standing::Reserved && closed_by_the_records {
                    continue;
                }
                let required = planned.is_some_and(|list| {
                    list.iter().any(|r| {
                        r.operation == kept.operation
                            && r.amount >= kept.amount
                            && r.standing.counts()
                    })
                });
                prop_assert!(required, "{:?} dropped {:?}", backup_total.key, kept);
            }
        }

        // No total is lower than the records alone give.
        let limit = user_limit();
        for applied_total in &applied_totals {
            let from_records = rebuilt.reservations().get(&applied_total.key).cloned().unwrap_or_default();
            let low = limit.running_total(&total_of(&applied_total.key, &from_records), NOW).unwrap();
            let high = limit.running_total(applied_total, NOW).unwrap();
            prop_assert!(high >= low, "{:?}: {} < {}", applied_total.key, high, low);
        }

        // Making the plan again from the applied store gives the same totals.
        // A difference the operator was told about stays told while the
        // records are what they are, and it is always the store that is the
        // larger: the plan never leaves a reservation below the records.
        let again = Plan::new(&evidence, &rebuilt, &applied, restored_at()).unwrap();
        prop_assert_eq!(again.totals(), plan.totals());
        let store_is_never_below_the_records = again.findings().iter().all(|f| {
            if let Finding::AmountDiffers {
                records, backup, ..
            } = f
            {
                backup > records
            } else {
                true
            }
        });
        prop_assert!(store_is_never_below_the_records);
    }

    /// The restore stops on a gap in the revocation list exactly when the
    /// numbers the store holds and the records name are not a run from 1,
    /// and otherwise applies exactly the numbers the store lacks.
    #[test]
    fn the_revocation_list_must_be_a_run_with_no_gap(
        held in prop::collection::btree_set(1_u64..=40, 0..=40),
        accepted in prop::collection::btree_set(1_u64..=40, 0..=20),
    ) {
        let records: Vec<VerifiedRecord> = accepted
            .iter()
            .map(|n| WORLD.revocation(*n, u8::try_from(*n).unwrap(), NOW.minus(Duration::from_secs(60)), true))
            .collect();
        let evidence = WORLD.evidence(records, NOW);
        let rebuilt = rebuild(&evidence, &registry(), &Archive::default(), NOW).unwrap();
        let store = RestoredStore::new(
            Vec::new(),
            [],
            held.iter().map(|n| (*n, digest(u8::try_from(*n).unwrap()))),
        )
        .unwrap();
        let plan = Plan::new(&evidence, &rebuilt, &store, restored_at()).unwrap();

        let union: BTreeSet<u64> = held.union(&accepted).copied().collect();
        let top = union.last().copied().unwrap_or(0);
        let dense = union.len() as u64 == top;
        prop_assert_eq!(plan.blockers().count() == 0, dense);

        let to_apply: Vec<u64> = plan.revocations_to_apply().iter().map(|s| s.sequence).collect();
        let expected: Vec<u64> = accepted.difference(&held).copied().collect();
        prop_assert_eq!(to_apply, expected);
    }
}
