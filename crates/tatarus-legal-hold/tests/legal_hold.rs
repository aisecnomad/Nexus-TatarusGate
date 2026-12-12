//! Behavioural tests for `tatarus-legal-hold`: the OBS-110 and OBS-111
//! verification scenarios, the bounds, the authorisation port and the
//! determinism of receipts.
#![cfg(test)]

use std::time::Duration;

use tatarus_core::{
    Clock, ManualClock, Namespace, PersonId, SpiffeId, Subject, Txn, UnixMillis, UserHandle,
};
use tatarus_crypto::sha256;
use tatarus_legal_hold::{
    Actor, ActorAllowList, DAY, DenyAll, Disposition, HOLD_RECEIPT_SCHEMA, HoldAction, HoldId,
    HoldReceiptKind, HoldSpec, HoldTarget, KeepReason, LegalHoldError, LegalHoldRegister,
    MAX_REASON_BYTES, MAX_TARGETS_PER_HOLD, RecordClass, RetainedRecord, RetentionPolicy,
    RetentionSweep, retention_filter,
};

/// 2026-01-01T00:00:00Z.
const T0: UnixMillis = UnixMillis(1_767_225_600_000);

fn user(n: u8) -> Subject {
    Subject::User(UserHandle::from_bytes([n, 1, 2, 3, 4, 5, 6, 7]))
}

fn tree(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn tenant() -> Namespace {
    Namespace::parse("finance").unwrap()
}

fn reviewer() -> Actor {
    Actor::Person(PersonId::parse("person:compliance-1").unwrap())
}

fn officer() -> Actor {
    Actor::Person(PersonId::parse("person:legal-7f3a9c").unwrap())
}

fn compliance_service() -> Actor {
    Actor::Workload(
        SpiffeId::parse("spiffe://prod.corp.example/ns/compliance/sa/hold-service").unwrap(),
    )
}

fn intruder() -> Actor {
    Actor::Person(PersonId::parse("person:nobody").unwrap())
}

fn register() -> LegalHoldRegister {
    LegalHoldRegister::new(
        tenant(),
        Box::new(ActorAllowList::new(
            tenant(),
            [reviewer(), officer(), compliance_service()],
        )),
    )
}

fn record(
    subject: Option<Subject>,
    txn: Option<Txn>,
    written_at: UnixMillis,
    class: RecordClass,
) -> RetainedRecord {
    RetainedRecord {
        subject,
        txn,
        written_at,
        class,
    }
}

/// Applies a plan to a store: keeps what the sweep keeps, drops the rest.
fn apply(store: &mut Vec<RetainedRecord>, plan: &[Disposition]) {
    assert_eq!(store.len(), plan.len());
    *store = store
        .iter()
        .zip(plan)
        .filter(|(_, disposition)| !disposition.is_delete())
        .map(|(record, _)| record.clone())
        .collect();
}

#[test]
fn obs_110_hold_suspends_deletion_for_named_subject_and_tree_until_lifted() {
    let clock = ManualClock::new(T0);
    let mut register = register();
    let sweep = RetentionSweep::new(RetentionPolicy::DEFAULT);

    let held_subject = user(1);
    let held_tree = tree(1);
    let other_subject = user(2);
    let other_tree = tree(2);

    // Six records of the same age: two for the held subject (a receipt and a
    // request log), one for the held tree, and three for others.
    let mut store = vec![
        record(
            Some(held_subject.clone()),
            Some(other_tree.clone()),
            T0,
            RecordClass::Receipt,
        ),
        record(
            Some(held_subject.clone()),
            None,
            T0,
            RecordClass::RequestLog,
        ),
        record(
            Some(other_subject.clone()),
            Some(held_tree.clone()),
            T0,
            RecordClass::Approval,
        ),
        record(
            Some(other_subject.clone()),
            Some(other_tree.clone()),
            T0,
            RecordClass::Receipt,
        ),
        record(
            Some(other_subject.clone()),
            None,
            T0,
            RecordClass::ApprovalAssertion,
        ),
        record(None, Some(other_tree.clone()), T0, RecordClass::RequestLog),
    ];

    let spec = HoldSpec::new(
        [
            HoldTarget::Subject(held_subject.clone()),
            HoldTarget::Tree(held_tree.clone()),
        ],
        "matter 2026-017",
    )
    .unwrap();
    clock.advance(Duration::from_secs(60));
    let (hold_id, _placed) = register.place(spec, &officer(), clock.now()).unwrap();

    // Past every retention period.
    clock.advance(401 * DAY);
    let plan = sweep.plan(&register, &store, clock.now());
    assert_eq!(
        plan,
        vec![
            Disposition::Keep(KeepReason::Held(hold_id)),
            Disposition::Keep(KeepReason::Held(hold_id)),
            Disposition::Keep(KeepReason::Held(hold_id)),
            Disposition::Delete,
            Disposition::Delete,
            Disposition::Delete,
        ]
    );
    apply(&mut store, &plan);
    assert_eq!(store.len(), 3);
    assert!(store.iter().all(|r| {
        r.subject.as_ref() == Some(&held_subject) || r.txn.as_ref() == Some(&held_tree)
    }));

    // A second sweep while the hold stands changes nothing.
    clock.advance(DAY);
    let plan = sweep.plan(&register, &store, clock.now());
    assert!(plan.iter().all(|d| !d.is_delete()));

    // Lifting deletes nothing by itself: the store is untouched and the hold
    // remains on record.
    register
        .endorse_lift(hold_id, &reviewer(), clock.now())
        .unwrap();
    assert!(register.get(hold_id).unwrap().is_active());
    let lifted = register.lift(hold_id, &officer(), clock.now()).unwrap();
    assert_eq!(lifted.kind(), HoldReceiptKind::Lifted);
    assert_eq!(store.len(), 3);
    let hold = register.get(hold_id).unwrap();
    assert!(!hold.is_active());
    assert_eq!(hold.lifted().unwrap().by, officer());
    assert_eq!(hold.lifted().unwrap().at, clock.now());

    // The next retention run deletes the held records.
    clock.advance(DAY);
    let plan = sweep.plan(&register, &store, clock.now());
    assert_eq!(plan, vec![Disposition::Delete; 3]);
    apply(&mut store, &plan);
    assert!(store.is_empty());
}

#[test]
fn obs_111_placing_and_lifting_each_leave_a_receipt() {
    let mut register = register();
    let spec = HoldSpec::new([HoldTarget::Subject(user(3))], "matter 2026-018").unwrap();
    // No receipt may claim a different time because RFC 3339 clamped it.
    assert!(
        register
            .place(spec.clone(), &officer(), UnixMillis(i64::MAX))
            .is_err()
    );
    assert!(register.is_empty());
    let (hold_id, placed) = register
        .place(spec, &officer(), T0.plus(Duration::from_secs(1)))
        .unwrap();
    register
        .endorse_lift(hold_id, &officer(), T0.plus(Duration::from_secs(1)))
        .unwrap();
    let lifted = register
        .lift(hold_id, &reviewer(), T0.plus(Duration::from_secs(2)))
        .unwrap();

    assert_eq!(placed.kind(), HoldReceiptKind::Placed);
    assert_eq!(lifted.kind(), HoldReceiptKind::Lifted);
    assert_eq!(placed.hold_id(), hold_id);
    assert_eq!(lifted.hold_id(), hold_id);
    assert_eq!(placed.actor(), &officer());
    assert_eq!(lifted.actor(), &reviewer());
    assert_eq!(lifted.tenant(), &tenant());
    assert!(placed.endorsement().is_none());
    assert_eq!(lifted.endorsement().unwrap().by, officer());
    let encoded = std::str::from_utf8(lifted.canonical_bytes()).unwrap();
    assert!(encoded.contains(officer().as_str()));
    assert!(encoded.contains(tenant().as_str()));
    assert!(encoded.contains(r#""endorsed_at":"2026-01-01T00:00:01.000Z""#));
    assert!(encoded.contains(r#""at":"2026-01-01T00:00:02.000Z""#));
    assert_eq!(placed.targets(), lifted.targets());
    assert_ne!(placed.digest(), lifted.digest());
    assert_ne!(placed.canonical_bytes(), lifted.canonical_bytes());

    // The digest is the SHA-256 of the canonical bytes, and the bytes name
    // the schema, the kind and the actor.
    for receipt in [&placed, &lifted] {
        assert_eq!(receipt.digest(), sha256(receipt.canonical_bytes()));
        let text = std::str::from_utf8(receipt.canonical_bytes()).unwrap();
        assert!(text.contains(HOLD_RECEIPT_SCHEMA), "{text}");
        assert!(text.contains(receipt.actor().as_str()), "{text}");
        assert!(text.contains("\"reason\":\"matter 2026-018\""), "{text}");
    }
    let placed_text = std::str::from_utf8(placed.canonical_bytes()).unwrap();
    assert!(placed_text.contains("\"kind\":\"placed\""), "{placed_text}");
    assert!(
        placed_text.contains("\"at\":\"2026-01-01T00:00:01.000Z\""),
        "{placed_text}"
    );
    let lifted_text = std::str::from_utf8(lifted.canonical_bytes()).unwrap();
    assert!(lifted_text.contains("\"kind\":\"lifted\""), "{lifted_text}");
}

#[test]
fn request_logs_expire_after_thirty_days_and_receipts_after_four_hundred() {
    let register = register();
    let policy = RetentionPolicy::default();
    assert_eq!(policy.period(RecordClass::Receipt), 400 * DAY);
    assert_eq!(policy.period(RecordClass::Approval), 400 * DAY);
    assert_eq!(policy.period(RecordClass::ApprovalAssertion), 400 * DAY);
    assert_eq!(policy.period(RecordClass::RequestLog), 30 * DAY);

    let records = [
        record(Some(user(4)), None, T0, RecordClass::RequestLog),
        record(Some(user(4)), None, T0, RecordClass::Receipt),
        record(Some(user(4)), None, T0, RecordClass::Approval),
        record(Some(user(4)), None, T0, RecordClass::ApprovalAssertion),
    ];

    // At 29 days everything is within retention; at exactly 30 the log goes.
    let plan = retention_filter(&register, &policy, &records, T0.plus(29 * DAY));
    assert_eq!(
        plan,
        vec![Disposition::Keep(KeepReason::WithinRetention); 4]
    );
    let plan = retention_filter(&register, &policy, &records, T0.plus(30 * DAY));
    assert_eq!(
        plan,
        vec![
            Disposition::Delete,
            Disposition::Keep(KeepReason::WithinRetention),
            Disposition::Keep(KeepReason::WithinRetention),
            Disposition::Keep(KeepReason::WithinRetention),
        ]
    );
    // At 400 days the rest go too.
    let plan = retention_filter(&register, &policy, &records, T0.plus(400 * DAY));
    assert_eq!(plan, vec![Disposition::Delete; 4]);
}

#[test]
fn a_record_within_retention_is_kept_for_that_reason_even_when_held() {
    let mut register = register();
    let subject = user(5);
    let spec = HoldSpec::new([HoldTarget::Subject(subject.clone())], "").unwrap();
    let (hold_id, _) = register.place(spec, &officer(), T0).unwrap();
    let sweep = RetentionSweep::default();
    let fresh = record(Some(subject.clone()), None, T0, RecordClass::Receipt);
    assert_eq!(
        sweep.disposition(&register, &fresh, T0.plus(DAY)),
        Disposition::Keep(KeepReason::WithinRetention)
    );
    assert_eq!(
        sweep.disposition(&register, &fresh, T0.plus(400 * DAY)),
        Disposition::Keep(KeepReason::Held(hold_id))
    );
    // A record with neither subject nor tree can only be within retention.
    let anonymous = record(None, None, T0, RecordClass::Receipt);
    assert_eq!(
        sweep.disposition(&register, &anonymous, T0.plus(400 * DAY)),
        Disposition::Delete
    );
    // A record written in the future is not past anything.
    let future = record(Some(user(6)), None, T0.plus(DAY), RecordClass::RequestLog);
    assert_eq!(
        sweep.disposition(&register, &future, T0),
        Disposition::Keep(KeepReason::WithinRetention)
    );
}

#[test]
fn capacity_is_bounded_and_pruning_lifted_holds_frees_it() {
    let mut register = LegalHoldRegister::with_capacity(
        tenant(),
        Box::new(ActorAllowList::new(tenant(), [officer(), reviewer()])),
        2,
    );
    assert_eq!(register.capacity(), 2);
    let spec = |n: u8| HoldSpec::new([HoldTarget::Subject(user(n))], "x").unwrap();
    let (first, _) = register.place(spec(1), &officer(), T0).unwrap();
    let (second, _) = register.place(spec(2), &officer(), T0).unwrap();
    assert_ne!(first, second);
    assert_eq!(
        register.place(spec(3), &officer(), T0),
        Err(LegalHoldError::Full { capacity: 2 })
    );
    assert_eq!(register.len(), 2);
    assert!(!register.is_held(&user(3)));

    // A lifted hold still occupies its slot until pruned.
    register
        .endorse_lift(first, &reviewer(), T0.plus(DAY))
        .unwrap();
    register.lift(first, &officer(), T0.plus(DAY)).unwrap();
    assert_eq!(
        register.place(spec(3), &officer(), T0),
        Err(LegalHoldError::Full { capacity: 2 })
    );
    assert_eq!(register.prune_lifted(T0.plus(DAY)), 0);
    assert_eq!(register.prune_lifted(T0.plus(2 * DAY)), 1);
    assert_eq!(register.len(), 1);
    assert!(register.get(first).is_none());
    assert!(register.get(second).is_some());
    let (third, _) = register.place(spec(3), &officer(), T0).unwrap();
    // Identifiers are never reused.
    assert!(third > second);
    assert_eq!(third, HoldId::from_u64(3));
}

#[test]
fn a_hold_cannot_be_lifted_twice_and_an_unknown_hold_cannot_be_lifted() {
    let mut register = register();
    let spec = HoldSpec::new([HoldTarget::Tree(tree(7))], "x").unwrap();
    let (hold_id, _) = register.place(spec, &officer(), T0).unwrap();
    assert!(register.is_tree_held(&tree(7)));
    register.endorse_lift(hold_id, &reviewer(), T0).unwrap();
    assert_eq!(
        register.lift(hold_id, &officer(), T0.minus(DAY)),
        Err(LegalHoldError::InvalidTime)
    );
    assert!(register.is_tree_held(&tree(7)));
    assert!(register.get(hold_id).unwrap().is_active());
    register.lift(hold_id, &officer(), T0).unwrap();
    assert!(!register.is_tree_held(&tree(7)));
    assert_eq!(
        register.lift(hold_id, &officer(), T0),
        Err(LegalHoldError::AlreadyLifted(hold_id))
    );
    let unknown = HoldId::from_u64(99);
    assert_eq!(
        register.lift(unknown, &officer(), T0),
        Err(LegalHoldError::Unknown(unknown))
    );
    assert_eq!(unknown.to_string(), "hold-99");
}

#[test]
fn an_unauthorised_actor_is_refused_by_the_port_and_nothing_changes() {
    let mut register = register();
    let spec = HoldSpec::new([HoldTarget::Subject(user(8))], "x").unwrap();
    assert_eq!(
        register.place(spec.clone(), &intruder(), T0),
        Err(LegalHoldError::NotAuthorised {
            action: HoldAction::Place,
        })
    );
    assert!(register.is_empty());
    assert!(!register.is_held(&user(8)));

    let (hold_id, _) = register.place(spec, &officer(), T0).unwrap();
    assert_eq!(
        register.lift(hold_id, &intruder(), T0),
        Err(LegalHoldError::NotAuthorised {
            action: HoldAction::Lift,
        })
    );
    assert!(register.is_held(&user(8)));
    assert!(register.get(hold_id).unwrap().is_active());

    // The default port refuses everyone.
    let mut closed = LegalHoldRegister::new(tenant(), Box::new(DenyAll));
    let spec = HoldSpec::new([HoldTarget::Subject(user(8))], "x").unwrap();
    assert!(matches!(
        closed.place(spec, &officer(), T0),
        Err(LegalHoldError::NotAuthorised { .. })
    ));
}

#[test]
fn receipt_bytes_are_deterministic_across_registers_and_target_order() {
    let mut a = register();
    let mut b = register();
    let targets = [
        HoldTarget::Tree(tree(9)),
        HoldTarget::Subject(user(9)),
        HoldTarget::Subject(user(10)),
    ];
    let mut reversed = targets.clone();
    reversed.reverse();
    let spec_a = HoldSpec::new(targets, "matter 2026-019").unwrap();
    let spec_b = HoldSpec::new(reversed, "matter 2026-019").unwrap();
    assert_eq!(spec_a, spec_b);

    let (id_a, placed_a) = a.place(spec_a, &officer(), T0).unwrap();
    let (id_b, placed_b) = b.place(spec_b, &officer(), T0).unwrap();
    assert_eq!(id_a, id_b);
    assert_eq!(placed_a, placed_b);
    assert_eq!(placed_a.canonical_bytes(), placed_b.canonical_bytes());
    assert_eq!(placed_a.digest(), placed_b.digest());

    a.endorse_lift(id_a, &officer(), T0.plus(DAY)).unwrap();
    b.endorse_lift(id_b, &officer(), T0.plus(DAY)).unwrap();
    let lifted_a = a.lift(id_a, &reviewer(), T0.plus(DAY)).unwrap();
    let lifted_b = b.lift(id_b, &reviewer(), T0.plus(DAY)).unwrap();
    assert_eq!(lifted_a.canonical_bytes(), lifted_b.canonical_bytes());
    assert_eq!(lifted_a.digest(), lifted_b.digest());

    // A different time, actor or reason gives different bytes.
    let mut c = register();
    let spec = HoldSpec::new([HoldTarget::Subject(user(9))], "matter 2026-019").unwrap();
    let (_, placed_c) = c.place(spec, &officer(), T0).unwrap();
    assert_ne!(placed_c.digest(), placed_a.digest());
}

#[test]
fn a_specification_is_bounded() {
    assert_eq!(HoldSpec::new([], "x"), Err(LegalHoldError::Empty));
    let too_many = (0..=u8::MAX)
        .map(|n| HoldTarget::Subject(user(n)))
        .chain([HoldTarget::Tree(tree(0))]);
    assert_eq!(
        HoldSpec::new(too_many, "x"),
        Err(LegalHoldError::TooManyTargets {
            max: MAX_TARGETS_PER_HOLD,
            given: MAX_TARGETS_PER_HOLD + 1,
        })
    );
    // Stop at the first excess distinct target, even if the list is much longer.
    let mut read_tail = false;
    let oversized = (0..=u8::MAX)
        .map(|n| HoldTarget::Subject(user(n)))
        .chain([HoldTarget::Tree(tree(0))])
        .chain(std::iter::once_with(|| {
            read_tail = true;
            HoldTarget::Tree(tree(1))
        }));
    assert!(HoldSpec::new(oversized, "x").is_err());
    assert!(!read_tail);
    let at_bound = (0..=u8::MAX).map(|n| HoldTarget::Subject(user(n)));
    assert_eq!(
        HoldSpec::new(at_bound, "x").unwrap().names().len(),
        MAX_TARGETS_PER_HOLD
    );
    // Duplicates collapse before the bound is checked.
    let duplicates = std::iter::repeat_n(HoldTarget::Subject(user(1)), 1_000);
    assert_eq!(HoldSpec::new(duplicates, "x").unwrap().names().len(), 1);

    let long = "r".repeat(MAX_REASON_BYTES + 1);
    assert_eq!(
        HoldSpec::new([HoldTarget::Subject(user(1))], &long),
        Err(LegalHoldError::ReasonTooLong {
            max: MAX_REASON_BYTES,
            given: MAX_REASON_BYTES + 1,
        })
    );
    let longest = "r".repeat(MAX_REASON_BYTES);
    assert!(HoldSpec::new([HoldTarget::Subject(user(1))], &longest).is_ok());
}

#[test]
fn the_memory_guard_erasure_path_sees_holds_come_and_go() {
    let mut register = register();
    let subject = user(11);
    let txn = tree(11);
    assert!(!register.is_held(&subject));
    assert!(!register.is_tree_held(&txn));

    // Two holds name the same subject; it stays held until both are lifted.
    let (first, _) = register
        .place(
            HoldSpec::new([HoldTarget::Subject(subject.clone())], "first").unwrap(),
            &officer(),
            T0,
        )
        .unwrap();
    let (second, _) = register
        .place(
            HoldSpec::new(
                [
                    HoldTarget::Subject(subject.clone()),
                    HoldTarget::Tree(txn.clone()),
                ],
                "second",
            )
            .unwrap(),
            &reviewer(),
            T0,
        )
        .unwrap();
    assert!(register.is_held(&subject));
    assert_eq!(register.holding_subject(&subject), Some(first));
    assert_eq!(register.holding_tree(&txn), Some(second));
    assert_eq!(
        register.active_hold_on(&HoldTarget::Tree(txn.clone())),
        Some(second)
    );
    assert_eq!(register.active_holds().count(), 2);

    register.endorse_lift(first, &reviewer(), T0).unwrap();
    register.lift(first, &officer(), T0).unwrap();
    assert!(register.is_held(&subject));
    assert_eq!(register.holding_subject(&subject), Some(second));
    assert!(
        register
            .get(second)
            .unwrap()
            .holds(&HoldTarget::Subject(subject.clone()))
    );

    register.endorse_lift(second, &reviewer(), T0).unwrap();
    register.lift(second, &officer(), T0).unwrap();
    assert!(!register.is_held(&subject));
    assert!(!register.is_tree_held(&txn));
    assert_eq!(register.active_holds().count(), 0);
    assert_eq!(register.holds().count(), 2);
}

#[test]
fn a_placement_never_authorizes_a_lone_release() {
    let mut register = register();
    let spec = HoldSpec::new([HoldTarget::Subject(user(1))], "case 1").unwrap();
    let (id, _) = register.place(spec, &officer(), T0).unwrap();
    assert_eq!(
        register.lift(id, &officer(), T0),
        Err(LegalHoldError::NotAuthorised {
            action: HoldAction::Lift
        })
    );
    assert!(register.is_held(&user(1)));
}

#[test]
fn the_register_enforces_tenant_person_case_and_freshness() {
    let spec = HoldSpec::new([HoldTarget::Subject(user(1))], "case").unwrap();
    let mut wrong = LegalHoldRegister::new(
        Namespace::parse("ops").unwrap(),
        Box::new(ActorAllowList::new(tenant(), [officer(), reviewer()])),
    );
    assert!(wrong.place(spec.clone(), &officer(), T0).is_err());
    assert!(wrong.is_empty());
    let mut reg = register();
    assert!(reg.place(spec.clone(), &compliance_service(), T0).is_err());
    let (one, _) = reg.place(spec.clone(), &officer(), T0).unwrap();
    let (two, _) = reg.place(spec, &officer(), T0).unwrap();
    assert_eq!(
        reg.endorse_lift(one, &officer(), UnixMillis(i64::MAX)),
        Err(LegalHoldError::InvalidTime)
    );
    assert!(reg.endorse_lift(one, &compliance_service(), T0).is_err());
    assert!(reg.endorse_lift(one, &intruder(), T0).is_err());
    reg.endorse_lift(one, &officer(), T0).unwrap();
    assert!(reg.lift(two, &reviewer(), T0).is_err());
    assert!(reg.lift(one, &officer(), T0).is_err());
    assert!(reg.lift(one, &compliance_service(), T0).is_err());
    assert!(reg.endorse_lift(one, &reviewer(), T0).is_err());
    reg.endorse_lift(one, &officer(), T0.plus(Duration::from_secs(299)))
        .unwrap();
    let cutoff = T0.plus(Duration::from_secs(300));
    assert!(reg.lift(one, &reviewer(), cutoff).is_err());
    assert_eq!(reg.active_holds().count(), 2);
    assert!(reg.is_held(&user(1)));
    reg.endorse_lift(one, &reviewer(), cutoff).unwrap();
    assert!(reg.lift(one, &officer(), T0).is_err());
    reg.lift(one, &officer(), cutoff).unwrap();
    assert!(reg.is_held(&user(1)));
    assert_eq!(reg.holding_subject(&user(1)), Some(two));
}

#[test]
fn both_people_must_still_be_eligible_when_the_second_vote_arrives() {
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use tatarus_legal_hold::{Hold, HoldAuthority};

    #[derive(Debug)]
    struct Directory {
        roster: ActorAllowList,
        officer_active: Arc<AtomicBool>,
    }

    impl HoldAuthority for Directory {
        fn may_place(
            &self,
            tenant: &Namespace,
            person: &PersonId,
            _: &HoldSpec,
            _: UnixMillis,
        ) -> bool {
            self.roster.contains(tenant, person)
        }

        fn may_lift(&self, tenant: &Namespace, person: &PersonId, _: &Hold, _: UnixMillis) -> bool {
            self.roster.contains(tenant, person)
                && (person.as_str() != officer().as_str()
                    || self.officer_active.load(Ordering::SeqCst))
        }
    }

    // Revoke the endorser and the confirmer in separate cases. The first
    // vote must be valid before either refusal is tested.
    for (first, second) in [(officer(), reviewer()), (reviewer(), officer())] {
        let active = Arc::new(AtomicBool::new(true));
        let directory = Directory {
            roster: ActorAllowList::new(tenant(), [officer(), reviewer()]),
            officer_active: active.clone(),
        };
        let mut reg = LegalHoldRegister::new(tenant(), Box::new(directory));
        let spec = HoldSpec::new(
            [HoldTarget::Subject(user(1)), HoldTarget::Tree(tree(5))],
            "case",
        )
        .unwrap();
        let (id, _) = reg.place(spec, &officer(), T0).unwrap();
        reg.endorse_lift(id, &first, T0).unwrap();
        active.store(false, Ordering::SeqCst);
        assert_eq!(
            reg.lift(id, &second, T0),
            Err(LegalHoldError::NotAuthorised {
                action: HoldAction::Lift
            })
        );
        assert!(reg.is_held(&user(1)));
        assert!(reg.is_tree_held(&tree(5)));
        assert!(reg.get(id).unwrap().lifted().is_none());
    }
}

#[test]
fn two_spellings_of_one_person_cannot_lift_a_hold() {
    let alias = Actor::Person(PersonId::parse("person:LEGAL-7F3A9C").unwrap());
    let roster = ActorAllowList::new(tenant(), [officer(), alias.clone(), reviewer()]);
    let mut reg = LegalHoldRegister::new(tenant(), Box::new(roster));
    let spec = HoldSpec::new(
        [HoldTarget::Subject(user(1)), HoldTarget::Tree(tree(5))],
        "case",
    )
    .unwrap();
    let (id, _) = reg.place(spec, &officer(), T0).unwrap();
    reg.endorse_lift(id, &officer(), T0).unwrap();
    assert_eq!(
        reg.lift(id, &intruder(), T0),
        Err(LegalHoldError::NotAuthorised {
            action: HoldAction::Lift
        })
    );
    assert!(reg.is_held(&user(1)));
    assert!(reg.is_tree_held(&tree(5)));
    assert!(reg.get(id).unwrap().lifted().is_none());
    assert_eq!(
        reg.lift(id, &alias, T0),
        Err(LegalHoldError::NotAuthorised {
            action: HoldAction::Lift
        })
    );
    assert!(reg.is_held(&user(1)));
    assert!(reg.is_tree_held(&tree(5)));
    reg.lift(id, &reviewer(), T0).unwrap();
    assert!(!reg.is_held(&user(1)));
    assert!(!reg.is_tree_held(&tree(5)));
}

#[test]
fn replacing_the_roster_preserves_holds_but_discards_outstanding_votes() {
    let mut reg = register();
    let spec = HoldSpec::new(
        [HoldTarget::Subject(user(1)), HoldTarget::Tree(tree(5))],
        "case",
    )
    .unwrap();
    let (id, _) = reg.place(spec, &officer(), T0).unwrap();
    reg.endorse_lift(id, &officer(), T0).unwrap();
    reg.replace_authority(Box::new(ActorAllowList::new(tenant(), [reviewer()])));
    assert!(reg.lift(id, &reviewer(), T0).is_err());
    // Re-enrolment must not revive the vote from the previous roster.
    reg.replace_authority(Box::new(ActorAllowList::new(
        tenant(),
        [reviewer(), officer()],
    )));
    assert!(reg.lift(id, &reviewer(), T0).is_err());
    assert!(reg.is_held(&user(1)));
    assert!(reg.is_tree_held(&tree(5)));
    reg.endorse_lift(id, &officer(), T0).unwrap();
    reg.lift(id, &reviewer(), T0).unwrap();
    assert!(!reg.is_held(&user(1)));
    assert!(!reg.is_tree_held(&tree(5)));
}
