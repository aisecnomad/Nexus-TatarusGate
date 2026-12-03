//! Behaviour tests for the revocation list and the freshness ladder.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

use tatarus_crypto::Ed25519Signer;
use tatarus_revocation::{
    ActionClass, ApplyOutcome, EnforcementPointKind, EntryAction, FreshnessLevel, FreshnessMonitor,
    Heartbeat, HeartbeatSigner, HeartbeatVerdict, HeldVersions, ListSigner, PersonApproval,
    RequestIdentities, RevocationEntry, RevocationError, RevocationSet, SignedEntry,
    SignedSnapshot, TargetKind, Verifier, permits,
};

const LIST: &str = "cluster-a";
const GATEWAY: &str = "spiffe://prod/ns/platform/sa/gateway";

struct World {
    list: ListSigner,
    alice: Ed25519Signer,
    bob: Ed25519Signer,
    alice_second_key: Ed25519Signer,
    verifier: Verifier,
}

fn world() -> World {
    let list = ListSigner::new(Ed25519Signer::generate().unwrap());
    let alice = Ed25519Signer::generate().unwrap();
    let bob = Ed25519Signer::generate().unwrap();
    let alice_second_key = Ed25519Signer::generate().unwrap();
    let verifier = Verifier::new()
        .pin_list_key(LIST, list.public_key())
        .authorise_lift_signer("alice", alice.public_key())
        .authorise_lift_signer("alice", alice_second_key.public_key())
        .authorise_lift_signer("bob", bob.public_key())
        .protect_workload(GATEWAY);
    World {
        list,
        alice,
        bob,
        alice_second_key,
        verifier,
    }
}

fn kill(list: &str, seq: u64, kind: TargetKind, target: &str) -> RevocationEntry {
    RevocationEntry {
        list: list.to_owned(),
        seq,
        action: EntryAction::Kill,
        kind,
        target: target.to_owned(),
        reason: "incident 42".to_owned(),
        owner: "secops".to_owned(),
        issued_at_ms: 1_000,
        expires_at_ms: (kind == TargetKind::Txn).then_some(10_000),
        review_date: (kind != TargetKind::Txn).then(|| "2027-01-31".to_owned()),
    }
}

fn lift(seq: u64, lifts_seq: u64, kind: TargetKind, target: &str) -> RevocationEntry {
    RevocationEntry {
        action: EntryAction::Lift { lifts_seq },
        expires_at_ms: None,
        review_date: None,
        ..kill(LIST, seq, kind, target)
    }
}

fn workload(id: &str) -> RequestIdentities {
    RequestIdentities {
        workload: Some(id.to_owned()),
        ..RequestIdentities::default()
    }
}

/// A set with a baseline (empty snapshot at 0).
fn fresh_set(w: &World) -> RevocationSet {
    let mut set = RevocationSet::new(LIST);
    assert!(set.needs_snapshot(), "no baseline yet");
    let snap = SignedSnapshot::sign(&w.list, LIST, 0, 1, vec![]).unwrap();
    set.load_snapshot(&snap, &w.verifier).unwrap();
    assert!(!set.needs_snapshot());
    set
}

#[test]
fn in_order_kill_revokes_and_unrelated_identities_pass() {
    let w = world();
    let mut set = fresh_set(&w);
    let e = w
        .list
        .sign(
            kill(LIST, 1, TargetKind::Workload, "spiffe://prod/ns/a/sa/agent"),
            vec![],
        )
        .unwrap();
    assert_eq!(set.apply(&e, &w.verifier).unwrap(), ApplyOutcome::Applied);
    let hit = set
        .is_revoked(&workload("spiffe://prod/ns/a/sa/agent"))
        .unwrap();
    assert_eq!((hit.kind, hit.seq), (TargetKind::Workload, 1));
    assert!(
        set.is_revoked(&workload("spiffe://prod/ns/a/sa/other"))
            .is_none()
    );
    assert_eq!(set.last_seq(), 1);
}

#[test]
fn every_identity_kind_is_checked() {
    let w = world();
    let mut set = fresh_set(&w);
    let kinds = [
        TargetKind::Txn,
        TargetKind::Workload,
        TargetKind::PodUid,
        TargetKind::Sub,
        TargetKind::Tool,
        TargetKind::Backend,
        TargetKind::Tenant,
        TargetKind::SigningKey,
    ];
    for (i, kind) in kinds.iter().enumerate() {
        let seq = u64::try_from(i).unwrap() + 1;
        let e = w
            .list
            .sign(kill(LIST, seq, *kind, &format!("t-{kind}")), vec![])
            .unwrap();
        assert_eq!(set.apply(&e, &w.verifier).unwrap(), ApplyOutcome::Applied);
    }
    for kind in kinds {
        let t = Some(format!("t-{kind}"));
        let mut ids = RequestIdentities::default();
        match kind {
            TargetKind::Txn => ids.txn = t,
            TargetKind::Workload => ids.workload = t,
            TargetKind::PodUid => ids.pod_uid = t,
            TargetKind::Sub => ids.sub = t,
            TargetKind::Tool => ids.tool = t,
            TargetKind::Backend => ids.backend = t,
            TargetKind::Tenant => ids.tenant = t,
            TargetKind::SigningKey => ids.signing_key = t,
        }
        assert_eq!(set.is_revoked(&ids).unwrap().kind, kind);
    }
    // A matching string under the wrong kind does not match.
    let ids = RequestIdentities {
        tool: Some("t-workload".to_owned()),
        ..RequestIdentities::default()
    };
    assert!(set.is_revoked(&ids).is_none());
}

#[test]
fn gap_reports_needs_snapshot_but_still_applies_the_kill() {
    let w = world();
    let mut set = fresh_set(&w);
    let e3 = w
        .list
        .sign(kill(LIST, 3, TargetKind::Sub, "usr_1"), vec![])
        .unwrap();
    assert_eq!(
        set.apply(&e3, &w.verifier).unwrap(),
        ApplyOutcome::NeedsSnapshot {
            expected: 1,
            received: 3
        }
    );
    assert!(set.needs_snapshot());
    let sub = RequestIdentities {
        sub: Some("usr_1".to_owned()),
        ..RequestIdentities::default()
    };
    assert!(
        set.is_revoked(&sub).is_some(),
        "kill wins even out of order"
    );
    assert_eq!(set.last_seq(), 0);

    // Filling the gap in order clears it and catches up through the buffer.
    for seq in 1..=2 {
        let e = w
            .list
            .sign(
                kill(LIST, seq, TargetKind::Tool, &format!("tool-{seq}")),
                vec![],
            )
            .unwrap();
        assert_eq!(set.apply(&e, &w.verifier).unwrap(), ApplyOutcome::Applied);
    }
    assert!(!set.needs_snapshot());
    assert_eq!(set.last_seq(), 3);
}

#[test]
fn out_of_order_lift_waits_for_sequence() {
    let w = world();
    let mut set = fresh_set(&w);
    let k1 = w
        .list
        .sign(kill(LIST, 1, TargetKind::Tool, "pay"), vec![])
        .unwrap();
    set.apply(&k1, &w.verifier).unwrap();
    let l3_entry = lift(3, 1, TargetKind::Tool, "pay");
    let approvals = vec![
        PersonApproval::sign(&l3_entry, &w.alice).unwrap(),
        PersonApproval::sign(&l3_entry, &w.bob).unwrap(),
    ];
    let l3 = w.list.sign(l3_entry, approvals).unwrap();
    assert!(matches!(
        set.apply(&l3, &w.verifier).unwrap(),
        ApplyOutcome::NeedsSnapshot { .. }
    ));
    let tool = RequestIdentities {
        tool: Some("pay".to_owned()),
        ..RequestIdentities::default()
    };
    assert!(
        set.is_revoked(&tool).is_some(),
        "lift not applied across a gap"
    );
    let k2 = w
        .list
        .sign(kill(LIST, 2, TargetKind::Tool, "other"), vec![])
        .unwrap();
    set.apply(&k2, &w.verifier).unwrap();
    assert!(
        set.is_revoked(&tool).is_none(),
        "lift applied once in sequence"
    );
}

#[test]
fn replayed_and_older_entries_are_ignored_and_equivocation_reported() {
    let w = world();
    let mut set = fresh_set(&w);
    let e1 = w
        .list
        .sign(kill(LIST, 1, TargetKind::Tool, "a"), vec![])
        .unwrap();
    set.apply(&e1, &w.verifier).unwrap();
    assert_eq!(set.apply(&e1, &w.verifier).unwrap(), ApplyOutcome::Ignored);
    let conflicting = w
        .list
        .sign(kill(LIST, 1, TargetKind::Tool, "b"), vec![])
        .unwrap();
    assert_eq!(
        set.apply(&conflicting, &w.verifier).unwrap(),
        ApplyOutcome::Equivocation { seq: 1 }
    );
    let b = RequestIdentities {
        tool: Some("b".to_owned()),
        ..RequestIdentities::default()
    };
    assert!(
        set.is_revoked(&b).is_some(),
        "a kill in an equivocating entry still applies"
    );
}

#[test]
fn forged_or_foreign_entries_are_refused() {
    let w = world();
    let mut set = fresh_set(&w);
    let rogue = ListSigner::new(Ed25519Signer::generate().unwrap());
    let forged = rogue
        .sign(kill(LIST, 1, TargetKind::Tool, "a"), vec![])
        .unwrap();
    assert_eq!(
        set.apply(&forged, &w.verifier),
        Err(RevocationError::BadSignature)
    );

    let mut tampered = w
        .list
        .sign(kill(LIST, 1, TargetKind::Tool, "a"), vec![])
        .unwrap();
    tampered.entry.target = "b".to_owned();
    assert_eq!(
        set.apply(&tampered, &w.verifier),
        Err(RevocationError::BadSignature)
    );

    let other_list = w
        .list
        .sign(kill("cluster-b", 1, TargetKind::Tool, "a"), vec![])
        .unwrap();
    assert_eq!(
        set.apply(&other_list, &w.verifier),
        Err(RevocationError::WrongList)
    );
    assert!(set.is_empty());
}

#[test]
fn lifts_need_two_distinct_people() {
    let w = world();
    let mut set = fresh_set(&w);
    let k = w
        .list
        .sign(kill(LIST, 1, TargetKind::Workload, "spiffe://x"), vec![])
        .unwrap();
    set.apply(&k, &w.verifier).unwrap();

    let entry = lift(2, 1, TargetKind::Workload, "spiffe://x");
    let one = w
        .list
        .sign(
            entry.clone(),
            vec![PersonApproval::sign(&entry, &w.alice).unwrap()],
        )
        .unwrap();
    assert_eq!(
        set.apply(&one, &w.verifier),
        Err(RevocationError::LiftNeedsTwoSigners)
    );

    let same_person_twice = w
        .list
        .sign(
            entry.clone(),
            vec![
                PersonApproval::sign(&entry, &w.alice).unwrap(),
                PersonApproval::sign(&entry, &w.alice_second_key).unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(
        set.apply(&same_person_twice, &w.verifier),
        Err(RevocationError::LiftNeedsTwoSigners)
    );

    let outsider = Ed25519Signer::generate().unwrap();
    let with_outsider = w
        .list
        .sign(
            entry.clone(),
            vec![
                PersonApproval::sign(&entry, &w.alice).unwrap(),
                PersonApproval::sign(&entry, &outsider).unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(
        set.apply(&with_outsider, &w.verifier),
        Err(RevocationError::LiftNeedsTwoSigners)
    );

    // Approval signed over a different entry does not count.
    let other = lift(2, 1, TargetKind::Workload, "spiffe://y");
    let wrong_body = w
        .list
        .sign(
            entry.clone(),
            vec![
                PersonApproval::sign(&entry, &w.alice).unwrap(),
                PersonApproval::sign(&other, &w.bob).unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(
        set.apply(&wrong_body, &w.verifier),
        Err(RevocationError::LiftNeedsTwoSigners)
    );
    assert!(set.is_revoked(&workload("spiffe://x")).is_some());

    let two = w
        .list
        .sign(
            entry.clone(),
            vec![
                PersonApproval::sign(&entry, &w.alice).unwrap(),
                PersonApproval::sign(&entry, &w.bob).unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(set.apply(&two, &w.verifier).unwrap(), ApplyOutcome::Applied);
    assert!(set.is_revoked(&workload("spiffe://x")).is_none());
}

#[test]
fn a_lift_only_removes_the_kill_it_names() {
    let w = world();
    let mut set = fresh_set(&w);
    for seq in 1..=2 {
        let e = w
            .list
            .sign(kill(LIST, seq, TargetKind::Tool, "pay"), vec![])
            .unwrap();
        set.apply(&e, &w.verifier).unwrap();
    }
    let entry = lift(3, 1, TargetKind::Tool, "pay");
    let l = w
        .list
        .sign(
            entry.clone(),
            vec![
                PersonApproval::sign(&entry, &w.alice).unwrap(),
                PersonApproval::sign(&entry, &w.bob).unwrap(),
            ],
        )
        .unwrap();
    set.apply(&l, &w.verifier).unwrap();
    let tool = RequestIdentities {
        tool: Some("pay".to_owned()),
        ..RequestIdentities::default()
    };
    assert_eq!(
        set.is_revoked(&tool).unwrap().seq,
        2,
        "the second kill still stands"
    );
}

#[test]
fn entry_rules_are_enforced() {
    let w = world();
    let mut set = fresh_set(&w);
    let gw = w
        .list
        .sign(kill(LIST, 1, TargetKind::Workload, GATEWAY), vec![])
        .unwrap();
    assert_eq!(
        set.apply(&gw, &w.verifier),
        Err(RevocationError::ProtectedIdentity)
    );

    let mut no_review = kill(LIST, 1, TargetKind::Sub, "usr_1");
    no_review.review_date = None;
    let e = w.list.sign(no_review, vec![]).unwrap();
    assert!(matches!(
        set.apply(&e, &w.verifier),
        Err(RevocationError::Invalid(_))
    ));

    let mut txn_no_expiry = kill(LIST, 1, TargetKind::Txn, "del-1");
    txn_no_expiry.expires_at_ms = None;
    let e = w.list.sign(txn_no_expiry, vec![]).unwrap();
    assert!(matches!(
        set.apply(&e, &w.verifier),
        Err(RevocationError::Invalid(_))
    ));

    let txn_lift = lift(2, 1, TargetKind::Txn, "del-1");
    let e = w
        .list
        .sign(
            txn_lift.clone(),
            vec![
                PersonApproval::sign(&txn_lift, &w.alice).unwrap(),
                PersonApproval::sign(&txn_lift, &w.bob).unwrap(),
            ],
        )
        .unwrap();
    assert_eq!(
        set.apply(&e, &w.verifier),
        Err(RevocationError::UnliftableTxn)
    );

    let mut no_reason = kill(LIST, 1, TargetKind::Tool, "a");
    no_reason.reason.clear();
    let e = w.list.sign(no_reason, vec![]).unwrap();
    assert!(matches!(
        set.apply(&e, &w.verifier),
        Err(RevocationError::Invalid(_))
    ));
}

#[test]
fn txn_kills_expire_with_the_record() {
    let w = world();
    let mut set = fresh_set(&w);
    let e = w
        .list
        .sign(kill(LIST, 1, TargetKind::Txn, "del-1"), vec![])
        .unwrap();
    set.apply(&e, &w.verifier).unwrap();
    let ids = RequestIdentities {
        txn: Some("del-1".to_owned()),
        ..RequestIdentities::default()
    };
    set.prune(9_999);
    assert!(set.is_revoked(&ids).is_some());
    set.prune(10_000);
    assert!(set.is_revoked(&ids).is_none());
}

#[test]
fn partition_merge_kill_wins() {
    let w = world();
    let b_signer = ListSigner::new(Ed25519Signer::generate().unwrap());
    let verifier = w
        .verifier
        .clone()
        .pin_list_key("cluster-b", b_signer.public_key());
    let mut set = fresh_set(&w);
    // Our side killed "pay"; the other side killed and then lifted "pay" and killed "mail".
    let ours = w
        .list
        .sign(kill(LIST, 1, TargetKind::Tool, "pay"), vec![])
        .unwrap();
    set.apply(&ours, &verifier).unwrap();
    let b_kill_pay = b_signer
        .sign(kill("cluster-b", 1, TargetKind::Tool, "pay"), vec![])
        .unwrap();
    let b_kill_mail = b_signer
        .sign(kill("cluster-b", 2, TargetKind::Tool, "mail"), vec![])
        .unwrap();
    let mut b_lift = lift(3, 1, TargetKind::Tool, "pay");
    b_lift.list = "cluster-b".to_owned();
    let b_lift = b_signer
        .sign(
            b_lift.clone(),
            vec![
                PersonApproval::sign(&b_lift, &w.alice).unwrap(),
                PersonApproval::sign(&b_lift, &w.bob).unwrap(),
            ],
        )
        .unwrap();
    let forged = ListSigner::new(Ed25519Signer::generate().unwrap())
        .sign(kill("cluster-b", 4, TargetKind::Tool, "x"), vec![])
        .unwrap();

    let report = set.merge_foreign(&[b_lift, b_kill_mail, b_kill_pay, forged], &verifier);
    assert_eq!(
        (report.kills_added, report.lifts_applied, report.refused),
        (2, 1, 1)
    );
    let tool = |t: &str| RequestIdentities {
        tool: Some(t.to_owned()),
        ..RequestIdentities::default()
    };
    assert_eq!(
        set.is_revoked(&tool("pay")).unwrap().list,
        LIST,
        "our kill survives their lift"
    );
    assert_eq!(set.is_revoked(&tool("mail")).unwrap().list, "cluster-b");
    assert!(set.is_revoked(&tool("x")).is_none());
}

#[test]
fn snapshot_restores_state_and_keeps_unlifted_kills() {
    let w = world();
    let mut set = fresh_set(&w);
    // We hold kill #1 of "a". The snapshot (as of 3) does not mention it, has
    // kill #2 of "b", and a two-person lift (#3) of kill #2... of "c" we never saw.
    let k1 = w
        .list
        .sign(kill(LIST, 1, TargetKind::Tool, "a"), vec![])
        .unwrap();
    set.apply(&k1, &w.verifier).unwrap();
    let k5 = w
        .list
        .sign(kill(LIST, 5, TargetKind::Tool, "e"), vec![])
        .unwrap();
    assert!(matches!(
        set.apply(&k5, &w.verifier).unwrap(),
        ApplyOutcome::NeedsSnapshot { .. }
    ));
    let k2 = w
        .list
        .sign(kill(LIST, 2, TargetKind::Tool, "b"), vec![])
        .unwrap();
    let snap = SignedSnapshot::sign(&w.list, LIST, 4, 2_000, vec![k2]).unwrap();
    set.load_snapshot(&snap, &w.verifier).unwrap();
    assert!(
        !set.needs_snapshot(),
        "pending #5 drained after snapshot to 4"
    );
    assert_eq!(set.last_seq(), 5);
    let tool = |t: &str| RequestIdentities {
        tool: Some(t.to_owned()),
        ..RequestIdentities::default()
    };
    assert!(
        set.is_revoked(&tool("a")).is_some(),
        "kill wins over the snapshot"
    );
    assert!(set.is_revoked(&tool("b")).is_some());
    assert!(set.is_revoked(&tool("e")).is_some());

    // Tampered snapshot (entry swapped) is refused.
    let k9 = w
        .list
        .sign(kill(LIST, 9, TargetKind::Tool, "z"), vec![])
        .unwrap();
    let mut bad = SignedSnapshot::sign(&w.list, LIST, 9, 3_000, vec![]).unwrap();
    bad.entries.push(k9);
    assert_eq!(
        set.load_snapshot(&bad, &w.verifier),
        Err(RevocationError::BadSignature)
    );
    // Older snapshot is refused.
    let old = SignedSnapshot::sign(&w.list, LIST, 1, 3_000, vec![]).unwrap();
    assert!(matches!(
        set.load_snapshot(&old, &w.verifier),
        Err(RevocationError::Invalid(_))
    ));
}

#[test]
fn wire_form_round_trips_and_is_strict() {
    let w = world();
    let entry = lift(2, 1, TargetKind::Backend, "crm");
    let signed = w
        .list
        .sign(
            entry.clone(),
            vec![
                PersonApproval::sign(&entry, &w.alice).unwrap(),
                PersonApproval::sign(&entry, &w.bob).unwrap(),
            ],
        )
        .unwrap();
    let json = signed.to_json().unwrap();
    let back = SignedEntry::from_json(&json).unwrap();
    assert_eq!(back, signed);
    w.verifier.verify(&back).unwrap();

    let text = String::from_utf8(json).unwrap();
    let extra = text.replacen("{\"entry\"", "{\"admin\":true,\"entry\"", 1);
    assert!(
        SignedEntry::from_json(extra.as_bytes()).is_err(),
        "unknown field refused"
    );
    let dup = text.replacen("{\"entry\"", "{\"key_id\":\"x\",\"entry\"", 1);
    assert!(
        SignedEntry::from_json(dup.as_bytes()).is_err(),
        "duplicate key refused"
    );
}

// --------------------------------------------------------------------------
// Freshness ladder
// --------------------------------------------------------------------------

struct Clock {
    hb: HeartbeatSigner,
    monitor: FreshnessMonitor,
}

fn clock(kind: EnforcementPointKind) -> Clock {
    let hb = HeartbeatSigner::new(Ed25519Signer::generate().unwrap());
    let monitor = FreshnessMonitor::new(kind, LIST, &[hb.public_key()], 0);
    Clock { hb, monitor }
}

fn beat(seq: u64, time_ms: u64) -> Heartbeat {
    Heartbeat {
        list: LIST.to_owned(),
        time_ms,
        newest_seq: seq,
        newest_bundle_version: 1,
        bundle_published_at_ms: 0,
        global_seq_reached: None,
    }
}

const HELD: HeldVersions = HeldVersions {
    list_seq: 5,
    list_needs_snapshot: false,
    bundle_version: 1,
};

#[test]
fn no_heartbeat_means_restricted() {
    let c = clock(EnforcementPointKind::StreamingBoundary);
    assert_eq!(c.monitor.level(HELD, 0), FreshnessLevel::Restricted);
    assert!(!c.monitor.permits(HELD, ActionClass::HighImpact, 0));
    assert!(c.monitor.permits(HELD, ActionClass::ModelRoute, 0));
}

#[test]
fn gateway_ladder_thresholds_are_exact() {
    let mut c = clock(EnforcementPointKind::StreamingBoundary);
    let t0 = 1_000_000;
    let hb = c.hb.sign(beat(5, t0)).unwrap();
    assert_eq!(
        c.monitor.observe(&hb, HELD, t0).unwrap(),
        HeartbeatVerdict::Accepted
    );
    let at = |age: u64| c.monitor.level(HELD, t0 + age);
    assert_eq!(at(0), FreshnessLevel::Fresh);
    assert_eq!(at(2_499), FreshnessLevel::Fresh);
    assert_eq!(at(2_500), FreshnessLevel::Warning);
    assert_eq!(at(4_999), FreshnessLevel::Warning);
    assert_eq!(at(5_000), FreshnessLevel::Restricted);
    assert_eq!(at(29_999), FreshnessLevel::Restricted);
    assert_eq!(at(30_000), FreshnessLevel::Paged);
    assert_eq!(at(899_999), FreshnessLevel::Paged);
    assert_eq!(at(900_000), FreshnessLevel::Contained);
}

#[test]
fn pulling_sidecar_and_cooperative_budgets() {
    let t0 = 1_000_000;
    let mut s = clock(EnforcementPointKind::PullingSidecar);
    let hb = s.hb.sign(beat(5, t0)).unwrap();
    s.monitor.observe(&hb, HELD, t0).unwrap();
    assert_eq!(s.monitor.level(HELD, t0 + 29_999), FreshnessLevel::Fresh);
    assert_eq!(s.monitor.level(HELD, t0 + 30_000), FreshnessLevel::Warning);
    assert_eq!(s.monitor.level(HELD, t0 + 59_999), FreshnessLevel::Warning);
    assert_eq!(
        s.monitor.level(HELD, t0 + 60_000),
        FreshnessLevel::Restricted
    );

    let mut h = clock(EnforcementPointKind::Cooperative);
    let hb = h.hb.sign(beat(5, t0)).unwrap();
    h.monitor.observe(&hb, HELD, t0).unwrap();
    assert_eq!(h.monitor.level(HELD, t0 + 449_999), FreshnessLevel::Fresh);
    assert_eq!(h.monitor.level(HELD, t0 + 450_000), FreshnessLevel::Warning);
    assert!(!h.monitor.level(HELD, t0 + 899_999).deny_instead_of_ask());
    let limit = h.monitor.level(HELD, t0 + 900_000);
    assert_eq!(limit, FreshnessLevel::Restricted);
    assert!(limit.deny_instead_of_ask());
    assert_eq!(
        h.monitor.level(HELD, t0 + 10 * 3_600_000),
        FreshnessLevel::Restricted
    );
}

#[test]
fn permits_table() {
    use ActionClass::{
        AdditiveInternalWrite, HighImpact, ModelRoute, NewDelegation, ReadOnlyTool, Write,
    };
    let all = [
        ModelRoute,
        ReadOnlyTool,
        AdditiveInternalWrite,
        Write,
        HighImpact,
        NewDelegation,
    ];
    for level in [FreshnessLevel::Fresh, FreshnessLevel::Warning] {
        assert!(all.iter().all(|c| permits(level, *c)));
    }
    for level in [FreshnessLevel::Restricted, FreshnessLevel::Paged] {
        let allowed: Vec<_> = all
            .iter()
            .filter(|c| permits(level, **c))
            .copied()
            .collect();
        assert_eq!(
            allowed,
            vec![ModelRoute, ReadOnlyTool, AdditiveInternalWrite]
        );
    }
    let allowed: Vec<_> = all
        .iter()
        .filter(|c| permits(FreshnessLevel::Contained, **c))
        .copied()
        .collect();
    assert_eq!(allowed, vec![ModelRoute, ReadOnlyTool]);
}

#[test]
fn clock_skew_beyond_500ms_marks_stale() {
    let mut c = clock(EnforcementPointKind::StreamingBoundary);
    let t0 = 1_000_000;
    c.monitor
        .observe(&c.hb.sign(beat(5, t0)).unwrap(), HELD, t0)
        .unwrap();
    assert_eq!(c.monitor.level(HELD, t0 + 1_000), FreshnessLevel::Fresh);
    let ok = c.hb.sign(beat(5, t0 + 1_000)).unwrap();
    assert_eq!(
        c.monitor.observe(&ok, HELD, t0 + 1_500).unwrap(),
        HeartbeatVerdict::Accepted,
        "500 ms is tolerated"
    );
    let skewed = c.hb.sign(beat(5, t0 + 2_000)).unwrap();
    assert_eq!(
        c.monitor.observe(&skewed, HELD, t0 + 2_501).unwrap(),
        HeartbeatVerdict::ClockSkew
    );
    assert_eq!(
        c.monitor.level(HELD, t0 + 2_501),
        FreshnessLevel::Restricted
    );
    let good = c.hb.sign(beat(5, t0 + 3_000)).unwrap();
    assert_eq!(
        c.monitor.observe(&good, HELD, t0 + 3_000).unwrap(),
        HeartbeatVerdict::Accepted
    );
    assert_eq!(c.monitor.level(HELD, t0 + 3_000), FreshnessLevel::Fresh);
}

#[test]
fn heartbeat_naming_an_older_list_marks_stale_and_replays_are_ignored() {
    let mut c = clock(EnforcementPointKind::StreamingBoundary);
    let t0 = 1_000_000;
    c.monitor
        .observe(&c.hb.sign(beat(5, t0)).unwrap(), HELD, t0)
        .unwrap();
    let older = c.hb.sign(beat(4, t0 + 100)).unwrap();
    assert_eq!(
        c.monitor.observe(&older, HELD, t0 + 100).unwrap(),
        HeartbeatVerdict::OlderList
    );
    assert_eq!(c.monitor.level(HELD, t0 + 100), FreshnessLevel::Restricted);
    let replay = c.hb.sign(beat(5, t0)).unwrap();
    assert_eq!(
        c.monitor.observe(&replay, HELD, t0 + 200).unwrap(),
        HeartbeatVerdict::Replayed
    );
}

#[test]
fn list_lagging_the_heartbeat_ages_and_gaps_restrict() {
    let mut c = clock(EnforcementPointKind::StreamingBoundary);
    let t0 = 1_000_000;
    c.monitor
        .observe(&c.hb.sign(beat(5, t0)).unwrap(), HELD, t0)
        .unwrap();
    // Heartbeats keep arriving naming #6, but we never receive entry 6.
    for i in 1..=6 {
        c.monitor
            .observe(
                &c.hb.sign(beat(6, t0 + i * 1_000)).unwrap(),
                HELD,
                t0 + i * 1_000,
            )
            .unwrap();
    }
    assert_eq!(c.monitor.evidence_age_ms(HELD, t0 + 6_000), 6_000);
    assert_eq!(
        c.monitor.level(HELD, t0 + 6_000),
        FreshnessLevel::Restricted
    );
    let caught_up = HeldVersions {
        list_seq: 6,
        ..HELD
    };
    assert_eq!(
        c.monitor.level(caught_up, t0 + 6_000),
        FreshnessLevel::Fresh
    );
    let gap = HeldVersions {
        list_needs_snapshot: true,
        ..caught_up
    };
    assert_eq!(c.monitor.level(gap, t0 + 6_000), FreshnessLevel::Restricted);
}

#[test]
fn older_bundle_is_stale_only_after_rollout_window() {
    let mut c = clock(EnforcementPointKind::StreamingBoundary);
    let published = 1_000_000;
    let mut hb = beat(5, published + 899_999);
    hb.newest_bundle_version = 2;
    hb.bundle_published_at_ms = published;
    c.monitor
        .observe(&c.hb.sign(hb.clone()).unwrap(), HELD, published + 899_999)
        .unwrap();
    assert_eq!(
        c.monitor.level(HELD, published + 899_999),
        FreshnessLevel::Fresh
    );
    hb.time_ms = published + 900_000;
    c.monitor
        .observe(&c.hb.sign(hb).unwrap(), HELD, published + 900_000)
        .unwrap();
    assert_eq!(
        c.monitor.level(HELD, published + 900_000),
        FreshnessLevel::Restricted
    );
    let updated = HeldVersions {
        bundle_version: 2,
        ..HELD
    };
    assert_eq!(
        c.monitor.level(updated, published + 900_000),
        FreshnessLevel::Fresh
    );
}

#[test]
fn forged_heartbeat_refused() {
    let mut c = clock(EnforcementPointKind::StreamingBoundary);
    let rogue = HeartbeatSigner::new(Ed25519Signer::generate().unwrap());
    let hb = rogue.sign(beat(5, 1_000)).unwrap();
    assert_eq!(
        c.monitor.observe(&hb, HELD, 1_000),
        Err(RevocationError::BadSignature)
    );
    let mut tampered = c.hb.sign(beat(5, 1_000)).unwrap();
    tampered.heartbeat.newest_seq = 99;
    assert_eq!(
        c.monitor.observe(&tampered, HELD, 1_000),
        Err(RevocationError::BadSignature)
    );
    assert_eq!(c.monitor.level(HELD, 1_000), FreshnessLevel::Restricted);
}
