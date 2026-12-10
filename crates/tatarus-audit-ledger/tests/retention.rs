//! Retention periods and legal holds (`OBS-107`, `OBS-108`, `OBS-110`, `OBS-111`, `RMP-075`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod common;

use std::collections::BTreeSet;
use std::time::Duration;

use common::{AuditTestWorld, T0, spiffe};
use proptest::prelude::*;
use tatarus_audit_ledger::{
    DeletionWarrant, Disposition, HoldAction, HoldError, HoldHead, HoldId, HoldOrder, HoldScope,
    LEGAL_HOLD_PAYLOAD_TYPE, LEGAL_HOLD_SCHEMA, LegalHoldPayload, LegalHolds, MAX_ACTIVE_HOLDS,
    MAX_HOLD_ID_LEN, MAX_HOLD_NAMES, MAX_HOLD_STATEMENT_PAYLOAD_BYTES, MAX_MATTER_LEN,
    MAX_RETENTION, MIN_EVIDENCE_RETENTION, PeriodError, RecordClass, RetentionPeriods,
    StoredRecord,
};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::{KeyCustody, SpiffeId, Subject, Txn, UnixMillis};
use tatarus_crypto::dsse::{self, Envelope};
use tatarus_crypto::{
    DerivationMaster, KeyManager, KeyManagerError, PublicKey, RootKeyClass, RootSigner, Secret,
    sha256,
};

const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const MILLI: Duration = Duration::from_millis(1);

fn days(n: u32) -> Duration {
    DAY.saturating_mul(n)
}

fn user(n: u64) -> Subject {
    Subject::parse(&format!("usr_{n:016x}")).unwrap()
}

fn tree(n: u8) -> Txn {
    Txn::from_random([n; 16])
}

fn id(raw: &str) -> HoldId {
    HoldId::parse(raw).unwrap()
}

fn order(raw_id: &str, subjects: &[Subject], trees: &[Txn]) -> HoldOrder {
    HoldOrder {
        id: id(raw_id),
        matter: format!("matter {raw_id}"),
        scope: HoldScope::new(subjects.iter().cloned(), trees.iter().cloned()).unwrap(),
    }
}

fn counsel() -> Subject {
    user(0xc0)
}

fn receipt<'a>(sub: &'a Subject, txn: &'a Txn) -> StoredRecord<'a> {
    StoredRecord {
        class: RecordClass::Receipt,
        stored_at: T0,
        sub: Some(sub),
        txn: Some(txn),
    }
}

fn payload_of(statement: &Envelope) -> LegalHoldPayload {
    parse_as(
        &statement.payload,
        &Limits::new(statement.payload.len(), 8, 2_048),
    )
    .unwrap()
}

fn head_of(statement: &Envelope) -> HoldHead {
    HoldHead {
        seq: payload_of(statement).seq,
        digest: sha256(&statement.payload),
    }
}

fn is_expired(disposition: &Disposition<'_>) -> bool {
    matches!(disposition, Disposition::Expired(_))
}

fn warrant(disposition: Disposition<'_>) -> DeletionWarrant {
    let Disposition::Expired(warrant) = disposition else {
        panic!("the record is not expired: {disposition:?}");
    };
    warrant
}

// ---------------------------------------------------------------------------
// OBS-110, RMP-075: a hold keeps what it names
// ---------------------------------------------------------------------------

/// The verification of `OBS-110`, step for step.
#[test]
fn a_hold_keeps_the_subject_and_the_tree_it_names_and_lifting_releases_them() {
    let world = AuditTestWorld::new();
    let periods = RetentionPeriods::DEFAULT;
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (held_subject, held_tree) = (user(1), tree(1));
    let (other_subject, other_tree) = (user(2), tree(2));

    holds
        .place(
            order(
                "case-2026-17",
                std::slice::from_ref(&held_subject),
                std::slice::from_ref(&held_tree),
            ),
            &counsel(),
            &world.km,
            T0,
        )
        .unwrap();

    // Move the clock past the retention period.
    let after = T0.plus(days(400)).plus(MILLI);
    let by_subject = receipt(&held_subject, &other_tree);
    let by_tree = receipt(&other_subject, &held_tree);
    let unnamed = receipt(&other_subject, &other_tree);

    let hold_id = id("case-2026-17");
    assert_eq!(
        holds.disposition(&periods, &by_subject, after),
        Disposition::Held { hold: &hold_id }
    );
    assert_eq!(
        holds.disposition(&periods, &by_tree, after),
        Disposition::Held { hold: &hold_id }
    );
    // Records of the same age for other subjects and trees are deleted.
    assert!(is_expired(&holds.disposition(&periods, &unnamed, after)));

    // A held record is kept however old it gets, and whatever kind it is.
    let much_later = T0.plus(days(4_000));
    for class in [
        RecordClass::Receipt,
        RecordClass::Approval,
        RecordClass::ApprovalAssertion,
        RecordClass::RequestLog,
    ] {
        let record = StoredRecord {
            class,
            ..by_subject
        };
        assert_eq!(
            holds.disposition(&periods, &record, much_later),
            Disposition::Held { hold: &hold_id },
            "{class:?}"
        );
    }

    // Lift the hold: the held records are deleted at the next retention run.
    holds.lift(&hold_id, &counsel(), &world.km, after).unwrap();
    assert!(holds.is_empty());
    assert!(is_expired(&holds.disposition(&periods, &by_subject, after)));
    assert!(is_expired(&holds.disposition(&periods, &by_tree, after)));
}

/// Two holds that name the same subject: lifting one leaves the other in
/// force.
#[test]
fn a_record_named_by_two_holds_stays_held_until_both_are_lifted() {
    let world = AuditTestWorld::new();
    let periods = RetentionPeriods::DEFAULT;
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (subject, own_tree, other_tree) = (user(1), tree(1), tree(2));
    let after = T0.plus(days(401));

    for (name, trees) in [("b-second", vec![]), ("a-first", vec![own_tree.clone()])] {
        holds
            .place(
                order(name, std::slice::from_ref(&subject), &trees),
                &counsel(),
                &world.km,
                T0,
            )
            .unwrap();
    }
    assert_eq!(holds.len(), 2);
    let record = receipt(&subject, &other_tree);

    // The hold reported is the first by identifier.
    assert_eq!(
        holds.disposition(&periods, &record, after),
        Disposition::Held {
            hold: &id("a-first")
        }
    );
    assert_eq!(holds.holding(None, Some(&own_tree)), Some(&id("a-first")));
    assert_eq!(holds.holding(Some(&user(9)), Some(&other_tree)), None);
    assert_eq!(holds.holding(None, None), None);

    holds
        .lift(&id("a-first"), &counsel(), &world.km, after)
        .unwrap();
    assert_eq!(
        holds.disposition(&periods, &record, after),
        Disposition::Held {
            hold: &id("b-second")
        }
    );
    // The tree only the lifted hold named is released.
    assert_eq!(holds.holding(None, Some(&own_tree)), None);

    holds
        .lift(&id("b-second"), &counsel(), &world.km, after)
        .unwrap();
    assert!(is_expired(&holds.disposition(&periods, &record, after)));
    assert_eq!(holds.active().count(), 0);
}

/// A decision to delete was made, then a hold was placed. The warrant no
/// longer stands, and asking again gives the hold.
/// When several holds name a record the answer names the first by
/// identifier, whether each reaches the record by its subject or its tree.
#[test]
fn the_hold_named_is_the_first_by_identifier() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (subject, txn) = (user(1), tree(1));
    for (name, subjects, trees) in [
        ("b", vec![subject.clone()], vec![]),
        ("c", vec![], vec![txn.clone()]),
        ("a", vec![], vec![txn.clone()]),
        ("d", vec![subject.clone()], vec![]),
    ] {
        holds
            .place(order(name, &subjects, &trees), &counsel(), &world.km, T0)
            .unwrap();
    }
    let record = receipt(&subject, &txn);
    let late = T0.plus(days(5_000));

    for first in ["a", "b", "c", "d"] {
        assert_eq!(
            holds.disposition(&RetentionPeriods::DEFAULT, &record, late),
            Disposition::Held { hold: &id(first) }
        );
        assert_eq!(holds.holding(Some(&subject), Some(&txn)), Some(&id(first)));
        holds.lift(&id(first), &counsel(), &world.km, T0).unwrap();
    }
    assert!(is_expired(&holds.disposition(
        &RetentionPeriods::DEFAULT,
        &record,
        late
    )));
}

#[test]
fn a_hold_placed_after_a_deletion_was_decided_stops_it() {
    let world = AuditTestWorld::new();
    let periods = RetentionPeriods::DEFAULT;
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (subject, txn) = (user(1), tree(1));
    let record = receipt(&subject, &txn);
    let after = T0.plus(days(401));

    let decided = warrant(holds.disposition(&periods, &record, after));
    assert_eq!(decided.decided_at(), after);
    assert_eq!(decided.holds_head(), None);
    assert!(holds.still_permits(&decided));

    let placed = holds
        .place(
            order("late", std::slice::from_ref(&subject), &[]),
            &counsel(),
            &world.km,
            after,
        )
        .unwrap();
    assert!(!holds.still_permits(&decided), "the hold came in between");
    assert_eq!(
        holds.disposition(&periods, &record, after),
        Disposition::Held { hold: &id("late") }
    );

    // A warrant for another record, issued under the hold, names its head.
    let other = (user(2), tree(2));
    let under_hold = warrant(holds.disposition(&periods, &receipt(&other.0, &other.1), after));
    assert_eq!(under_hold.holds_head(), Some(&head_of(&placed)));
    assert!(holds.still_permits(&under_hold));
    // Any change to the holds, a lift included, sends the store back to ask.
    holds
        .lift(&id("late"), &counsel(), &world.km, after)
        .unwrap();
    assert!(!holds.still_permits(&under_hold));
    assert!(!holds.still_permits(&decided));
}

// ---------------------------------------------------------------------------
// OBS-107, OBS-108: the periods
// ---------------------------------------------------------------------------

#[test]
fn a_record_is_kept_through_the_last_instant_of_its_period_and_not_after() {
    let world = AuditTestWorld::new();
    let holds = LegalHolds::new(world.ledger_id.clone());
    let periods = RetentionPeriods::default();
    let (subject, txn) = (user(1), tree(1));

    for (class, kept_days) in [
        (RecordClass::Receipt, 400),
        (RecordClass::Approval, 400),
        (RecordClass::ApprovalAssertion, 400),
        (RecordClass::RequestLog, 30),
    ] {
        assert_eq!(periods.period(class), days(kept_days), "{class:?}");
        let record = StoredRecord {
            class,
            ..receipt(&subject, &txn)
        };
        let last = T0.plus(days(kept_days));
        for still_kept in [T0, T0.plus(DAY), last] {
            assert_eq!(
                holds.disposition(&periods, &record, still_kept),
                Disposition::Retained { until: last },
                "{class:?} at {still_kept:?}"
            );
        }
        assert!(
            is_expired(&holds.disposition(&periods, &record, last.plus(MILLI))),
            "{class:?}"
        );
    }
}

/// A clock that stepped back, or a record stamped ahead of it, makes a
/// record look younger. It is kept.
#[test]
fn a_record_stored_after_the_run_time_is_kept() {
    let world = AuditTestWorld::new();
    let holds = LegalHolds::new(world.ledger_id.clone());
    let (subject, txn) = (user(1), tree(1));
    let record = StoredRecord {
        stored_at: T0.plus(days(1_000)),
        ..receipt(&subject, &txn)
    };

    assert_eq!(
        holds.disposition(&RetentionPeriods::DEFAULT, &record, T0),
        Disposition::Retained {
            until: T0.plus(days(1_400))
        }
    );
    assert_eq!(
        holds.disposition(&RetentionPeriods::DEFAULT, &record, UnixMillis(0)),
        Disposition::Retained {
            until: T0.plus(days(1_400))
        }
    );
}

/// A record with neither a subject nor a tree cannot be named by a hold. It
/// lives and dies by its age.
#[test]
fn a_record_with_no_subject_and_no_tree_is_decided_by_age_alone() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    holds
        .place(
            order("all", &[user(1)], &[tree(1)]),
            &counsel(),
            &world.km,
            T0,
        )
        .unwrap();
    let log_line = StoredRecord {
        class: RecordClass::RequestLog,
        stored_at: T0,
        sub: None,
        txn: None,
    };

    assert_eq!(
        holds.disposition(&RetentionPeriods::DEFAULT, &log_line, T0.plus(days(30))),
        Disposition::Retained {
            until: T0.plus(days(30))
        }
    );
    assert!(is_expired(&holds.disposition(
        &RetentionPeriods::DEFAULT,
        &log_line,
        T0.plus(days(30)).plus(MILLI)
    )));
}

#[test]
fn evidence_cannot_be_set_to_expire_before_six_months() {
    assert_eq!(
        RetentionPeriods::new(days(400), days(400)),
        Ok(RetentionPeriods::DEFAULT)
    );
    let shortest = RetentionPeriods::new(MIN_EVIDENCE_RETENTION, MIN_EVIDENCE_RETENTION).unwrap();
    assert_eq!(shortest.period(RecordClass::Receipt), days(183));
    assert_eq!(shortest.period(RecordClass::ApprovalAssertion), days(183));
    // Request logs are not a setting.
    assert_eq!(shortest.period(RecordClass::RequestLog), days(30));
    let longest = RetentionPeriods::new(MAX_RETENTION, days(500)).unwrap();
    assert_eq!(longest.period(RecordClass::Receipt), MAX_RETENTION);
    assert_eq!(longest.period(RecordClass::Approval), days(500));

    let below = MIN_EVIDENCE_RETENTION - MILLI;
    let above = MAX_RETENTION + MILLI;
    assert_eq!(
        RetentionPeriods::new(below, days(400)),
        Err(PeriodError::TooShort(RecordClass::Receipt))
    );
    assert_eq!(
        RetentionPeriods::new(days(400), below),
        Err(PeriodError::TooShort(RecordClass::Approval))
    );
    assert_eq!(
        RetentionPeriods::new(Duration::ZERO, Duration::ZERO),
        Err(PeriodError::TooShort(RecordClass::Receipt))
    );
    assert_eq!(
        RetentionPeriods::new(above, days(400)),
        Err(PeriodError::TooLong(RecordClass::Receipt))
    );
    assert_eq!(
        RetentionPeriods::new(days(400), above),
        Err(PeriodError::TooLong(RecordClass::Approval))
    );
}

// ---------------------------------------------------------------------------
// OBS-111: placing and lifting are receipted
// ---------------------------------------------------------------------------

#[test]
fn placing_and_lifting_each_leave_a_statement_signed_by_the_ledger() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (subjects, trees) = (vec![user(2), user(1)], vec![tree(9)]);
    assert_eq!(holds.head(), None);

    let placed = holds
        .place(
            order("case-1", &subjects, &trees),
            &counsel(),
            &world.km,
            T0,
        )
        .unwrap();
    let after_placing = holds.head().cloned().unwrap();
    let lifted = holds
        .lift(&id("case-1"), &user(0xd0), &world.km, T0.plus(DAY))
        .unwrap();

    let ledger_key = world
        .km
        .root_public_key(RootKeyClass::LedgerCheckpoint)
        .unwrap();
    for statement in [&placed, &lifted] {
        assert_eq!(statement.payload_type, LEGAL_HOLD_PAYLOAD_TYPE);
        let verified = dsse::verify(
            statement,
            &|key_id| (*key_id == ledger_key.key_id()).then(|| ledger_key.clone()),
            64 * 1_024,
        )
        .unwrap();
        assert!(verified.is_signed_by(&ledger_key.key_id()));
        // What is signed is the canonical form of what it says.
        assert_eq!(
            canonical_bytes_of(&payload_of(statement)).unwrap(),
            statement.payload
        );
    }

    let first = payload_of(&placed);
    assert_eq!(
        first,
        LegalHoldPayload {
            schema: LEGAL_HOLD_SCHEMA.to_owned(),
            ledger_id: world.ledger_id.clone(),
            ledger_key_id: ledger_key.key_id(),
            seq: 1,
            prev_statement_digest: None,
            action: HoldAction::Place,
            hold_id: id("case-1"),
            matter: "matter case-1".to_owned(),
            subjects: vec![user(1), user(2)],
            trees: vec![tree(9)],
            operator: counsel(),
            at: T0,
        }
    );
    assert_eq!(after_placing, head_of(&placed));

    // The lift names who lifted, when, what was released, and the statement
    // it follows.
    let second = payload_of(&lifted);
    assert_eq!(
        second,
        LegalHoldPayload {
            seq: 2,
            prev_statement_digest: Some(sha256(&placed.payload)),
            action: HoldAction::Lift,
            operator: user(0xd0),
            at: T0.plus(DAY),
            ..first
        }
    );
    assert_eq!(holds.head(), Some(&head_of(&lifted)));
}

/// An order the ledger cannot attest is not carried out, in either
/// direction.
#[test]
fn nothing_changes_when_the_key_manager_cannot_sign() {
    let world = AuditTestWorld::new();
    let periods = RetentionPeriods::DEFAULT;
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (subject, txn) = (user(1), tree(1));
    let after = T0.plus(days(401));

    world.km.set_unavailable(true);
    assert_eq!(
        holds.place(
            order("case-1", std::slice::from_ref(&subject), &[]),
            &counsel(),
            &world.km,
            T0
        ),
        Err(HoldError::KeyManager(KeyManagerError::Unavailable))
    );
    assert!(holds.is_empty());
    assert_eq!(holds.head(), None);

    world.km.set_unavailable(false);
    let placed = holds
        .place(
            order("case-1", std::slice::from_ref(&subject), &[]),
            &counsel(),
            &world.km,
            T0,
        )
        .unwrap();
    let before = holds.clone();

    // The hold cannot be lifted without its receipt.
    world.km.set_unavailable(true);
    assert_eq!(
        holds.lift(&id("case-1"), &counsel(), &world.km, after),
        Err(HoldError::KeyManager(KeyManagerError::Unavailable))
    );
    assert_eq!(holds, before);
    assert_eq!(holds.head(), Some(&head_of(&placed)));
    assert_eq!(
        holds.disposition(&periods, &receipt(&subject, &txn), after),
        Disposition::Held {
            hold: &id("case-1")
        }
    );

    // A caller that is not the ledger cannot sign with the ledger's key.
    world.km.set_unavailable(false);
    let mut impostor = LegalHolds::new(spiffe("not-the-ledger"));
    assert_eq!(
        impostor.place(order("x", &[subject], &[]), &counsel(), &world.km, T0),
        Err(HoldError::KeyManager(KeyManagerError::AccessDenied))
    );
    assert!(impostor.is_empty());
}

// ---------------------------------------------------------------------------
// Orders that are refused
// ---------------------------------------------------------------------------

/// A Key Manager that hands out the ledger's public key and then does not
/// sign: the failure arrives between the two calls.
struct FailsToSign<'a> {
    inner: &'a dyn KeyManager,
    error: KeyManagerError,
}

impl KeyManager for FailsToSign<'_> {
    fn custody(&self) -> KeyCustody {
        self.inner.custody()
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        self.inner.root_public_key(class)
    }

    fn sign_with_root(
        &self,
        _class: RootKeyClass,
        _caller: &SpiffeId,
        _message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        Err(self.error)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        self.inner.derive(master, caller, info)
    }
}

/// The Key Manager can answer for the public key and still fail the
/// signature. The caller learns which way it failed, and nothing changes.
#[test]
fn a_signature_the_key_manager_fails_or_refuses_changes_nothing() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let (subject, txn) = (user(1), tree(1));
    holds
        .place(
            order("case-1", std::slice::from_ref(&subject), &[]),
            &counsel(),
            &world.km,
            T0,
        )
        .unwrap();
    let before = holds.clone();

    for error in [
        KeyManagerError::Unavailable,
        KeyManagerError::AccessDenied,
        KeyManagerError::Failed,
    ] {
        let failing = FailsToSign {
            inner: &world.km,
            error,
        };
        assert_eq!(
            holds.place(order("case-2", &[user(2)], &[]), &counsel(), &failing, T0),
            Err(HoldError::KeyManager(error))
        );
        assert_eq!(
            holds.lift(&id("case-1"), &counsel(), &failing, T0),
            Err(HoldError::KeyManager(error))
        );
        assert_eq!(holds, before, "{error:?}");
    }
    let record = receipt(&subject, &txn);
    assert_eq!(
        holds.disposition(&RetentionPeriods::DEFAULT, &record, T0.plus(days(5_000))),
        Disposition::Held {
            hold: &id("case-1")
        }
    );
}

#[test]
fn a_malformed_order_is_refused_and_leaves_no_statement() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());

    for bad in [
        "",
        " ",
        "case 1",
        "case/1",
        "case\n1",
        "cas\u{e9}",
        &"a".repeat(MAX_HOLD_ID_LEN + 1),
    ] {
        assert_eq!(HoldId::parse(bad), Err(HoldError::InvalidId), "{bad:?}");
    }
    let longest = "a".repeat(MAX_HOLD_ID_LEN);
    assert_eq!(HoldId::parse(&longest).unwrap().as_str(), longest);
    assert_eq!(id("Case_2026.17-b").to_string(), "Case_2026.17-b");
    assert!(serde_json::from_str::<HoldId>(r#""case 1""#).is_err());
    assert_eq!(
        serde_json::from_str::<HoldId>(r#""case-1""#).unwrap(),
        id("case-1")
    );

    assert_eq!(HoldScope::new([], []), Err(HoldError::EmptyScope));
    let too_many = (0..=MAX_HOLD_NAMES as u64).map(user);
    assert_eq!(HoldScope::new(too_many, []), Err(HoldError::TooManyNames));
    let split = HoldScope::new((0..200).map(user), (0..57).map(tree));
    assert_eq!(split, Err(HoldError::TooManyNames));
    // A name given twice counts once.
    let twice = HoldScope::new([user(1), user(1)], [tree(1), tree(1)]).unwrap();
    assert_eq!(twice.subjects().len(), 1);
    assert_eq!(twice.trees().len(), 1);

    for matter in [
        String::new(),
        "   ".to_owned(),
        "line one\nline two".to_owned(),
        "bell\u{7}".to_owned(),
        "tab\there".to_owned(),
        "delete\u{7f}".to_owned(),
        // A direction override and a zero-width space are not control
        // characters, and a reader of the receipt cannot see either.
        "case 12 \u{202e}detfil".to_owned(),
        "case\u{200b}12".to_owned(),
        "M\u{fc}ller".to_owned(),
        "a".repeat(MAX_MATTER_LEN + 1),
    ] {
        let bad = HoldOrder {
            matter: matter.clone(),
            ..order("case-1", &[user(1)], &[])
        };
        assert_eq!(
            holds.place(bad, &counsel(), &world.km, T0),
            Err(HoldError::InvalidMatter),
            "{matter:?}"
        );
    }
    assert!(holds.is_empty());
    assert_eq!(holds.head(), None);

    // The longest matter and the fullest scope of plain user handles sign.
    // Punctuation and inner spaces are part of a case reference.
    let reference = "Az. 12 O 345/26 (Mueller) ~!";
    let full = HoldOrder {
        id: id("full"),
        matter: format!(
            "{reference}{}",
            "m".repeat(MAX_MATTER_LEN - reference.len())
        ),
        scope: HoldScope::new((0..MAX_HOLD_NAMES as u64).map(user), []).unwrap(),
    };
    holds.place(full, &counsel(), &world.km, T0).unwrap();
    assert_eq!(holds.len(), 1);

    assert_eq!(
        holds.place(order("full", &[user(1)], &[]), &counsel(), &world.km, T0),
        Err(HoldError::AlreadyPlaced(id("full")))
    );
    assert_eq!(
        holds.lift(&id("never"), &counsel(), &world.km, T0),
        Err(HoldError::NotPlaced(id("never")))
    );
    assert_eq!(holds.head().unwrap().seq, 1, "refusals left no statement");
}

/// A hold whose statement would not fit an audit envelope is refused whole.
#[test]
fn a_hold_too_large_to_attest_is_refused() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let long_service = |n: usize| {
        let path = format!("{}/{n}", "segment".repeat(40));
        Subject::Service(
            SpiffeId::parse(&format!("spiffe://prod.tatarus.internal/{path}")).unwrap(),
        )
    };
    let huge = HoldOrder {
        id: id("huge"),
        matter: "matter".to_owned(),
        scope: HoldScope::new((0..MAX_HOLD_NAMES).map(long_service), []).unwrap(),
    };

    assert_eq!(
        holds.place(huge, &counsel(), &world.km, T0),
        Err(HoldError::StatementTooLarge)
    );
    assert!(holds.is_empty());
    assert_eq!(holds.head(), None);
}

/// The bound on a statement is exact: a payload of
/// `MAX_HOLD_STATEMENT_PAYLOAD_BYTES` signs and one byte more does not.
#[test]
fn a_statement_exactly_at_the_size_bound_signs() {
    let world = AuditTestWorld::new();
    let service = |n: usize, pad: usize| {
        let path = format!("{}/{n}", "s".repeat(pad));
        Subject::Service(
            SpiffeId::parse(&format!("spiffe://prod.tatarus.internal/{path}")).unwrap(),
        )
    };
    // `count` names of about 300 bytes, one more whose length is `pad`, and
    // a matter of `matter` bytes.
    let attempt = |count: usize, pad: usize, matter: usize| {
        let names = (0..count)
            .map(|n| service(n, 280))
            .chain([service(count, pad)]);
        let big = HoldOrder {
            id: id("big"),
            matter: "m".repeat(matter),
            scope: HoldScope::new(names, []).unwrap(),
        };
        LegalHolds::new(world.ledger_id.clone()).place(big, &counsel(), &world.km, T0)
    };
    let size = |count: usize, pad: usize, matter: usize| {
        attempt(count, pad, matter).unwrap().payload.len()
    };

    // Add names until fewer than 1,000 bytes are left, then spend what is
    // left on the last name and the matter. Each grows the payload by one
    // byte per byte.
    let limit = MAX_HOLD_STATEMENT_PAYLOAD_BYTES;
    let mut count = 100;
    while size(count + 1, 1, 1) + 1_000 <= limit {
        count += 1;
    }
    let left = limit - size(count, 1, 1);
    assert!((200..=1_400).contains(&left), "{left}");
    let pad = 1 + left - 100;

    assert_eq!(size(count, pad, 101), limit);
    assert_eq!(
        attempt(count, pad, 102).unwrap_err(),
        HoldError::StatementTooLarge
    );
}

#[test]
fn the_number_of_holds_in_force_is_bounded() {
    let world = AuditTestWorld::new();
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let mut statements = Vec::new();
    for n in 0..MAX_ACTIVE_HOLDS {
        statements.push(
            holds
                .place(
                    order(&format!("h{n}"), &[user(n as u64)], &[]),
                    &counsel(),
                    &world.km,
                    T0,
                )
                .unwrap(),
        );
    }
    assert_eq!(holds.len(), MAX_ACTIVE_HOLDS);
    let head = holds.head().cloned();

    // The same bound holds for statements read back. A signer that went
    // past it, by whatever path, does not get a larger table on replay: the
    // full table replays, and one more placing is refused where it stands.
    let replayed = LegalHolds::replay(
        world.ledger_id.clone(),
        &statements,
        &world.roots,
        head.as_ref(),
    )
    .unwrap();
    assert_eq!(replayed, holds);
    let one_more = forge(
        &world,
        &LegalHoldPayload {
            seq: MAX_ACTIVE_HOLDS as u64 + 1,
            prev_statement_digest: head.as_ref().map(|head| head.digest),
            hold_id: id("one-more"),
            subjects: vec![user(u64::MAX)],
            ..payload_of(&statements[0])
        },
    );
    let anchor = head_of(&one_more);
    statements.push(one_more);
    assert_eq!(
        refused_at(LegalHolds::replay(
            world.ledger_id.clone(),
            &statements,
            &world.roots,
            Some(&anchor),
        )),
        (
            MAX_ACTIVE_HOLDS as u64 + 1,
            "it places more holds than can be in force"
        )
    );

    assert_eq!(
        holds.place(
            order("one-more", &[user(u64::MAX)], &[]),
            &counsel(),
            &world.km,
            T0
        ),
        Err(HoldError::TooManyHolds)
    );
    assert_eq!(holds.head(), head.as_ref());

    holds.lift(&id("h0"), &counsel(), &world.km, T0).unwrap();
    holds
        .place(
            order("one-more", &[user(u64::MAX)], &[]),
            &counsel(),
            &world.km,
            T0,
        )
        .unwrap();
    assert_eq!(holds.len(), MAX_ACTIVE_HOLDS);
}

// ---------------------------------------------------------------------------
// The statements are the holds: replay
// ---------------------------------------------------------------------------

/// Three statements: place `a`, place `b`, lift `a`.
fn history(world: &AuditTestWorld) -> (LegalHolds, Vec<Envelope>) {
    let mut holds = LegalHolds::new(world.ledger_id.clone());
    let statements = vec![
        holds
            .place(
                order("a", &[user(1)], &[tree(1)]),
                &counsel(),
                &world.km,
                T0,
            )
            .unwrap(),
        holds
            .place(
                order("b", &[user(1), user(2)], &[]),
                &counsel(),
                &world.km,
                T0.plus(DAY),
            )
            .unwrap(),
        holds
            .lift(&id("a"), &counsel(), &world.km, T0.plus(days(2)))
            .unwrap(),
    ];
    (holds, statements)
}

#[test]
fn the_holds_in_force_are_rebuilt_from_the_statements() {
    let world = AuditTestWorld::new();
    let (holds, statements) = history(&world);

    let rebuilt = LegalHolds::replay(
        world.ledger_id.clone(),
        &statements,
        &world.roots,
        holds.head(),
    )
    .unwrap();

    assert_eq!(rebuilt, holds);
    assert_eq!(rebuilt.len(), 1);
    let (hold_id, hold) = rebuilt.active().next().unwrap();
    assert_eq!(hold_id, &id("b"));
    assert_eq!(hold.placed_by, counsel());
    assert_eq!(hold.placed_at, T0.plus(DAY));
    assert_eq!(hold.matter, "matter b");
    assert_eq!(rebuilt.holding(Some(&user(2)), None), Some(&id("b")));
    assert_eq!(rebuilt.holding(None, Some(&tree(1))), None);

    // Every prefix replays to the head it had at the time.
    for end in 0..=statements.len() {
        let prefix = &statements[..end];
        let anchor = prefix.last().map(head_of);
        let at_the_time = LegalHolds::replay(
            world.ledger_id.clone(),
            prefix,
            &world.roots,
            anchor.as_ref(),
        )
        .unwrap();
        assert_eq!(at_the_time.head(), anchor.as_ref());
    }
    let empty = LegalHolds::replay(world.ledger_id.clone(), [], &world.roots, None).unwrap();
    assert_eq!(empty, LegalHolds::new(world.ledger_id.clone()));
}

/// A store that drops the newest statements hands back a chain that still
/// verifies. The anchor is what catches it.
#[test]
fn a_chain_that_does_not_end_at_the_anchor_is_refused() {
    let world = AuditTestWorld::new();
    let (holds, statements) = history(&world);
    let replay = |statements: &[Envelope], anchor: Option<&HoldHead>| {
        LegalHolds::replay(world.ledger_id.clone(), statements, &world.roots, anchor)
    };

    // The newest statement is missing. Here that would bring hold `a` back,
    // and with a placing dropped instead it would lose a hold.
    assert_eq!(
        replay(&statements[..2], holds.head()),
        Err(HoldError::HeadMismatch)
    );
    assert_eq!(replay(&[], holds.head()), Err(HoldError::HeadMismatch));
    // More statements than the caller knew of.
    let earlier = head_of(&statements[1]);
    assert_eq!(
        replay(&statements, Some(&earlier)),
        Err(HoldError::HeadMismatch)
    );
    assert_eq!(replay(&statements, None), Err(HoldError::HeadMismatch));
    // The right position with another digest.
    let wrong_digest = HoldHead {
        seq: 3,
        digest: sha256(b"something else"),
    };
    assert_eq!(
        replay(&statements, Some(&wrong_digest)),
        Err(HoldError::HeadMismatch)
    );
    let wrong_seq = HoldHead {
        seq: 4,
        ..holds.head().cloned().unwrap()
    };
    assert_eq!(
        replay(&statements, Some(&wrong_seq)),
        Err(HoldError::HeadMismatch)
    );
}

fn refused_at(result: Result<LegalHolds, HoldError>) -> (u64, &'static str) {
    match result {
        Err(HoldError::InvalidStatement { seq, reason }) => (seq, reason),
        other => panic!("the chain was not refused at a statement: {other:?}"),
    }
}

#[test]
fn a_chain_with_a_statement_removed_reordered_or_repeated_is_refused() {
    let world = AuditTestWorld::new();
    let (_, statements) = history(&world);
    let [first, second, third] = [&statements[0], &statements[1], &statements[2]];
    let replay = |chain: &[&Envelope]| {
        LegalHolds::replay(
            world.ledger_id.clone(),
            chain.iter().copied(),
            &world.roots,
            None,
        )
    };

    assert_eq!(
        refused_at(replay(&[second, third])),
        (1, "it is not at the next position")
    );
    assert_eq!(
        refused_at(replay(&[first, third])),
        (2, "it is not at the next position")
    );
    assert_eq!(
        refused_at(replay(&[second, first, third])),
        (1, "it is not at the next position")
    );
    assert_eq!(
        refused_at(replay(&[first, first])),
        (2, "it is not at the next position")
    );
    assert_eq!(
        refused_at(replay(&[first, second, third, third])),
        (4, "it is not at the next position")
    );
}

/// Signs `body` as the ledger would, whatever it says.
fn forge(world: &AuditTestWorld, body: &LegalHoldPayload) -> Envelope {
    forge_bytes(world, &canonical_bytes_of(body).unwrap())
}

fn forge_bytes(world: &AuditTestWorld, bytes: &[u8]) -> Envelope {
    let signer =
        RootSigner::new(&world.km, RootKeyClass::LedgerCheckpoint, &world.ledger_id).unwrap();
    dsse::sign(LEGAL_HOLD_PAYLOAD_TYPE, bytes, &[&signer]).unwrap()
}

/// Statements that carry the ledger's signature and still do not belong in
/// the chain. A signature says who wrote a statement, not that it follows.
#[test]
fn a_signed_statement_that_does_not_follow_is_refused() {
    let world = AuditTestWorld::new();
    let (_, statements) = history(&world);
    let genuine_first = payload_of(&statements[0]);
    let genuine_second = payload_of(&statements[1]);
    let genuine_third = payload_of(&statements[2]);

    // Replaces the statement at `position` (from 1) and replays up to it.
    let with = |position: usize, replacement: Envelope| {
        let mut chain: Vec<Envelope> = statements[..position - 1].to_vec();
        chain.push(replacement);
        refused_at(LegalHolds::replay(
            world.ledger_id.clone(),
            &chain,
            &world.roots,
            None,
        ))
    };
    let forged = |position: usize, body: LegalHoldPayload| with(position, forge(&world, &body));

    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                prev_statement_digest: Some(sha256(b"another history")),
                ..genuine_second.clone()
            }
        ),
        (2, "it does not follow the statement before it")
    );
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                prev_statement_digest: None,
                ..genuine_second.clone()
            }
        ),
        (2, "it does not follow the statement before it")
    );
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                prev_statement_digest: Some(sha256(b"before the beginning")),
                ..genuine_first.clone()
            }
        ),
        (1, "it does not follow the statement before it")
    );
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                seq: 3,
                ..genuine_second.clone()
            }
        ),
        (2, "it is not at the next position")
    );
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                ledger_id: spiffe("another-ledger"),
                ..genuine_first.clone()
            }
        ),
        (1, "it was made by another ledger")
    );
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                schema: "tatarusgate/legal-hold/v2".to_owned(),
                ..genuine_first.clone()
            }
        ),
        (1, "its schema is not the legal hold schema")
    );
    // Placing a hold that is in force, and lifting one that is not.
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                hold_id: id("a"),
                ..genuine_second.clone()
            }
        ),
        (2, "it places a hold that is already in force")
    );
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                action: HoldAction::Lift,
                ..genuine_second.clone()
            }
        ),
        (2, "it lifts a hold that is not in force")
    );
    // A lift that describes the hold as narrower than it was placed.
    assert_eq!(
        forged(
            3,
            LegalHoldPayload {
                trees: Vec::new(),
                ..genuine_third.clone()
            }
        ),
        (3, "it describes the hold differently from its placing")
    );
    assert_eq!(
        forged(
            3,
            LegalHoldPayload {
                matter: "another matter".to_owned(),
                ..genuine_third.clone()
            }
        ),
        (3, "it describes the hold differently from its placing")
    );
    // Names out of order, repeated, or absent.
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                subjects: vec![user(2), user(1)],
                ..genuine_second.clone()
            }
        ),
        (2, "its names are not in ascending order, each once")
    );
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                subjects: vec![user(1), user(1)],
                ..genuine_second.clone()
            }
        ),
        (2, "its names are not in ascending order, each once")
    );
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                trees: vec![tree(2), tree(1)],
                ..genuine_first.clone()
            }
        ),
        (1, "its names are not in ascending order, each once")
    );
    assert_eq!(
        forged(
            2,
            LegalHoldPayload {
                subjects: Vec::new(),
                ..genuine_second.clone()
            }
        ),
        (2, "it names nothing or too much")
    );
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                matter: "two\nlines".to_owned(),
                ..genuine_first.clone()
            }
        ),
        (1, "its matter is not well formed")
    );
    // Made at a time when the pinned root was not in force.
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                at: T0.plus(days(101)),
                ..genuine_first.clone()
            }
        ),
        (1, "the ledger root was not in force when it was made")
    );
    assert_eq!(
        forged(
            1,
            LegalHoldPayload {
                at: UnixMillis(T0.0 - 1),
                ..genuine_first.clone()
            }
        ),
        (1, "the ledger root was not in force when it was made")
    );

    // The same statement, signed, but not in canonical form.
    let spaced = String::from_utf8(statements[0].payload.clone())
        .unwrap()
        .replacen(':', ": ", 1);
    assert_eq!(
        with(1, forge_bytes(&world, spaced.as_bytes())),
        (1, "its payload is not in canonical form")
    );
    assert_eq!(
        with(1, forge_bytes(&world, b"not json")),
        (1, "its payload does not parse")
    );
    let mut with_extra: serde_json::Value = serde_json::from_slice(&statements[0].payload).unwrap();
    with_extra["note"] = "unsigned field".into();
    assert_eq!(
        with(1, forge_bytes(&world, with_extra.to_string().as_bytes())),
        (1, "its payload does not parse")
    );
}

#[test]
fn a_statement_the_ledger_did_not_sign_is_refused() {
    let world = AuditTestWorld::new();
    let (holds, statements) = history(&world);
    let replay = |chain: &[Envelope]| {
        refused_at(LegalHolds::replay(
            world.ledger_id.clone(),
            chain,
            &world.roots,
            holds.head(),
        ))
    };
    let unsigned = "its signature does not verify under a pinned ledger root";

    // The payload was changed after signing.
    let mut altered = statements.clone();
    let widened = String::from_utf8(altered[0].payload.clone())
        .unwrap()
        .replace("matter a", "matter z");
    altered[0].payload = widened.into_bytes();
    assert_eq!(replay(&altered), (1, unsigned));

    // The signature bytes were changed.
    let mut resigned = statements.clone();
    resigned[1].signatures[0].sig[0] ^= 1;
    assert_eq!(replay(&resigned), (2, unsigned));

    // Another deployment's ledger made a statement that says all the right
    // things, under a root this deployment does not pin.
    let stranger = AuditTestWorld::new();
    let foreign = forge(&stranger, &payload_of(&statements[0]));
    assert_eq!(replay(&[foreign]), (1, unsigned));

    // A statement the ledger signed as something else is not a hold
    // statement, whatever its payload says.
    let mut retyped = statements.clone();
    retyped[0].payload_type = "application/vnd.tatarusgate.ledger-quarantine.v1+json".to_owned();
    assert_eq!(replay(&retyped), (1, "it is not a legal hold statement"));

    // It names a ledger key other than the one that signed.
    let other_key = stranger
        .km
        .root_public_key(RootKeyClass::LedgerCheckpoint)
        .unwrap()
        .key_id();
    let misnamed = forge(
        &world,
        &LegalHoldPayload {
            ledger_key_id: other_key,
            ..payload_of(&statements[0])
        },
    );
    assert_eq!(
        replay(&[misnamed]),
        (1, "it was not signed by the ledger key it names")
    );
}

// ---------------------------------------------------------------------------
// Property: the index agrees with a plain reading of the holds
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum Step {
    Place {
        name: u8,
        subjects: BTreeSet<u8>,
        trees: BTreeSet<u8>,
    },
    Lift {
        name: u8,
    },
}

fn step() -> impl Strategy<Value = Step> {
    let names = || proptest::collection::btree_set(0_u8..5, 0..3);
    prop_oneof![
        3 => (0_u8..6, names(), names())
            .prop_map(|(name, subjects, trees)| Step::Place { name, subjects, trees }),
        2 => (0_u8..6).prop_map(|name| Step::Lift { name }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    /// After any run of orders, accepted or refused, a record is held
    /// exactly when some hold in force names its subject or its tree, and
    /// the accepted statements replay to the same holds.
    #[test]
    fn holds_match_a_plain_model_and_replay_from_their_statements(
        steps in proptest::collection::vec(step(), 0..24),
    ) {
        let world = AuditTestWorld::new();
        let periods = RetentionPeriods::DEFAULT;
        let mut holds = LegalHolds::new(world.ledger_id.clone());
        let mut model: std::collections::BTreeMap<u8, (BTreeSet<u8>, BTreeSet<u8>)> =
            std::collections::BTreeMap::new();
        let mut statements = Vec::new();

        for (n, step) in steps.into_iter().enumerate() {
            let now = T0.plus(Duration::from_secs(n as u64));
            match step {
                Step::Place { name, subjects, trees } => {
                    let scope = HoldScope::new(
                        subjects.iter().map(|s| user(u64::from(*s))),
                        trees.iter().map(|t| tree(*t)),
                    );
                    let Ok(scope) = scope else {
                        prop_assert!(subjects.is_empty() && trees.is_empty());
                        continue;
                    };
                    let order = HoldOrder {
                        id: id(&format!("hold-{name}")),
                        matter: "matter".to_owned(),
                        scope,
                    };
                    match holds.place(order, &counsel(), &world.km, now) {
                        Ok(statement) => {
                            prop_assert!(model.insert(name, (subjects, trees)).is_none());
                            statements.push(statement);
                        }
                        Err(error) => {
                            prop_assert!(model.contains_key(&name));
                            prop_assert_eq!(
                                error,
                                HoldError::AlreadyPlaced(id(&format!("hold-{name}")))
                            );
                        }
                    }
                }
                Step::Lift { name } => {
                    let hold_id = id(&format!("hold-{name}"));
                    match holds.lift(&hold_id, &counsel(), &world.km, now) {
                        Ok(statement) => {
                            prop_assert!(model.remove(&name).is_some());
                            statements.push(statement);
                        }
                        Err(error) => {
                            prop_assert!(!model.contains_key(&name));
                            prop_assert_eq!(error, HoldError::NotPlaced(hold_id));
                        }
                    }
                }
            }

            prop_assert_eq!(holds.len(), model.len());
            let long_after = T0.plus(days(1_000));
            for s in 0_u8..5 {
                for t in 0_u8..5 {
                    let named = model
                        .values()
                        .any(|(subjects, trees)| subjects.contains(&s) || trees.contains(&t));
                    let (sub, txn) = (user(u64::from(s)), tree(t));
                    let disposition = holds.disposition(&periods, &receipt(&sub, &txn), long_after);
                    prop_assert_eq!(
                        matches!(disposition, Disposition::Held { .. }),
                        named,
                        "subject {} tree {}", s, t
                    );
                    prop_assert_eq!(is_expired(&disposition), !named);
                }
            }
        }

        let rebuilt = LegalHolds::replay(
            world.ledger_id.clone(),
            &statements,
            &world.roots,
            holds.head(),
        );
        prop_assert_eq!(rebuilt, Ok(holds));
    }
}
