//! The quorum reader of dispatch intents: a statement is registered only after the same
//! digest has been verified on a quorum of replicas. One replica that is away, lagging,
//! returning garbage or withholding records neither blocks a quorum-held intent nor supplies
//! one the quorum does not hold. The same record from several replicas is one intent.
//! Conflicting records for one operation are refused.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::time::Duration;

use support::wal::{MINUTE, ReceiptWal, engine, grants, intent, op};
use support::{Phase1World, T0};
use tatarus_core::{SpiffeId, UnixMillis};
use tatarus_token_service::{FeedError, IntentFeed, QuorumIntentFeed, TokenService};
use tatarus_wal::Statement;
use tatarus_wal::wire::{ReadResponse, WireRecord};

fn replica_id(n: u8) -> SpiffeId {
    support::spiffe("tatarus-system", &format!("wal-{n}"))
}

fn replicas() -> Vec<SpiffeId> {
    vec![replica_id(0), replica_id(1), replica_id(2)]
}

fn page(records: Vec<WireRecord>) -> ReadResponse {
    let next_after = records.last().map_or(0, |record| record.position);
    ReadResponse {
        records,
        next_after,
        last_position: next_after,
    }
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

struct World {
    wal: ReceiptWal,
    svc: TokenService,
    feed: QuorumIntentFeed,
}

impl World {
    fn new() -> Self {
        let world = Phase1World::new();
        let wal = ReceiptWal::new(&world);
        let svc = world.new_service();
        let feed = QuorumIntentFeed::new(wal.roots(), grants(), replicas(), 2).unwrap();
        Self { wal, svc, feed }
    }

    fn intent(&self, n: u8, now: UnixMillis, position: u64) -> WireRecord {
        self.wal.wire(
            &engine(),
            &Statement::Intent(intent(&engine(), n, now)),
            position,
        )
    }

    fn apply(&mut self, index: usize, records: Vec<WireRecord>, now: UnixMillis) {
        self.feed
            .apply_page(index, page(records), &mut self.svc, now)
            .unwrap();
    }

    fn holds(&self, n: u8) -> bool {
        let digest = self.wal.attest(intent(&engine(), n, at(60))).digest();
        self.svc.holds_intent(&op(n), digest)
    }
}

#[test]
fn one_replica_alone_does_not_register_an_intent() {
    let mut t = World::new();
    t.apply(0, vec![t.intent(1, at(60), 1)], at(61));
    assert!(!t.holds(1), "one replica is not a quorum");
    assert_eq!(t.svc.store_size().intents, 0);
}

#[test]
fn a_quorum_of_replicas_registers_the_same_digest() {
    let mut t = World::new();
    let record = t.intent(1, at(60), 1);
    t.apply(0, vec![record.clone()], at(61));
    t.apply(1, vec![record], at(61));
    assert!(t.holds(1));
    assert_eq!(t.svc.store_size().intents, 1);
}

#[test]
fn each_replica_down_in_turn_still_registers_from_the_other_two() {
    for down in 0..3 {
        let mut t = World::new();
        let record = t.intent(1, at(60), 1);
        for index in 0..3 {
            if index != down {
                t.apply(index, vec![record.clone()], at(61));
            }
        }
        assert!(t.holds(1), "replica {down} away");
    }
}

#[test]
fn two_replicas_down_register_nothing() {
    let mut t = World::new();
    t.apply(0, vec![t.intent(1, at(60), 1)], at(61));
    assert!(!t.holds(1));
}

#[test]
fn a_lagging_or_withholding_replica_does_not_block_a_quorum() {
    let mut t = World::new();
    let record = t.intent(1, at(60), 1);
    t.apply(0, vec![record.clone()], at(61));
    t.apply(1, vec![record], at(61));
    // Replica 2 has not offered the record: lagging or withholding.
    t.apply(2, Vec::new(), at(61));
    assert!(t.holds(1));
}

#[test]
fn a_malformed_record_on_one_replica_does_not_count_and_does_not_block() {
    let mut t = World::new();
    let good = t.intent(1, at(60), 1);
    let mut tampered = good.clone();
    tampered.envelope.payload[0] ^= 0x01;
    t.apply(0, vec![tampered], at(61));
    assert!(!t.holds(1));
    t.apply(1, vec![good.clone()], at(61));
    t.apply(2, vec![good], at(61));
    assert!(t.holds(1));
}

#[test]
fn the_same_intent_from_every_replica_in_any_order_is_held_once() {
    let mut t = World::new();
    let record = t.intent(1, at(60), 7);
    t.apply(2, vec![record.clone()], at(61));
    t.apply(0, vec![record.clone()], at(61));
    t.apply(1, vec![record], at(61));
    // A later empty page is a reconnect that finds nothing new.
    t.feed
        .apply_page(
            2,
            ReadResponse {
                records: Vec::new(),
                next_after: 7,
                last_position: 7,
            },
            &mut t.svc,
            at(62),
        )
        .unwrap();
    assert!(t.holds(1));
    assert_eq!(t.svc.store_size().intents, 1);
}

#[test]
fn conflicting_records_for_one_operation_are_refused_and_reported() {
    let mut t = World::new();
    let first = t.intent(1, at(60), 1);
    let rival = t.wal.wire(
        &engine(),
        &Statement::Intent(intent(&engine(), 1, at(60).plus(MINUTE))),
        2,
    );
    t.apply(0, vec![first.clone()], at(61));
    t.apply(1, vec![first], at(61));
    assert!(t.holds(1));
    let report = t
        .feed
        .apply_page(2, page(vec![rival]), &mut t.svc, at(62))
        .unwrap();
    assert_eq!(report.conflicts, vec![op(1)]);
    assert!(!t.holds(1), "a contradicted operation is not held");
}

#[test]
fn a_conflict_after_the_first_intent_expires_does_not_become_mintable() {
    let mut t = World::new();
    let first = t.intent(1, at(60), 1);
    t.apply(0, vec![first.clone()], at(61));
    t.apply(1, vec![first], at(61));
    assert!(t.holds(1));
    // The first intent stays on record until one call window past its deadline.
    let after = at(60)
        .plus(MINUTE)
        .plus(tatarus_token_service::MAX_INTENT_CALL_WINDOW)
        .plus(Duration::from_secs(1));
    let rival = t.wal.wire(
        &engine(),
        &Statement::Intent(intent(&engine(), 1, after)),
        2,
    );
    let report = t
        .feed
        .apply_page(
            2,
            page(vec![rival]),
            &mut t.svc,
            after.plus(Duration::from_secs(1)),
        )
        .unwrap();
    assert_eq!(report.conflicts, vec![op(1)]);
    assert!(
        !t.svc
            .holds_intent(&op(1), t.wal.attest(intent(&engine(), 1, after)).digest()),
        "the later record must not become mintable"
    );
    assert_eq!(t.svc.store_size().intents, 0);
}

#[test]
fn a_conflict_is_refused_when_the_intent_store_is_already_full() {
    let mut t = World::new();
    assert_eq!(t.svc.set_intent_capacity(1), 1);
    let first = t.intent(1, at(60), 1);
    t.apply(0, vec![first.clone()], at(61));
    t.apply(1, vec![first], at(61));
    assert!(t.holds(1));
    let rival = t.wal.wire(
        &engine(),
        &Statement::Intent(intent(&engine(), 1, at(60).plus(MINUTE))),
        2,
    );
    let report = t
        .feed
        .apply_page(2, page(vec![rival]), &mut t.svc, at(62))
        .unwrap();
    assert_eq!(report.conflicts, vec![op(1)]);
    assert!(
        !t.holds(1),
        "a full store must not leave the first intent mintable"
    );
}

#[test]
fn a_restarted_reader_registers_again_from_the_replicas_that_still_hold_the_intent() {
    let mut t = World::new();
    let record = t.intent(1, at(60), 1);
    t.apply(0, vec![record.clone()], at(61));
    t.apply(1, vec![record.clone()], at(61));
    assert!(t.holds(1));
    t.feed = QuorumIntentFeed::new(t.wal.roots(), grants(), replicas(), 2).unwrap();
    t.apply(1, vec![record.clone()], at(62));
    t.apply(2, vec![record], at(62));
    assert!(t.holds(1));
}

#[test]
fn a_page_out_of_order_moves_nothing_on_that_replica() {
    let mut t = World::new();
    let record = t.intent(1, at(60), 1);
    t.apply(0, vec![record.clone()], at(61));
    let err = t
        .feed
        .apply_page(
            0,
            ReadResponse {
                records: vec![record],
                next_after: 0,
                last_position: 1,
            },
            &mut t.svc,
            at(61),
        )
        .unwrap_err();
    assert_eq!(err, FeedError::PageOutOfOrder);
    assert_eq!(t.feed.cursor(0), Some(1));
}

#[test]
fn a_single_replica_feed_still_registers_from_that_replica_alone() {
    // The standalone topology: one replica is the quorum. This is the old reader, kept for
    // that topology and for tests that apply one page.
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let mut feed = IntentFeed::new(wal.roots(), grants());
    let record = wal.wire(
        &engine(),
        &Statement::Intent(intent(&engine(), 1, at(60))),
        1,
    );
    struct Once(Option<ReadResponse>);
    impl tatarus_token_service::RecordSource for Once {
        fn read_after(
            &mut self,
            _after: u64,
            _limit: usize,
        ) -> Result<ReadResponse, tatarus_token_service::FeedUnavailable> {
            Ok(self.0.take().unwrap())
        }
    }
    let mut source = Once(Some(page(vec![record])));
    feed.pull(&mut source, &mut svc, at(61)).unwrap();
    assert_eq!(svc.store_size().intents, 1);
}

#[test]
fn duplicate_or_unknown_replica_identities_are_refused() {
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    assert!(QuorumIntentFeed::new(wal.roots(), grants(), replicas(), 2).is_ok());
    assert!(
        QuorumIntentFeed::new(
            wal.roots(),
            grants(),
            vec![replica_id(0), replica_id(0), replica_id(2)],
            2
        )
        .is_err()
    );
    assert!(QuorumIntentFeed::new(wal.roots(), grants(), replicas(), 1).is_err());
}

#[test]
fn reading_one_replica_does_not_prove_quorum_and_the_old_reader_would_accept_it() {
    // What the previous feed did: one replica's verified record was registered at once.
    // That is the property this change refuses for a quorum topology.
    let world = Phase1World::new();
    let wal = ReceiptWal::new(&world);
    let mut svc = world.new_service();
    let mut old = IntentFeed::new(wal.roots(), grants());
    let record = wal.wire(
        &engine(),
        &Statement::Intent(intent(&engine(), 1, at(60))),
        1,
    );
    old.apply_page(page(vec![record.clone()]), &mut svc, at(61))
        .unwrap();
    assert_eq!(svc.store_size().intents, 1);

    let mut fresh = world.new_service();
    let mut quorum = QuorumIntentFeed::new(wal.roots(), grants(), replicas(), 2).unwrap();
    quorum
        .apply_page(0, page(vec![record]), &mut fresh, at(61))
        .unwrap();
    assert_eq!(fresh.store_size().intents, 0);
}
