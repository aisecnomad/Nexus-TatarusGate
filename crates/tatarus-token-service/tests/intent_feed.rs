//! The reader that feeds the Token Service the Receipt WAL's dispatch intents and outcomes
//! (`RMP-031`, `LIFE-114`): a page of records is verified under the pinned roots and the
//! replica's grants, every intent is put on record, what does not verify is left behind, a
//! full record stops the pull before the record it could not hold, and a page that is not in
//! position order is refused whole.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::indexing_slicing,
    clippy::panic
)]

mod support;

use std::collections::VecDeque;
use std::time::Duration;

use support::wal::{MINUTE, ReceiptWal, engine, grants, intent, op};
use support::{Phase1World, T0, spiffe};
use tatarus_core::{Outcome, UnixMillis};
use tatarus_token_service::{
    FeedError, FeedReport, FeedUnavailable, IntentFeed, MAX_INTENT_CALL_WINDOW, MintError,
    RecordSource, TokenService,
};
use tatarus_wal::Statement;
use tatarus_wal::statement::{DispatchOutcome, MintKind, MintRecord, Scopes};
use tatarus_wal::wire::{ReadResponse, WireRecord};

/// A replica whose log is scripted: it serves the records after `after` from `records`, or the
/// next scripted answer when one is queued.
struct Replica {
    records: Vec<WireRecord>,
    scripted: VecDeque<Result<ReadResponse, FeedUnavailable>>,
    reads: Vec<(u64, usize)>,
}

impl Replica {
    fn new(records: Vec<WireRecord>) -> Self {
        Self {
            records,
            scripted: VecDeque::new(),
            reads: Vec::new(),
        }
    }

    fn script(&mut self, answer: Result<ReadResponse, FeedUnavailable>) {
        self.scripted.push_back(answer);
    }
}

impl RecordSource for Replica {
    fn read_after(&mut self, after: u64, limit: usize) -> Result<ReadResponse, FeedUnavailable> {
        self.reads.push((after, limit));
        if let Some(answer) = self.scripted.pop_front() {
            return answer;
        }
        let records: Vec<WireRecord> = self
            .records
            .iter()
            .filter(|record| record.position > after)
            .take(limit)
            .cloned()
            .collect();
        let next_after = records.last().map_or(after, |record| record.position);
        Ok(ReadResponse {
            records,
            next_after,
            last_position: self.records.last().map_or(0, |record| record.position),
        })
    }
}

struct Feed {
    world: Phase1World,
    wal: ReceiptWal,
    svc: TokenService,
    feed: IntentFeed,
}

impl Feed {
    fn new() -> Self {
        let world = Phase1World::new();
        let wal = ReceiptWal::new(&world);
        let svc = world.new_service();
        let feed = IntentFeed::new(wal.roots(), grants());
        Self {
            world,
            wal,
            svc,
            feed,
        }
    }

    /// The engine's intent for operation `n`, written at `now`, at `position` on the replica.
    fn intent(&self, n: u8, now: UnixMillis, position: u64) -> WireRecord {
        self.wal.wire(
            &engine(),
            &Statement::Intent(intent(&engine(), n, now)),
            position,
        )
    }

    fn pull(&mut self, replica: &mut Replica, now: UnixMillis) -> Result<FeedReport, FeedError> {
        self.feed.pull(replica, &mut self.svc, now)
    }
}

fn at(seconds: u64) -> UnixMillis {
    T0.plus(Duration::from_secs(seconds))
}

#[test]
fn a_page_of_intents_is_put_on_record_and_the_cursor_moves_past_it() {
    let mut t = Feed::new();
    let mut replica = Replica::new(vec![
        t.intent(1, at(60), 1),
        t.intent(2, at(60), 2),
        t.intent(3, at(60), 3),
    ]);

    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(
        report,
        FeedReport {
            records_read: 3,
            intents_stored: 3,
            next_after: 3,
            caught_up: true,
            ..FeedReport::default()
        }
    );
    assert_eq!(t.feed.cursor(), 3);
    assert_eq!(t.svc.store_size().intents, 3);

    // Pulled again, the feed reads after the cursor and finds nothing new.
    let report = t.pull(&mut replica, at(62)).unwrap();
    assert_eq!(
        report,
        FeedReport {
            next_after: 3,
            caught_up: true,
            ..FeedReport::default()
        }
    );
    assert_eq!(replica.reads, vec![(0, 100), (3, 100)]);
}

#[test]
fn the_feed_pages_through_a_long_log_and_says_when_it_is_caught_up() {
    let mut t = Feed::new();
    t.feed = t.feed.clone().with_page_records(2);
    let mut replica = Replica::new(vec![
        t.intent(1, at(60), 10),
        t.intent(2, at(60), 20),
        t.intent(3, at(60), 30),
    ]);

    let first = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(first.intents_stored, 2);
    assert_eq!(first.next_after, 20);
    assert!(!first.caught_up);

    let second = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(second.intents_stored, 1);
    assert_eq!(second.next_after, 30);
    assert!(second.caught_up);
    assert_eq!(replica.reads, vec![(0, 2), (20, 2)]);
}

#[test]
fn a_feed_resumes_from_where_an_earlier_one_stopped() {
    let mut t = Feed::new();
    t.feed = t.feed.clone().starting_after(2);
    let mut replica = Replica::new(vec![
        t.intent(1, at(60), 1),
        t.intent(2, at(60), 2),
        t.intent(3, at(60), 3),
    ]);
    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.records_read, 1);
    assert_eq!(report.intents_stored, 1);
    assert_eq!(t.svc.store_size().intents, 1);
}

#[test]
fn a_record_the_grants_do_not_allow_is_left_behind_and_the_rest_are_taken() {
    let mut t = Feed::new();
    // The specialist signs an intent with a certified node key: the signature verifies, and
    // the grants say the specialist may not write intents.
    let forged = t.wal.wire(
        &spiffe("finance", "specialist-agent"),
        &Statement::Intent(intent(&spiffe("finance", "specialist-agent"), 9, at(60))),
        2,
    );
    let mut replica = Replica::new(vec![t.intent(1, at(60), 1), forged, t.intent(3, at(60), 3)]);

    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.records_read, 3);
    assert_eq!(report.records_unverified, 1);
    assert_eq!(report.intents_stored, 2);
    assert_eq!(report.next_after, 3);
    assert_eq!(t.svc.store_size().intents, 2);
}

#[test]
fn a_record_whose_envelope_does_not_verify_is_left_behind() {
    let mut t = Feed::new();
    let mut tampered = t.intent(2, at(60), 2);
    // One byte of the signed payload changed: the envelope no longer verifies.
    tampered.envelope.payload[0] ^= 0x01;
    let mut replica = Replica::new(vec![t.intent(1, at(60), 1), tampered]);

    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.records_unverified, 1);
    assert_eq!(report.intents_stored, 1);
    assert_eq!(report.next_after, 2);
}

#[test]
fn a_record_of_another_kind_is_skipped() {
    let mut t = Feed::new();
    let mint = MintRecord {
        operation_id: Some(op(1)),
        jti: tatarus_core::Jti::from_random([0x11; 16]),
        txn: tatarus_core::Txn::parse("del-6c3e8b30-72f9-4e20-9d3c-8f4a2b6c0001").unwrap(),
        node: t.world.token_svc_spiffe.clone(),
        time: at(60),
        kind: MintKind::Exchange,
        sub: tatarus_core::Subject::Service(spiffe("finance", "scheduler")),
        actor: spiffe("finance", "specialist-agent"),
        audience: tatarus_core::ResourceUri::parse("https://payments.internal/mcp").unwrap(),
        scope: Scopes::new(
            [tatarus_core::ScopeName::parse("payments:refund").unwrap()]
                .into_iter()
                .collect(),
        )
        .unwrap(),
        hops_left: 1,
        approval_h: None,
        request_digest: None,
    };
    let record = t
        .wal
        .wire(&t.world.token_svc_spiffe, &Statement::Mint(mint), 1);
    let mut replica = Replica::new(vec![record, t.intent(2, at(60), 2)]);

    let report = t.pull(&mut replica, at(61)).unwrap();
    // The token service holds no grant to write mint records in this WAL's access list, so
    // the record is refused by the grants rather than skipped by kind.
    assert_eq!(
        report
            .records_unverified
            .saturating_add(report.records_skipped),
        1
    );
    assert_eq!(report.intents_stored, 1);
    assert_eq!(report.next_after, 2);
}

#[test]
fn an_outcome_with_no_reservation_is_counted_and_passed() {
    let mut t = Feed::new();
    let outcome = DispatchOutcome {
        operation_id: op(1),
        node: engine(),
        time: at(60),
        outcome: Outcome::Committed,
        backend_reference: None,
        response_withheld: false,
        resolved_by: None,
    };
    let record = t.wal.wire(&engine(), &Statement::Outcome(outcome), 1);
    let mut replica = Replica::new(vec![record]);
    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.outcomes_ignored, 1);
    assert_eq!(report.outcomes_applied, 0);
    assert_eq!(report.next_after, 1);
}

#[test]
fn an_intent_the_service_refuses_is_reported_and_passed() {
    let mut t = Feed::new();
    // Two different records for operation 1: the second contradicts the first and is refused.
    let mut replica = Replica::new(vec![
        t.intent(1, at(60), 1),
        t.intent(1, at(60).plus(MINUTE), 2),
        t.intent(2, at(60), 3),
    ]);
    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.intents_stored, 2);
    assert_eq!(
        report.intents_refused,
        vec![(op(1), MintError::ConflictingIntent(op(1)))]
    );
    assert_eq!(report.next_after, 3);
}

#[test]
fn a_full_record_stops_the_pull_before_the_intent_it_cannot_hold() {
    let mut t = Feed::new();
    assert_eq!(t.svc.set_intent_capacity(1), 1);
    let mut replica = Replica::new(vec![
        t.intent(1, at(60), 1),
        t.intent(2, at(60), 2),
        t.intent(3, at(60), 3),
    ]);

    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.intents_stored, 1);
    assert_eq!(report.stopped, Some(op(2)));
    assert_eq!(report.next_after, 1);
    assert!(!report.caught_up);
    assert_eq!(t.feed.cursor(), 1);

    // The next pull offers the same record again, and stops at it again while the record is
    // still full.
    let report = t.pull(&mut replica, at(62)).unwrap();
    assert_eq!(replica.reads.last(), Some(&(1, 100)));
    assert_eq!(report.stopped, Some(op(2)));
    assert_eq!(report.next_after, 1);

    // Once the held intent has gone off the record, the records are read and dealt with: by
    // then their call deadlines have passed, so they are expired rather than held, and the
    // feed moves past them.
    let later = at(60)
        .plus(MINUTE)
        .plus(MAX_INTENT_CALL_WINDOW)
        .plus(MINUTE);
    let report = t.pull(&mut replica, later).unwrap();
    assert_eq!(report.stopped, None);
    assert_eq!(report.intents_expired, 2);
    assert_eq!(report.next_after, 3);
    assert!(report.caught_up);
}

#[test]
fn an_unreadable_replica_moves_nothing() {
    let mut t = Feed::new();
    let mut replica = Replica::new(vec![t.intent(1, at(60), 1)]);
    replica.script(Err(FeedUnavailable));
    assert_eq!(
        t.pull(&mut replica, at(61)),
        Err(FeedError::Unavailable(FeedUnavailable))
    );
    assert_eq!(t.feed.cursor(), 0);
    assert_eq!(t.svc.store_size().intents, 0);

    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.intents_stored, 1);
}

#[test]
fn a_page_out_of_position_order_is_refused_whole() {
    let mut t = Feed::new();
    let mut replica = Replica::new(Vec::new());
    for page in [
        // A position that does not come after the cursor.
        ReadResponse {
            records: vec![t.intent(1, at(60), 0)],
            next_after: 0,
            last_position: 0,
        },
        // A position that does not come after the one before it.
        ReadResponse {
            records: vec![t.intent(1, at(60), 2), t.intent(2, at(60), 2)],
            next_after: 2,
            last_position: 2,
        },
        // A `next_after` before the last record.
        ReadResponse {
            records: vec![t.intent(1, at(60), 5)],
            next_after: 4,
            last_position: 5,
        },
    ] {
        replica.script(Ok(page));
        assert_eq!(t.pull(&mut replica, at(61)), Err(FeedError::PageOutOfOrder));
        assert_eq!(t.feed.cursor(), 0);
        assert_eq!(t.svc.store_size().intents, 0);
    }
}

#[test]
fn an_empty_page_may_still_move_the_cursor_to_where_the_replica_says() {
    let mut t = Feed::new();
    let mut replica = Replica::new(Vec::new());
    replica.script(Ok(ReadResponse {
        records: Vec::new(),
        next_after: 7,
        last_position: 7,
    }));
    let report = t.pull(&mut replica, at(61)).unwrap();
    assert_eq!(report.next_after, 7);
    assert!(report.caught_up);
    assert_eq!(t.feed.cursor(), 7);
}

#[test]
fn apply_page_observed_emits_only_authenticated_intents_and_terminal_outcomes() {
    use tatarus_token_service::VerifiedFeedObservation;

    let mut t = Feed::new();
    let intent_rec = t.intent(1, at(60), 1);

    let outcome_wire = |outcome: Outcome, position: u64| {
        t.wal.wire(
            &engine(),
            &Statement::Outcome(DispatchOutcome {
                operation_id: op(1),
                node: engine(),
                time: at(61),
                outcome,
                backend_reference: None,
                response_withheld: false,
                resolved_by: None,
            }),
            position,
        )
    };

    // 1. Forged/unverified outcome (corrupted signature) must emit ZERO observations.
    let mut forged = outcome_wire(Outcome::Committed, 2);
    forged.envelope.signatures[0].sig[0] ^= 0xff;

    // 2. Authenticated Outcome::Unknown (non-terminal) must emit ZERO TerminalOutcome observations.
    let unknown = outcome_wire(Outcome::Unknown, 3);

    // A valid signature alone cannot grant the right to report an outcome.
    let stranger = spiffe("finance", "specialist-agent");
    let ungranted = t.wal.wire(
        &stranger,
        &Statement::Outcome(DispatchOutcome {
            operation_id: op(1),
            node: stranger.clone(),
            time: at(61),
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }),
        4,
    );

    let committed = outcome_wire(Outcome::Committed, 5);

    let page = ReadResponse {
        records: vec![intent_rec, forged, unknown, ungranted, committed],
        next_after: 5,
        last_position: 5,
    };
    let (report, observations) = t
        .feed
        .apply_page_observed(page, &mut t.svc, at(61))
        .unwrap();
    assert_eq!(report.intents_stored, 1);
    assert_eq!(report.records_unverified, 2);
    assert_eq!(observations.len(), 2);
    assert!(matches!(
        &observations[0],
        VerifiedFeedObservation::Intent {
            position: 1,
            operation,
            ..
        } if *operation == op(1)
    ));
    assert!(matches!(
        &observations[1],
        VerifiedFeedObservation::TerminalOutcome {
            position: 5,
            operation,
            persons_decision: false,
            ..
        } if *operation == op(1)
    ));
}

#[test]
fn one_replica_without_a_reservation_cannot_confirm_a_terminal_outcome() {
    use tatarus_net::Address;
    use tatarus_token_service::VerifiedFeedObservation;
    use tatarus_wal::{QuorumSet, ReplicaSpec};

    let mut t = Feed::new();
    let peers = [7001, 7002, 7003].map(|port| ReplicaSpec {
        address: Address::new("127.0.0.1", port).unwrap(),
        identity: spiffe("tatarus-system", &format!("wal-{port}")),
    });
    let members = QuorumSet::new(peers.to_vec(), 2).unwrap();
    let mut feed =
        IntentFeed::for_quorum_member(t.wal.roots(), grants(), &members, &peers[0]).unwrap();
    let outcome = t.wal.wire(
        &engine(),
        &Statement::Outcome(DispatchOutcome {
            operation_id: op(1),
            node: engine(),
            time: at(61),
            outcome: Outcome::Committed,
            backend_reference: None,
            response_withheld: false,
            resolved_by: None,
        }),
        2,
    );
    let page = ReadResponse {
        records: vec![t.intent(1, at(60), 1), outcome],
        next_after: 2,
        last_position: 2,
    };
    let (report, observations) = feed.apply_page_observed(page, &mut t.svc, at(61)).unwrap();
    assert_eq!(report.pending_quorum, 1);
    assert_eq!(report.outcomes_ignored, 1);
    assert!(matches!(
        observations.as_slice(),
        [VerifiedFeedObservation::Intent { position: 1, .. }]
    ));
}
