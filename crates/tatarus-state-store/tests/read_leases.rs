//! Read leases (`DAT-125..130`): a sink is not decided as clear while a read
//! of its tree is in flight.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects
)]

use std::time::Duration;

use proptest::prelude::*;
use tatarus_core::{TaintFlags, TaintView, Txn, UnixMillis};
use tatarus_state_store::{
    DEFAULT_READ_CALL_DEADLINE, LeaseError, MAX_READ_LEASES, MAX_READ_LEASES_PER_TREE, NotWritten,
    READ_LEASE_GRACE, ReadLease, ReadLeaseTable, SINK_LEASE_WAIT, SinkLeaseCheck,
};

const T0: UnixMillis = UnixMillis(9_000_000);
const UNTRUSTED: TaintFlags = TaintFlags {
    untrusted_content: true,
    sensitive_data: false,
};
const SENSITIVE: TaintFlags = TaintFlags {
    untrusted_content: false,
    sensitive_data: true,
};

fn after(ms: u64) -> UnixMillis {
    T0.plus(Duration::from_millis(ms))
}

fn tree(n: u32) -> Txn {
    let mut raw = [0u8; 16];
    raw[..4].copy_from_slice(&n.to_be_bytes());
    Txn::from_random(raw)
}

fn read(table: &mut ReadLeaseTable, at: UnixMillis, txn: &Txn) -> ReadLease {
    table.register(at, txn, DEFAULT_READ_CALL_DEADLINE).unwrap()
}

#[test]
fn a_lease_lasts_its_call_deadline_plus_five_seconds() {
    // DAT-125.
    let mut table = ReadLeaseTable::new();
    let default = read(&mut table, T0, &tree(1));
    assert_eq!(default.expires_at(), after(35_000));
    assert_eq!(default.txn(), &tree(1));
    let short = table
        .register(T0, &tree(2), Duration::from_secs(10))
        .unwrap();
    assert_eq!(short.expires_at(), after(15_000));
    assert_eq!(
        DEFAULT_READ_CALL_DEADLINE + READ_LEASE_GRACE,
        Duration::from_secs(35)
    );

    assert_eq!(table.open_leases(after(14_999), &tree(2)), 1);
    assert_eq!(table.open_leases(after(15_000), &tree(2)), 0);
    assert_eq!(table.open_leases(after(34_999), &tree(1)), 1);
    assert_eq!(table.open_leases(after(35_000), &tree(1)), 0);
}

#[test]
fn a_sink_waits_at_most_two_seconds_for_a_read_in_flight_and_is_then_decided_as_tainted() {
    // DAT-126: a read that takes 10 seconds.
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    let _slow = read(&mut table, T0, &txn);
    let arrived = after(100);
    assert_eq!(
        table.check_sink(arrived, &txn, arrived),
        SinkLeaseCheck::Wait {
            until: after(2_100)
        }
    );
    assert_eq!(
        table.check_sink(after(2_099), &txn, arrived),
        SinkLeaseCheck::Wait {
            until: after(2_100)
        }
    );
    assert_eq!(
        table.check_sink(after(2_100), &txn, arrived),
        SinkLeaseCheck::Tainted
    );
    assert_eq!(SINK_LEASE_WAIT, Duration::from_secs(2));
}

#[test]
fn a_sink_that_waited_for_a_short_read_is_decided_on_the_trees_real_state() {
    // DAT-126: a read that ends after 500 ms.
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    let quick = read(&mut table, T0, &txn);
    let arrived = after(100);
    assert!(matches!(
        table.check_sink(arrived, &txn, arrived),
        SinkLeaseCheck::Wait { .. }
    ));
    table
        .end_after_write(quick, TaintFlags::CLEAN, TaintFlags::CLEAN)
        .unwrap();
    let check = table.check_sink(after(500), &txn, arrived);
    assert_eq!(check, SinkLeaseCheck::Clear);
    let state = TaintView::Known(UNTRUSTED);
    assert_eq!(check.taint(state), Some(state));
    assert!(table.is_empty());
}

#[test]
fn a_lease_nobody_ends_blocks_no_sink_for_more_than_the_wait_and_runs_out_on_its_own() {
    // DAT-127: the node that held the lease is gone.
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    drop(read(&mut table, T0, &txn));

    // Every sink in the lease's life is decided within two seconds, as
    // tainted.
    for arrived_ms in [0, 10_000, 32_999] {
        let arrived = after(arrived_ms);
        assert!(matches!(
            table.check_sink(arrived, &txn, arrived),
            SinkLeaseCheck::Wait { .. }
        ));
        let later = after(arrived_ms + 2_000);
        if later < after(35_000) {
            assert_eq!(
                table.check_sink(later, &txn, arrived),
                SinkLeaseCheck::Tainted
            );
        }
    }
    // A sink that arrives in the lease's last two seconds is told to ask
    // again when the lease runs out, not later.
    let arrived = after(34_000);
    assert_eq!(
        table.check_sink(arrived, &txn, arrived),
        SinkLeaseCheck::Wait {
            until: after(35_000)
        }
    );
    // After the lease's life it is gone and the tree is decided as it reads.
    assert_eq!(
        table.check_sink(after(35_000), &txn, arrived),
        SinkLeaseCheck::Clear
    );
    assert!(table.is_empty());
}

#[test]
fn a_lease_does_not_end_before_gate_8s_write_is_confirmed() {
    // DAT-129 and DAT-130: the response raised sensitive_data, and the
    // tree's watermark does not hold it yet.
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    let lease = read(&mut table, T0, &txn);
    let NotWritten { lease, missing } = table
        .end_after_write(lease, SENSITIVE, UNTRUSTED)
        .unwrap_err();
    assert_eq!(missing, SENSITIVE);

    // The lease is still open, so a sink in that second waits for it.
    let arrived = after(600);
    assert!(matches!(
        table.check_sink(arrived, &txn, arrived),
        SinkLeaseCheck::Wait { .. }
    ));
    assert_eq!(table.open_leases(arrived, &txn), 1);

    // Nor does a watermark that holds a different flag from the one raised.
    let NotWritten { lease, missing } = table
        .end_after_write(lease, UNTRUSTED, SENSITIVE)
        .unwrap_err();
    assert_eq!(missing, UNTRUSTED);

    // One of two flags written is not enough either.
    let NotWritten { lease, missing } = table
        .end_after_write(lease, TaintFlags::ALL, UNTRUSTED)
        .unwrap_err();
    assert_eq!(missing, SENSITIVE);

    // Once the watermark holds what was raised the lease ends, and the sink
    // is decided on the state that includes it.
    table
        .end_after_write(lease, SENSITIVE, TaintFlags::ALL)
        .unwrap();
    assert_eq!(
        table.check_sink(after(1_600), &txn, arrived),
        SinkLeaseCheck::Clear
    );
}

#[test]
fn a_sink_decided_after_the_wait_assumes_both_flags() {
    // DAT-128 and the reading of DAT-Q14.
    let waited = SinkLeaseCheck::Tainted;
    assert_eq!(
        waited.taint(TaintView::Known(TaintFlags::CLEAN)),
        Some(TaintView::Known(TaintFlags::ALL))
    );
    assert_eq!(
        waited.taint(TaintView::Known(UNTRUSTED)),
        Some(TaintView::Known(TaintFlags::ALL))
    );
    // A record that could not be read is fully tainted already and keeps
    // its reason.
    for unread in [TaintView::Assumed, TaintView::Unknown] {
        assert_eq!(waited.taint(unread), Some(unread));
        assert_eq!(unread.effective(), TaintFlags::ALL);
    }
    // While it waits there is no state to decide on.
    let waiting = SinkLeaseCheck::Wait { until: after(1) };
    assert_eq!(waiting.taint(TaintView::Known(TaintFlags::CLEAN)), None);
}

#[test]
fn a_sink_is_told_to_ask_again_when_the_last_read_in_flight_runs_out() {
    // Two reads, neither ended: the tree is clear by time alone only once
    // the later lease has run out.
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    drop(read(&mut table, T0, &txn));
    drop(read(&mut table, after(500), &txn));
    let arrived = after(34_000);
    assert_eq!(
        table.check_sink(arrived, &txn, arrived),
        SinkLeaseCheck::Wait {
            until: after(35_500)
        }
    );
    assert!(matches!(
        table.check_sink(after(35_000), &txn, arrived),
        SinkLeaseCheck::Wait { .. }
    ));
    assert_eq!(
        table.check_sink(after(35_500), &txn, arrived),
        SinkLeaseCheck::Clear
    );
}

#[test]
fn a_read_in_one_tree_does_not_hold_a_sink_in_another() {
    let mut table = ReadLeaseTable::new();
    let _busy = read(&mut table, T0, &tree(1));
    assert_eq!(table.check_sink(T0, &tree(2), T0), SinkLeaseCheck::Clear);
}

#[test]
fn a_read_that_was_never_sent_gives_its_lease_back_and_only_its_own() {
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    let unsent = read(&mut table, T0, &txn);
    let in_flight = read(&mut table, T0, &txn);
    table.end_unsent(unsent);
    assert_eq!(table.open_leases(T0, &txn), 1);
    assert!(matches!(
        table.check_sink(T0, &txn, T0),
        SinkLeaseCheck::Wait { .. }
    ));
    table
        .end_after_write(in_flight, TaintFlags::CLEAN, TaintFlags::CLEAN)
        .unwrap();
    assert_eq!(table.check_sink(T0, &txn, T0), SinkLeaseCheck::Clear);
}

#[test]
fn a_lease_that_ran_out_cannot_end_a_later_lease_of_the_same_tree() {
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    let stale = read(&mut table, T0, &txn);
    let fresh = read(&mut table, after(36_000), &txn);
    assert_eq!(table.len(), 1, "the first lease ran out and was dropped");
    // Ending the lease that ran out changes nothing for the one in flight.
    table
        .end_after_write(stale, TaintFlags::CLEAN, TaintFlags::CLEAN)
        .unwrap();
    assert_eq!(table.open_leases(after(36_000), &txn), 1);
    drop(fresh);
}

#[test]
fn the_table_is_bounded_per_tree_and_in_total_and_an_uncovered_read_is_refused() {
    let mut table = ReadLeaseTable::new();
    let txn = tree(1);
    for _ in 0..MAX_READ_LEASES_PER_TREE {
        drop(read(&mut table, T0, &txn));
    }
    assert_eq!(
        table.register(T0, &txn, DEFAULT_READ_CALL_DEADLINE),
        Err(LeaseError::TreeFull)
    );
    // Another tree is not affected, and the full tree has room again once
    // its leases run out.
    drop(read(&mut table, T0, &tree(2)));
    drop(read(&mut table, after(35_000), &txn));

    let mut table = ReadLeaseTable::new();
    let trees = u32::try_from(MAX_READ_LEASES).unwrap();
    for n in 0..trees {
        drop(read(&mut table, T0, &tree(n)));
    }
    assert_eq!(table.len(), MAX_READ_LEASES);
    assert_eq!(
        table.register(after(34_999), &tree(trees), DEFAULT_READ_CALL_DEADLINE),
        Err(LeaseError::TableFull)
    );
    // A full table is swept when a read needs room: what ran out makes way.
    drop(read(&mut table, after(35_000), &tree(trees)));
    assert_eq!(table.len(), 1);
}

#[derive(Debug, Clone)]
enum Op {
    Register { tree: u32, deadline_ms: u64 },
    End { pick: usize, written: bool },
    Unsent(usize),
    Forget(usize),
    Sink { tree: u32, waited_ms: u64 },
    Advance(u64),
}

fn op() -> impl Strategy<Value = Op> {
    prop_oneof![
        4 => (0u32..3, 0u64..6_000).prop_map(|(tree, deadline_ms)| Op::Register { tree, deadline_ms }),
        3 => (any::<usize>(), any::<bool>()).prop_map(|(pick, written)| Op::End { pick, written }),
        1 => any::<usize>().prop_map(Op::Unsent),
        1 => any::<usize>().prop_map(Op::Forget),
        5 => (0u32..3, 0u64..3_000).prop_map(|(tree, waited_ms)| Op::Sink { tree, waited_ms }),
        3 => (1u64..4_000).prop_map(Op::Advance),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn a_sink_is_clear_exactly_when_no_read_of_its_tree_is_in_flight(
        ops in prop::collection::vec(op(), 1..120)
    ) {
        let mut table = ReadLeaseTable::new();
        // The test's own picture: leases the table was given and has not
        // been asked to end, with their tree and expiry.
        let mut held: Vec<ReadLease> = Vec::new();
        let mut forgotten: Vec<(Txn, UnixMillis)> = Vec::new();
        let mut now = 0u64;
        for op in ops {
            match op {
                Op::Register { tree: n, deadline_ms } => {
                    let lease = table
                        .register(after(now), &tree(n), Duration::from_millis(deadline_ms))
                        .unwrap();
                    prop_assert_eq!(lease.expires_at(), after(now + deadline_ms + 5_000));
                    held.push(lease);
                }
                Op::End { pick, written } if !held.is_empty() => {
                    let lease = held.swap_remove(pick % held.len());
                    let watermark = if written { TaintFlags::ALL } else { UNTRUSTED };
                    match table.end_after_write(lease, TaintFlags::ALL, watermark) {
                        Ok(()) => prop_assert!(written),
                        Err(NotWritten { lease, missing }) => {
                            prop_assert!(!written);
                            prop_assert_eq!(missing, SENSITIVE);
                            held.push(lease);
                        }
                    }
                }
                Op::Unsent(pick) if !held.is_empty() => {
                    let lease = held.swap_remove(pick % held.len());
                    table.end_unsent(lease);
                }
                Op::Forget(pick) if !held.is_empty() => {
                    let lease = held.swap_remove(pick % held.len());
                    forgotten.push((lease.txn().clone(), lease.expires_at()));
                }
                Op::End { .. } | Op::Unsent(_) | Op::Forget(_) => {}
                Op::Sink { tree: n, waited_ms } => {
                    let txn = tree(n);
                    let at = after(now);
                    let arrived = at.minus(Duration::from_millis(waited_ms));
                    let in_flight = held
                        .iter()
                        .map(|lease| (lease.txn(), lease.expires_at()))
                        .chain(forgotten.iter().map(|(txn, expiry)| (txn, *expiry)))
                        .filter(|(lease_txn, expiry)| **lease_txn == txn && *expiry > at)
                        .count();
                    let check = table.check_sink(at, &txn, arrived);
                    prop_assert_eq!(table.open_leases(at, &txn), in_flight);
                    match check {
                        SinkLeaseCheck::Clear => prop_assert_eq!(in_flight, 0),
                        SinkLeaseCheck::Wait { until } => {
                            prop_assert!(in_flight > 0 && waited_ms < 2_000);
                            // Never told to wait past two seconds from arrival.
                            prop_assert!(until > at && until <= arrived.plus(SINK_LEASE_WAIT));
                        }
                        SinkLeaseCheck::Tainted => prop_assert!(in_flight > 0 && waited_ms >= 2_000),
                    }
                }
                Op::Advance(ms) => now += ms,
            }
        }
    }
}
