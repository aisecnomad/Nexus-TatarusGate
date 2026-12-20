//! The spool against an Audit Ledger in the same process: what reaches the
//! ledger, in what order, when the ledger is down, cut off or refusing; what
//! the spool holds and shows meanwhile; the fill levels and the admission of
//! high-impact calls; the graceful shutdown; and what a restart, a crash or a
//! new audit key leaves.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::Arc;
use std::time::{Duration, Instant};

use common::{Alerts, HeldSigner, Ledger, Node, PATIENCE, T0, record_many, spool_key, wait_until};
use tatarus_audit_ledger::CheckpointStatus;
use tatarus_canon::{Limits, parse_as};
use tatarus_core::limits::audit::CHECKPOINT_INTERVAL;
use tatarus_crypto::{SignatureAlgorithm, Signer, SigningKey};
use tatarus_receipt_spool::{
    Admission, FillLevel, LedgerState, NoObserver, RecordError, SpoolAlert, SpoolError, Spooled,
    read_spool,
};

/// A signer replaced while the spool runs signs receipts written after the
/// replacement on a new segment under the new key. Receipts already sealed keep
/// the previous key, and non-Ed25519 keys are refused before touching the writer.
#[test]
fn a_rotated_signer_signs_later_receipts_with_the_new_key() {
    let ledger = Ledger::new();
    ledger.set_down(true);
    let node = Node::new(&ledger);
    let first = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    let spool = node
        .try_open_with(
            node.config(32),
            spool_key(1),
            Arc::clone(&first) as Arc<dyn Signer>,
            Arc::new(NoObserver),
        )
        .unwrap();
    let recorder = spool.recorder();
    recorder.record(node.receipt(1)).unwrap();
    wait_until("the first receipt to be written", || {
        spool.status().receipts == 1
    });

    // Non-Ed25519 signers must be rejected cleanly without affecting the writer.
    let p256 = Arc::new(SigningKey::generate(SignatureAlgorithm::Es256).unwrap());
    assert!(matches!(
        recorder.rotate_signer(p256 as Arc<dyn Signer>),
        Err(SpoolError::InvalidConfig(_))
    ));

    let second = Arc::new(SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap());
    recorder
        .rotate_signer(Arc::clone(&second) as Arc<dyn Signer>)
        .unwrap();
    recorder.record(node.receipt(2)).unwrap();
    wait_until("the second receipt to be written", || {
        spool.status().receipts == 2
    });
    let spooled = spool.read_spooled().unwrap();
    let receipts: Vec<_> = spooled
        .iter()
        .filter_map(|entry| match entry {
            Spooled::Receipt(receipt) => Some(receipt),
            Spooled::Checkpoint(_) => None,
        })
        .collect();
    assert!(
        receipts.len() >= 2,
        "both receipts stay while the ledger is down"
    );
    assert_eq!(receipts[0].envelope.signatures[0].keyid, first.key_id());
    assert_eq!(receipts[1].envelope.signatures[0].keyid, second.key_id());
    // Cryptographically verify each DSSE signature matches its keyid (catches split-lock bugs).
    let first_id = first.key_id();
    let second_id = second.key_id();
    tatarus_crypto::dsse::verify(
        &receipts[0].envelope,
        &|id| (*id == first_id).then(|| first.public_key()),
        65_536,
    )
    .unwrap();
    tatarus_crypto::dsse::verify(
        &receipts[1].envelope,
        &|id| (*id == second_id).then(|| second.public_key()),
        65_536,
    )
    .unwrap();
    // Reopening under `second` must see only `first`'s 1-entry segment as backlog, not `second`'s.
    drop(spool);
    ledger.set_down(false);
    let reopened = node.try_open_with(
        node.config(32),
        spool_key(1),
        Arc::clone(&second) as Arc<dyn Signer>,
        Arc::new(NoObserver),
    );
    assert!(
        matches!(reopened, Err(SpoolError::Backlog { entries: 1 })),
        "expected only the 1 receipt from first key in backlog, got {reopened:?}"
    );
}

#[test]
fn reopen_after_live_signer_rotation_preserves_undelivered_active_key_receipts() {
    let ledger = Ledger::new();
    ledger.set_down(true);
    let node = Node::new(&ledger);
    let (second_raw, second_enrolled) = ledger.world.enrol(
        &node.sa_name,
        node.stream.pod_uid.clone(),
        T0.plus(Duration::from_secs(1)),
    );
    let second: Arc<dyn Signer> = Arc::new(second_raw);

    {
        let spool = node.open(32);
        let recorder = spool.recorder();

        // 1. Record 2 receipts under the initial key while ledger delivery is paused.
        recorder.record(node.receipt(1)).unwrap();
        recorder.record(node.receipt(2)).unwrap();
        wait_until("initial key receipts durable in spool", || {
            spool.status().receipts == 2
        });

        // 2. Rotate the live spool signer (`SIGHUP`) to `second` and record 2
        //    more receipts under `second`, then crash (`drop`) leaving both
        //    `[Segment(K_old), Segment(K_active)]` on disk.
        ledger.clock.advance(Duration::from_secs(1));
        recorder.rotate_signer(Arc::clone(&second)).unwrap();
        recorder.record(node.receipt(3)).unwrap();
        recorder.record(node.receipt(4)).unwrap();
        wait_until("active key receipts durable in spool", || {
            spool.status().receipts == 4
        });
    }
    assert_eq!(
        node.segments().len(),
        2,
        "both retired-key and active-key segments remain on disk before reopen"
    );

    // 3. Deliver K_old's 2 receipts to the ledger (simulating either a crash
    //    between `link.deliver` and `acknowledge` or operator gap recovery of
    //    the retired key) and register `second`'s NodeChain at the ledger.
    let on_disk = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    ledger.set_down(false);
    ledger.link(&node.stream).deliver(&on_disk[..2]).unwrap();
    assert_eq!(ledger.chain_len(&node.stream), 2);
    ledger
        .ledger
        .lock()
        .unwrap()
        .register_node_chain(second_enrolled.chain, &ledger.world.roots, ledger.now())
        .unwrap();

    // 4. Reopening under `second` must NOT report a false Backlog (all K_old
    //    receipts are already in the ledger) and must NOT wipe `second`'s
    //    undelivered receipts 3..=4 during retired-prefix cleanup.
    let reopened = node
        .try_open_with(
            node.config(32),
            spool_key(1),
            Arc::clone(&second),
            Arc::new(NoObserver),
        )
        .unwrap();
    wait_until("active key receipts 3..=4 shipped after reopen", || {
        ledger.chain_len(&node.stream) == 4
    });
    reopened.recorder().record(node.receipt(5)).unwrap();
    wait_until("post-reopen receipt 5 shipped", || {
        ledger.chain_len(&node.stream) == 5
    });
    let report = reopened.shutdown(PATIENCE);
    assert!(report.flushed);
    assert_eq!(report.receipts, 5);
}

/// `OBS-059`, `DEP-162`: with the ledger reachable, receipts are shipped as
/// they are written and the spool stays near empty; the ledger verifies every
/// one, in order, and records no gap.
#[test]
fn receipts_are_shipped_continuously_and_the_spool_stays_near_empty() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let spool = node.open(1_000);
    let recorder = spool.recorder();

    assert_eq!(record_many(&node, &recorder, 200), 200);
    wait_until("the ledger to hold 200 receipts", || {
        ledger.chain_len(&node.stream) == 200
    });
    wait_until("the spool to drain", || spool.status().fill == 0);

    let status = spool.status();
    assert_eq!(status.receipts, 200);
    assert_eq!(status.delivered.receipts, 200);
    assert_eq!(status.level, FillLevel::Normal);
    assert_eq!(status.ledger, LedgerState::Connected);
    assert_eq!(ledger.open_gaps(&node.stream), 0);
}

/// `DEP-162`: the ledger is down while a thousand decisions are made. Every
/// receipt waits in the spool, the ledger gets nothing, and once it is back
/// every one arrives, verifies, and leaves no gap. `OBS-058`: the receipts
/// are in the spool, readable, before any copy leaves the node.
#[test]
fn a_thousand_receipts_made_while_the_ledger_is_down_all_arrive_later() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let alerts = Alerts::new();
    ledger.set_down(true);
    let spool = node.open_observed(10_000, Arc::clone(&alerts));
    let recorder = spool.recorder();

    assert_eq!(record_many(&node, &recorder, 1_000), 1_000);
    wait_until("the writer to write 1000 receipts", || {
        spool.status().receipts == 1_000
    });
    // Nothing has left the node, and all of it can be read back.
    assert_eq!(ledger.chain_len(&node.stream), 0);
    let spooled = spool.read_spooled().unwrap();
    assert_eq!(
        spooled
            .iter()
            .filter(|entry| matches!(entry, Spooled::Receipt(_)))
            .count(),
        1_000
    );
    wait_until("the unreachable ledger to be reported", || {
        alerts.count(|a| *a == SpoolAlert::LedgerUnreachable) == 1
    });
    assert_eq!(spool.status().ledger, LedgerState::Unreachable);

    ledger.set_down(false);
    wait_until("the ledger to hold 1000 receipts", || {
        ledger.chain_len(&node.stream) == 1_000
    });
    wait_until("the spool to drain", || spool.status().fill == 0);
    assert_eq!(ledger.open_gaps(&node.stream), 0);
    assert_eq!(alerts.count(|a| *a == SpoolAlert::LedgerReachable), 1);
    assert_eq!(alerts.count(|a| *a == SpoolAlert::LedgerUnreachable), 1);

    // A clean shutdown delivers the final checkpoint and closes the stream.
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 1_000);
    assert_eq!(report.undelivered, 0);
    assert_eq!(report.lost, 0);
    let checkpoints = ledger.ledger.lock().unwrap();
    let last = checkpoints
        .checkpoints_for_instance(&node.stream)
        .last()
        .cloned()
        .unwrap();
    assert_eq!(last.payload.tree_size, 1_000);
    assert!(matches!(
        last.status,
        CheckpointStatus::Countersigned { .. }
    ));
}

/// `OBS-064`: a graceful shutdown writes the last receipts and a final
/// checkpoint, delivers everything, and only then closes the stream as
/// flushed; the ledger records no gap and refuses nothing. The directory is
/// left holding only the chain's end.
#[test]
fn a_graceful_shutdown_flushes_everything_and_closes_the_stream() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let spool = node.open(1_000);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 50), 50);

    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 50);
    assert_eq!(report.undelivered, 0);
    assert_eq!(report.lost, 0);
    assert_eq!(ledger.chain_len(&node.stream), 50);
    assert_eq!(ledger.checkpoints(&node.stream), 1);
    assert_eq!(ledger.open_gaps(&node.stream), 0);
    assert_eq!(ledger.closes.load(std::sync::atomic::Ordering::SeqCst), 1);
    {
        let ledger = ledger.ledger.lock().unwrap();
        let checkpoint = ledger.checkpoints_for_instance(&node.stream)[0].clone();
        assert_eq!(checkpoint.payload.tree_size, 50);
        assert!(!checkpoint.arrived_late);
        assert!(matches!(
            checkpoint.status,
            CheckpointStatus::Countersigned { .. }
        ));
    }
    // The recorder is left behind: it refuses.
    assert_eq!(recorder.record(node.receipt(99)), Err(RecordError::Closed));

    // Only the chain's end is kept, in one segment with no entries, and it
    // reads back as an empty spool.
    assert_eq!(node.segments().len(), 1);
    assert_eq!(
        read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap(),
        Vec::new()
    );
}

/// `OBS-064`, `OBS-065`: a shutdown while the ledger is down gives up at its
/// deadline without closing the stream; the spool keeps what it could not
/// deliver, and delivers it when the node comes back.
#[test]
fn a_shutdown_the_ledger_misses_keeps_the_undelivered_entries_for_the_next_run() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let spool = node.open(1_000);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 20), 20);
    wait_until("the ledger to hold 20 receipts", || {
        ledger.chain_len(&node.stream) == 20
    });
    ledger.set_down(true);
    assert_eq!(record_many(&node, &recorder, 5), 5);
    wait_until("the writer to write 25 receipts", || {
        spool.status().receipts == 25
    });

    let started = Instant::now();
    let report = spool.shutdown(Duration::from_millis(300));
    assert!(started.elapsed() < Duration::from_secs(5));
    assert!(!report.flushed);
    assert_eq!(report.receipts, 25);
    // Five receipts and the final checkpoint.
    assert_eq!(report.undelivered, 6);
    assert_eq!(report.lost, 0);
    assert_eq!(ledger.closes.load(std::sync::atomic::Ordering::SeqCst), 0);
    assert_eq!(ledger.chain_len(&node.stream), 20);

    // The ledger saw the connection end without a flush and opened a gap.
    ledger.mark_disconnected(&node.stream);
    assert_eq!(ledger.open_gaps(&node.stream), 1);

    // The node comes back, with the same key: the spool continues the chain
    // and the ledger closes its gap from the receipts.
    ledger.set_down(false);
    let spool = node.open(1_000);
    wait_until("the ledger to hold 25 receipts", || {
        ledger.chain_len(&node.stream) == 25
    });
    wait_until("the spool to drain", || spool.status().fill == 0);
    assert_eq!(ledger.open_gaps(&node.stream), 0);
    assert_eq!(ledger.checkpoints(&node.stream), 1);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 3), 3);
    wait_until("the ledger to hold 28 receipts", || {
        ledger.chain_len(&node.stream) == 28
    });
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 28);
}

/// `RMP-016`: a receipt recorded just before the process ends is in the
/// spool when the process comes back, and can be found there without the
/// ledger. The spool is dropped without closing the stream: the drop still
/// writes what is queued and a final checkpoint, which a process that is
/// killed would not; the torn-tail test is the one that imitates a kill.
#[test]
fn a_receipt_survives_a_restart_in_the_spool_and_is_delivered_by_the_next_run() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        recorder.record(node.receipt(1)).unwrap();
        recorder.record(node.receipt(2)).unwrap();
        wait_until("the writer to write 2 receipts", || {
            spool.status().receipts == 2
        });
        // Dropped: no flush, no close.
    }
    assert_eq!(ledger.chain_len(&node.stream), 0);

    // An operator, or the ledger's recovery, reads the spool while nothing
    // runs: the two receipts are there, in order, with their numbers.
    let spooled = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    let seqs: Vec<u64> = spooled
        .iter()
        .filter_map(|entry| match entry {
            Spooled::Receipt(receipt) => Some(seq_of(receipt)),
            Spooled::Checkpoint(_) => None,
        })
        .collect();
    assert_eq!(seqs, vec![1, 2]);

    ledger.set_down(false);
    let spool = node.open(100);
    wait_until("the ledger to hold 2 receipts", || {
        ledger.chain_len(&node.stream) == 2
    });
    assert_eq!(spool.status().receipts, 2);
    let recorder = spool.recorder();
    recorder.record(node.receipt(3)).unwrap();
    wait_until("the ledger to hold 3 receipts", || {
        ledger.chain_len(&node.stream) == 3
    });
}

/// `OBS-060`: the request path does not wait for the disk or the ledger.
/// While the writer is stuck, records return at once and are counted; a
/// writer that is that far behind refuses with `Full` instead of waiting.
#[test]
fn recording_returns_at_once_while_the_writer_and_the_ledger_are_stuck() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    // The node's audit key, behind a gate the test holds shut.
    ledger.clock.advance(Duration::from_millis(1));
    let key = ledger.enrol(&node.sa_name, node.stream.pod_uid.clone(), ledger.now());
    let held = HeldSigner::new(key);
    node.audit_key = Arc::clone(&held) as Arc<dyn Signer>;
    ledger.set_down(true);

    let mut config = node.config(1_000);
    config.max_queued = 8;
    let spool = node.open_with(config, spool_key(1), Arc::new(NoObserver));
    let recorder = spool.recorder();
    held.hold(true);

    let started = Instant::now();
    let mut taken = 0;
    let mut full = 0;
    for seed in 0..20 {
        match recorder.record(node.receipt(seed)) {
            Ok(()) => taken += 1,
            Err(RecordError::Full) => full += 1,
            Err(other) => panic!("{other:?}"),
        }
    }
    let elapsed = started.elapsed();
    assert!(
        elapsed < Duration::from_secs(1),
        "20 records took {elapsed:?} with the writer held"
    );
    // A receipt leaves the queue only once it is written, and the writer is
    // held at its first: the queue takes exactly its limit.
    assert_eq!(taken, 8, "taken {taken}, full {full}");
    assert_eq!(taken + full, 20);
    assert_eq!(spool.status().receipts, 0);

    held.hold(false);
    wait_until("the writer to catch up", || {
        spool.status().receipts == taken
    });
    ledger.set_down(false);
    wait_until("the ledger to hold the receipts", || {
        ledger.chain_len(&node.stream) == taken
    });
}

/// `OBS-061`, `OBS-062`, `DEP-164`: the fill is reported at 70%, 90% and
/// 100%; a full spool refuses receipts and high-impact calls, with a
/// `Retry-After`; once the ledger takes the backlog the levels fall back and
/// calls are admitted again.
#[test]
fn the_fill_is_reported_at_each_level_and_a_full_spool_refuses() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let alerts = Alerts::new();
    ledger.set_down(true);
    let mut config = node.config(10);
    config.retry_after = Duration::from_secs(7);
    let spool = node.open_with(config, spool_key(1), alerts.clone());
    let recorder = spool.recorder();
    assert_eq!(recorder.admit_high_impact(), Admission::Admit);

    assert_eq!(record_many(&node, &recorder, 6), 6);
    wait_until("6 receipts to be written", || spool.status().receipts == 6);
    assert_eq!(spool.status().level, FillLevel::Normal);
    assert_eq!(recorder.admit_high_impact(), Admission::Admit);
    assert_eq!(recorder.admit_backpressure(), Admission::Admit);

    recorder.record(node.receipt(7)).unwrap();
    wait_until("the warning level", || {
        alerts.count(|a| {
            matches!(
                a,
                SpoolAlert::Fill {
                    level: FillLevel::Warning,
                    ..
                }
            )
        }) == 1
    });
    assert_eq!(recorder.admit_high_impact(), Admission::Admit);
    assert_eq!(recorder.admit_backpressure(), Admission::Admit);

    recorder.record(node.receipt(8)).unwrap();
    recorder.record(node.receipt(9)).unwrap();
    wait_until("the critical level", || {
        alerts.count(|a| {
            matches!(
                a,
                SpoolAlert::Fill {
                    level: FillLevel::Critical,
                    ..
                }
            )
        }) == 1
    });
    assert_eq!(recorder.admit_high_impact(), Admission::Admit);
    assert!(matches!(
        recorder.admit_backpressure(),
        Admission::Refuse { .. }
    ));

    recorder.record(node.receipt(10)).unwrap();
    wait_until("the full level", || {
        alerts.count(|a| {
            matches!(
                a,
                SpoolAlert::Fill {
                    level: FillLevel::Full,
                    ..
                }
            )
        }) == 1
    });
    assert_eq!(
        recorder.admit_high_impact(),
        Admission::Refuse {
            retry_after_secs: 7
        }
    );
    assert_eq!(recorder.record(node.receipt(11)), Err(RecordError::Full));
    assert_eq!(spool.status().fill, 10);
    assert_eq!(spool.status().level, FillLevel::Full);

    ledger.set_down(false);
    wait_until("the spool to drain", || spool.status().fill == 0);
    wait_until("the normal level", || {
        alerts.count(|a| {
            matches!(
                a,
                SpoolAlert::Fill {
                    level: FillLevel::Normal,
                    ..
                }
            )
        }) == 1
    });
    assert_eq!(recorder.admit_high_impact(), Admission::Admit);
    recorder.record(node.receipt(11)).unwrap();
    wait_until("the ledger to hold 11 receipts", || {
        ledger.chain_len(&node.stream) == 11
    });
    // Each level was reported once on the way up, in order; on the way down
    // the spool drained faster than the monitor looks, so the levels it saw
    // depend on timing, but each report follows from the one before and the
    // last is normal.
    let levels: Vec<(FillLevel, FillLevel)> = alerts
        .all()
        .into_iter()
        .filter_map(|a| {
            if let SpoolAlert::Fill { level, was, .. } = a {
                Some((level, was))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(
        levels[..3],
        [
            (FillLevel::Warning, FillLevel::Normal),
            (FillLevel::Critical, FillLevel::Warning),
            (FillLevel::Full, FillLevel::Critical),
        ]
    );
    assert_eq!(levels.last().unwrap().0, FillLevel::Normal);
    for pair in levels.windows(2) {
        assert_eq!(pair[1].1, pair[0].0, "{levels:?}");
    }
    assert!(levels.len() <= 6, "{levels:?}");
}

/// `DEP-163`: a checkpoint that waited in the spool through an outage of
/// more than two intervals is marked late by the ledger; one shipped as it
/// was signed is not.
#[test]
fn a_checkpoint_spooled_through_an_outage_is_marked_late_and_a_prompt_one_is_not() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let spool = node.open(1_000);
    let recorder = spool.recorder();
    recorder.record(node.receipt(1)).unwrap();
    wait_until("the ledger to hold 1 receipt", || {
        ledger.chain_len(&node.stream) == 1
    });

    // The first checkpoint is due an interval after the spool opened and
    // ships at once: on time.
    ledger.clock.advance(CHECKPOINT_INTERVAL);
    wait_until("the first checkpoint", || {
        ledger.checkpoints(&node.stream) == 1
    });

    // The ledger goes away for 25 s. The second checkpoint is signed on time
    // and waits in the spool.
    ledger.set_down(true);
    ledger.clock.advance(CHECKPOINT_INTERVAL);
    wait_until("the second checkpoint to be written", || {
        spool.status().checkpoints == 2
    });
    // At 35 s a third is due as well; it may arrive with the second.
    ledger.clock.advance(Duration::from_secs(15));
    ledger.set_down(false);
    wait_until("the second checkpoint to arrive", || {
        ledger.checkpoints(&node.stream) >= 2
    });

    let stored = ledger.ledger.lock().unwrap();
    let checkpoints = &stored.checkpoints_for_instance(&node.stream)[..2];
    assert!(!checkpoints[0].arrived_late);
    assert_eq!(
        checkpoints[0].payload.signed_at,
        T0.plus(CHECKPOINT_INTERVAL)
    );
    assert!(checkpoints[1].arrived_late);
    assert_eq!(
        checkpoints[1].payload.signed_at,
        T0.plus(CHECKPOINT_INTERVAL).plus(CHECKPOINT_INTERVAL)
    );
    assert_eq!(checkpoints[1].received_at, T0.plus(Duration::from_secs(35)));
    for checkpoint in checkpoints {
        assert!(matches!(
            checkpoint.status,
            CheckpointStatus::Countersigned { .. }
        ));
    }
}

/// A delivery cut off half way is not repeated: the shipper asks the ledger
/// where its copy ends and continues from there, so the ledger sees every
/// receipt once, in order.
#[test]
fn a_delivery_cut_off_half_way_continues_from_where_the_ledger_is() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    let alerts = Alerts::new();
    let spool = node.open_observed(1_000, alerts.clone());
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 100), 100);
    wait_until("100 receipts to be written", || {
        spool.status().receipts == 100
    });

    ledger.cut_next_delivery_after(37);
    ledger.set_down(false);
    wait_until("the ledger to hold 100 receipts", || {
        ledger.chain_len(&node.stream) == 100
    });
    wait_until("the spool to drain", || spool.status().fill == 0);
    assert_eq!(ledger.open_gaps(&node.stream), 0);
    // Twice connected: once before the cut, once after.
    assert!(ledger.positions.load(std::sync::atomic::Ordering::SeqCst) >= 2);
    // No receipt was sent twice: the ledger refused nothing, and the shipper
    // never stood refused.
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::LedgerRefused { .. })),
        0
    );
    assert_ne!(spool.status().ledger, LedgerState::Refused);
}

/// A refusal from the ledger stops shipping at the refused entry, which
/// stays in the spool with everything after it, and is reported; shipping
/// resumes when the ledger takes it.
#[test]
fn a_refused_entry_stays_in_the_spool_and_is_retried() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let alerts = Alerts::new();
    ledger.refuse_with(Some("not today"));
    let spool = node.open_observed(1_000, Arc::clone(&alerts));
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 10), 10);
    wait_until("the refusal to be reported", || {
        alerts.count(|a| matches!(a, SpoolAlert::LedgerRefused { .. })) >= 1
    });
    assert_eq!(spool.status().ledger, LedgerState::Refused);
    assert_eq!(ledger.chain_len(&node.stream), 0);
    assert_eq!(spool.status().fill, 10);

    ledger.refuse_with(None);
    wait_until("the ledger to hold 10 receipts", || {
        ledger.chain_len(&node.stream) == 10
    });
    let reason = alerts.all().into_iter().find_map(|a| {
        if let SpoolAlert::LedgerRefused { reason } = a {
            Some(reason)
        } else {
            None
        }
    });
    assert_eq!(reason.as_deref(), Some("not today"));
}

/// `DAT-170`: a copy of the spool is of no use elsewhere. Its files hold no
/// receipt in the clear; it does not open under another key, nor as another
/// stream's spool; a changed byte is damage, not a different receipt.
#[test]
fn a_copy_of_the_spool_opens_only_under_its_key_for_its_stream() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(&node, &recorder, 5), 5);
        wait_until("5 receipts to be written", || spool.status().receipts == 5);
    }

    let files = node.segments();
    assert_eq!(files.len(), 1);
    let bytes = std::fs::read(&files[0]).unwrap();
    for plain in [
        "nexus-symbiote".as_bytes(),
        "spiffe://".as_bytes(),
        "payments-mcp".as_bytes(),
        "issue_refund".as_bytes(),
        "usr_0123456789abcdef".as_bytes(),
        "receipt_hash".as_bytes(),
    ] {
        assert!(
            !bytes.windows(plain.len()).any(|w| w == plain),
            "{} is in the clear",
            String::from_utf8_lossy(plain)
        );
    }

    assert!(matches!(
        read_spool(&node.directory, &node.stream, &spool_key(2)),
        Err(SpoolError::WrongKey)
    ));
    let other = Node::named(&ledger, "other", node.stream.pod_uid.clone());
    assert!(matches!(
        read_spool(&node.directory, &other.stream, &spool_key(1)),
        Err(SpoolError::WrongKey)
    ));
    // Five receipts and the final checkpoint the drop wrote.
    let spooled = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    assert_eq!(receipts_in(&spooled), 5);
    assert_eq!(spooled.len(), 6);

    // One bit of the third frame flipped: damage at that frame, not a
    // different receipt, and not lost silently.
    let mut changed = bytes.clone();
    let third = frame_offsets(&bytes)[2];
    changed[third + 20] ^= 0x01;
    std::fs::write(&files[0], &changed).unwrap();
    let error = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap_err();
    assert!(
        matches!(error, SpoolError::Damaged { first_index: 1, offset } if offset == u64::try_from(third).unwrap()),
        "{error:?}"
    );
}

/// A crash can leave a partly written frame at the end of the last segment.
/// Opening the spool cuts it and continues; reading without repair ignores
/// it. Anything else that does not open is damage.
#[test]
fn a_torn_tail_is_cut_on_the_next_open_and_the_chain_continues() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(&node, &recorder, 3), 3);
        wait_until("3 receipts to be written", || spool.status().receipts == 3);
    }
    let files = node.segments();
    let whole = std::fs::read(&files[0]).unwrap();

    // Three receipts and the final checkpoint the drop wrote, then a frame
    // whose length announces more than there is.
    let mut torn = whole.clone();
    torn.extend_from_slice(&[0, 0, 1, 0, 0xAA, 0xBB]);
    std::fs::write(&files[0], &torn).unwrap();
    let spooled = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    assert_eq!(receipts_in(&spooled), 3);
    assert_eq!(spooled.len(), 4);
    // Zeros where a write did not land.
    let mut zeros = whole.clone();
    zeros.extend_from_slice(&[0u8; 300]);
    std::fs::write(&files[0], &zeros).unwrap();
    let spooled = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    assert_eq!(receipts_in(&spooled), 3);
    assert_eq!(spooled.len(), 4);

    ledger.set_down(false);
    let spool = node.open(100);
    assert_eq!(
        std::fs::metadata(&files[0]).unwrap().len(),
        u64::try_from(whole.len()).unwrap()
    );
    let recorder = spool.recorder();
    recorder.record(node.receipt(4)).unwrap();
    wait_until("the ledger to hold 4 receipts", || {
        ledger.chain_len(&node.stream) == 4
    });
    drop(spool);

    // A frame in the middle that does not open is not a crash's doing.
    let mut damaged = std::fs::read(&files[0]).unwrap();
    let second = frame_offsets(&damaged)[1];
    damaged[second + 30] ^= 0x80;
    std::fs::write(&files[0], &damaged).unwrap();
    assert!(matches!(
        read_spool(&node.directory, &node.stream, &spool_key(1)),
        Err(SpoolError::Damaged { first_index: 1, .. })
    ));
    assert!(matches!(
        node.try_open_with(
            node.config(100),
            spool_key(1),
            Arc::clone(&node.audit_key),
            Arc::new(NoObserver)
        ),
        Err(SpoolError::Damaged { first_index: 1, .. })
    ));
}

/// A batch can carry the file more than a full frame past its rotation
/// threshold. Recovery must still read the batch in full and in order.
#[test]
fn recovery_accepts_a_batch_that_overshoots_the_threshold_by_many_frames() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    ledger.clock.advance(Duration::from_millis(1));
    let key = ledger.enrol(&node.sa_name, node.stream.pod_uid.clone(), ledger.now());
    let signer = HeldSigner::new(key);
    node.audit_key = signer.clone();
    ledger.set_down(true);
    let mut config = node.config(1024);
    config.segment_bytes = tatarus_receipt_spool::MIN_SEGMENT_BYTES;
    config.batch_receipts = 512;
    let spool = node.open_with(config.clone(), spool_key(1), Arc::new(NoObserver));
    // At most one group can enter the signer before release, so one of
    // the first two groups must contain at least 256 receipts.
    signer.hold(true);
    let accepted = record_many(&node, &spool.recorder(), 512);
    signer.hold(false);
    assert_eq!(accepted, 512);
    wait_until("the complete batch to reach disk", || {
        spool.status().receipts == 512
    });
    drop(spool);
    assert!(node.segments().iter().any(|path| {
        std::fs::metadata(path).unwrap().len() > config.segment_bytes.saturating_add(128 * 1024 + 4)
    }));
    let entries = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    let sequences: Vec<_> = entries
        .iter()
        .filter_map(|entry| match entry {
            Spooled::Receipt(receipt) => Some(seq_of(receipt)),
            Spooled::Checkpoint(_) => None,
        })
        .collect();
    assert_eq!(sequences, (1..=512).collect::<Vec<_>>());
    let reopened = node.open_with(config, spool_key(1), Arc::new(NoObserver));
    assert_eq!(reopened.status().receipts, 512);
}

/// Small segments: the writer starts new segment files as it goes, the
/// shipper deletes the ones the ledger holds, and only the live end is kept.
#[test]
fn delivered_segments_are_deleted_and_the_chain_continues_across_them() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    let mut config = node.config(10_000);
    config.segment_bytes = 64 * 1024;
    config.batch_receipts = 16;
    let spool = node.open_with(config, spool_key(1), Arc::new(NoObserver));
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 600), 600);
    wait_until("600 receipts to be written", || {
        spool.status().receipts == 600
    });
    let segments = node.segments().len();
    assert!(segments >= 4, "{segments} segments");

    ledger.set_down(false);
    wait_until("the ledger to hold 600 receipts", || {
        ledger.chain_len(&node.stream) == 600
    });
    wait_until("the spool to drain", || spool.status().fill == 0);
    wait_until("the delivered segments to go", || {
        node.segments().len() == 1
    });
    assert_eq!(ledger.open_gaps(&node.stream), 0);

    // The chain continues after the deleted segments.
    assert_eq!(record_many(&node, &recorder, 10), 10);
    wait_until("the ledger to hold 610 receipts", || {
        ledger.chain_len(&node.stream) == 610
    });
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 610);
}

/// A node that comes back with a new audit key continues the chain from the
/// spool's end: the ledger takes the new key as a rotation, and the receipts
/// keep their numbering.
#[test]
fn a_new_audit_key_continues_the_chain_after_a_flushed_shutdown() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(&node, &recorder, 7), 7);
        let report = spool.shutdown(PATIENCE);
        assert!(report.flushed, "{report:?}");
    }
    assert_eq!(ledger.checkpoints(&node.stream), 1);

    ledger.clock.advance(Duration::from_secs(1));
    node.rotate_key();
    let spool = node.open(100);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 3), 3);
    wait_until("the ledger to hold 10 receipts", || {
        ledger.chain_len(&node.stream) == 10
    });
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 10);
    assert_eq!(ledger.checkpoints(&node.stream), 2);
    let stored = ledger.ledger.lock().unwrap();
    let last = stored.checkpoints_for_instance(&node.stream)[1].clone();
    assert_eq!(last.payload.tree_size, 10);
    assert_eq!(last.payload.checkpoint_seq, 2);
    assert!(matches!(
        last.status,
        CheckpointStatus::Countersigned { .. }
    ));
}

/// A node that crashed with undelivered entries and comes back with a new
/// audit key cannot deliver them: the spool refuses to open until the ledger
/// holds every receipt, which an operator achieves by reading the spool and
/// recovering the ledger's gap from it. Then the spool opens, drops the old
/// key's checkpoint the ledger will never take, and the chain continues
/// under the new key with the ledger's checkpoint count.
#[test]
fn a_backlog_of_an_earlier_key_is_refused_until_the_ledger_holds_its_receipts() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(&node, &recorder, 4), 4);
        wait_until("the ledger to hold 4 receipts", || {
            ledger.chain_len(&node.stream) == 4
        });
        ledger.set_down(true);
        assert_eq!(record_many(&node, &recorder, 2), 2);
        wait_until("6 receipts to be written", || spool.status().receipts == 6);
        // Dropped without a flush: a crash.
    }
    ledger.mark_disconnected(&node.stream);
    ledger.set_down(false);
    ledger.clock.advance(Duration::from_secs(1));
    node.rotate_key();

    // Every entry of the old key still in the spool: the four delivered
    // receipts, whose segment was not yet deleted, the two undelivered ones,
    // and the final checkpoint the drop wrote. With the ledger unreachable,
    // the spool cannot tell whether they are a backlog, and says so.
    ledger.set_down(true);
    let refused = open_refused(&node);
    assert!(
        matches!(refused, SpoolError::LedgerUnavailable { entries: 7 }),
        "{refused:?}"
    );
    ledger.set_down(false);
    let refused = open_refused(&node);
    assert!(
        matches!(refused, SpoolError::Backlog { entries: 7 }),
        "{refused:?}"
    );
    assert_eq!(ledger.open_gaps(&node.stream), 1);

    // The operator reads the spool and gives the ledger the receipts after
    // the last one it holds.
    let spooled = recover_backlog(&ledger, &node);
    assert_eq!(receipts_in(&spooled), 6);
    assert_eq!(ledger.open_gaps(&node.stream), 0);
    assert_eq!(ledger.chain_len(&node.stream), 6);
    assert_eq!(ledger.checkpoints(&node.stream), 0);
    let now = ledger.now();

    // The old key's checkpoint cannot be delivered: the ledger takes
    // checkpoints only under the active key.
    let old_checkpoint = spooled
        .iter()
        .find_map(|entry| match entry {
            Spooled::Checkpoint(checkpoint) => Some(checkpoint.clone()),
            Spooled::Receipt(_) => None,
        })
        .unwrap();
    assert!(
        ledger
            .ledger
            .lock()
            .unwrap()
            .submit_checkpoint(&old_checkpoint, &ledger.world.roots, &ledger.world.km, now)
            .is_err()
    );

    // Now the spool opens: the receipts are held, the checkpoint is dropped,
    // and the chain goes on with the new key, numbering checkpoints from the
    // ledger's count.
    let spool = node.open(100);
    assert_eq!(node.segments().len(), 1);
    assert_eq!(spool.status().receipts, 6);
    assert_eq!(spool.status().checkpoints, 0);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 2), 2);
    wait_until("the ledger to hold 8 receipts", || {
        ledger.chain_len(&node.stream) == 8
    });
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 8);
    assert_eq!(ledger.checkpoints(&node.stream), 1);
    let stored = ledger.ledger.lock().unwrap();
    let checkpoint = stored.checkpoints_for_instance(&node.stream)[0].clone();
    assert_eq!(checkpoint.payload.checkpoint_seq, 1);
    assert_eq!(checkpoint.payload.tree_size, 8);
    assert!(matches!(
        checkpoint.status,
        CheckpointStatus::Countersigned { .. }
    ));
}

/// The operator's step by hand after a crash and a new key: reads the spool
/// and gives the ledger the receipts after the last one it holds. Returns
/// what the spool held.
fn recover_backlog(ledger: &Ledger, node: &Node) -> Vec<Spooled> {
    let spooled = read_spool(&node.directory, &node.stream, &spool_key(1)).unwrap();
    let held = ledger.chain_len(&node.stream);
    let receipts: Vec<_> = spooled
        .iter()
        .filter_map(|entry| match entry {
            Spooled::Receipt(receipt) if seq_of(receipt) > held => Some(receipt.clone()),
            Spooled::Receipt(_) | Spooled::Checkpoint(_) => None,
        })
        .collect();
    assert!(!receipts.is_empty());
    let now = ledger.now();
    ledger
        .ledger
        .lock()
        .unwrap()
        .recover_spool_gap_instance(&node.stream, &receipts, &ledger.world.roots, now)
        .unwrap();
    spooled
}

/// Opens the spool with the node's current key and no observer, expecting a
/// refusal.
fn open_refused(node: &Node) -> SpoolError {
    node.try_open_with(
        node.config(100),
        spool_key(1),
        Arc::clone(&node.audit_key),
        Arc::new(NoObserver),
    )
    .err()
    .unwrap()
}

/// A crash with undelivered entries, then a new key and the operator's
/// recovery: the spool is left where `open` with the new key will compact it.
fn crashed_backlog_recovered(ledger: &Arc<Ledger>, node: &mut Node) {
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(node, &recorder, 4), 4);
        wait_until("the ledger to hold 4 receipts", || {
            ledger.chain_len(&node.stream) == 4
        });
        ledger.set_down(true);
        assert_eq!(record_many(node, &recorder, 2), 2);
        wait_until("6 receipts to be written", || spool.status().receipts == 6);
    }
    ledger.mark_disconnected(&node.stream);
    ledger.set_down(false);
    ledger.clock.advance(Duration::from_secs(1));
    node.rotate_key();
    recover_backlog(ledger, node);
    assert_eq!(ledger.chain_len(&node.stream), 6);
}

/// Compaction writes the new segment before it removes the old ones. A crash
/// between the two leaves both on disk: the next `open` reads the old
/// segments, accepts the new header as their chain with its checkpoints
/// resumed, and compacts again. Nothing is reported as damage.
#[test]
fn a_crash_between_compaction_and_the_removal_of_the_old_segments_is_recovered() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    crashed_backlog_recovered(&ledger, &mut node);

    // A copy of the segments as the crash left them.
    let aside = tempfile::TempDir::new().unwrap();
    let old: Vec<_> = node
        .segments()
        .into_iter()
        .map(|path| {
            let copy = aside.path().join(path.file_name().unwrap());
            std::fs::copy(&path, &copy).unwrap();
            (path, copy)
        })
        .collect();
    assert!(!old.is_empty());
    {
        let spool = node.open(100);
        assert_eq!(node.segments().len(), 1);
        drop(spool);
    }
    // The old segments come back next to the compacted one.
    for (path, copy) in &old {
        assert!(!path.exists());
        std::fs::copy(copy, path).unwrap();
    }
    assert!(node.segments().len() > 1);

    assert!(
        read_spool(&node.directory, &node.stream, &spool_key(1)).is_ok(),
        "the spool reads back"
    );
    let spool = node.open(100);
    assert_eq!(node.segments().len(), 1);
    assert_eq!(spool.status().receipts, 6);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 1), 1);
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(ledger.chain_len(&node.stream), 7);
}

/// A node whose clock, when it comes back with a new key, reads earlier than
/// the last checkpoint the ledger holds signs its next checkpoint no earlier
/// than that one: the ledger would refuse a step back in time for good, and
/// every receipt after it would be stuck behind it.
#[test]
fn a_node_whose_clock_is_behind_the_ledgers_last_checkpoint_resumes_after_it() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(&node, &recorder, 2), 2);
        ledger.clock.advance(Duration::from_secs(20));
        let report = spool.shutdown(PATIENCE);
        assert!(report.flushed, "{report:?}");
    }
    assert_eq!(ledger.checkpoints(&node.stream), 1);
    // The node's clock is stepped back ten seconds. A crash leaves two
    // undelivered receipts, and the node comes back with a new key.
    ledger.clock.set(T0.plus(Duration::from_secs(10)));
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        ledger.set_down(true);
        assert_eq!(record_many(&node, &recorder, 2), 2);
        wait_until("4 receipts to be written", || spool.status().receipts == 4);
    }
    ledger.mark_disconnected(&node.stream);
    ledger.set_down(false);
    // The new key is enrolled a second after the old key's last receipt,
    // still ten seconds behind the ledger's last checkpoint.
    ledger.clock.advance(Duration::from_secs(1));
    node.rotate_key();
    recover_backlog(&ledger, &node);

    let spool = node.open(100);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 1), 1);
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(ledger.checkpoints(&node.stream), 2);
    let stored = ledger.ledger.lock().unwrap();
    let checkpoints = stored.checkpoints_for_instance(&node.stream);
    assert_eq!(checkpoints[1].payload.checkpoint_seq, 2);
    assert_eq!(checkpoints[1].payload.tree_size, 5);
    assert!(checkpoints[1].payload.signed_at >= checkpoints[0].payload.signed_at);
}

/// `OBS-064`: a spool that is full when it is shut down still writes its
/// final checkpoint, in the one place beyond the capacity kept for it, so
/// that the stream is closed as flushed only with its end covered.
#[test]
fn a_full_spool_still_writes_its_final_checkpoint_at_shutdown() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    let spool = node.open(3);
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 3), 3);
    wait_until("3 receipts to be written", || spool.status().receipts == 3);
    assert_eq!(spool.status().level, FillLevel::Full);
    assert!(matches!(
        recorder.record(node.receipt(99)),
        Err(RecordError::Full)
    ));

    ledger.set_down(false);
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 3);
    assert_eq!(ledger.checkpoints(&node.stream), 1);
    let stored = ledger.ledger.lock().unwrap();
    let checkpoint = stored.checkpoints_for_instance(&node.stream)[0].clone();
    assert_eq!(checkpoint.payload.tree_size, 3);
}

#[test]
fn a_signer_panic_counts_the_unpublished_batch_and_queue_once() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    ledger.clock.advance(Duration::from_millis(1));
    let key = ledger.enrol(&node.sa_name, node.stream.pod_uid.clone(), ledger.now());
    let signer = HeldSigner::new(key);
    node.audit_key = signer.clone();
    let alerts = Alerts::new();
    let mut config = node.config(100);
    config.batch_receipts = 1;
    ledger.set_down(true);
    let spool = node.open_with(config, spool_key(1), alerts.clone());
    let recorder = spool.recorder();
    recorder.record(node.receipt(1)).unwrap();
    wait_until("one durable receipt", || spool.status().receipts == 1);

    // One receipt in the signer, two waiting behind it. The durable prefix
    // is still awaiting delivery and must not be included in the loss.
    signer.hold(true);
    let accepted = record_many(&node, &recorder, 3);
    signer.panic_on_release();
    assert_eq!(accepted, 3);
    wait_until("writer failure", || {
        matches!(recorder.admit_high_impact(), Admission::Refuse { .. })
    });
    assert_eq!(recorder.record(node.receipt(5)), Err(RecordError::Failed));
    ledger.set_down(false);
    let report = spool.shutdown(PATIENCE);
    assert_eq!(report.lost, 3);
    assert_eq!(report.receipts, 1);
    assert_eq!(report.undelivered, 0);
    assert!(!report.flushed);
    assert_eq!(ledger.chain_len(&node.stream), 1);
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::WriterFailed { .. })),
        1
    );
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::ReceiptsLost { .. })),
        1
    );
    assert!(
        alerts
            .all()
            .contains(&SpoolAlert::ReceiptsLost { count: 3 })
    );
}

/// The writer's ordinary failure path: the signer answers with an error
/// where the test above has it panic. The loss is counted once, each alert is
/// raised once, and the places the lost receipts held in the spool go back,
/// so the shutdown does not report an entry that was never written.
#[test]
fn a_signer_error_counts_the_unpublished_batch_and_queue_once() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    ledger.clock.advance(Duration::from_millis(1));
    let key = ledger.enrol(&node.sa_name, node.stream.pod_uid.clone(), ledger.now());
    let signer = HeldSigner::new(key);
    node.audit_key = signer.clone();
    let alerts = Alerts::new();
    let mut config = node.config(100);
    config.batch_receipts = 1;
    ledger.set_down(true);
    let spool = node.open_with(config, spool_key(1), alerts.clone());
    let recorder = spool.recorder();
    recorder.record(node.receipt(1)).unwrap();
    wait_until("one durable receipt", || spool.status().receipts == 1);

    // One receipt in the signer, two waiting behind it. The durable prefix
    // is still awaiting delivery and must not be included in the loss.
    signer.hold(true);
    let accepted = record_many(&node, &recorder, 3);
    signer.fail_on_release();
    assert_eq!(accepted, 3);
    wait_until("writer failure", || {
        matches!(recorder.admit_high_impact(), Admission::Refuse { .. })
    });
    assert_eq!(recorder.record(node.receipt(5)), Err(RecordError::Failed));
    ledger.set_down(false);
    let report = spool.shutdown(PATIENCE);
    assert_eq!(report.lost, 3);
    assert_eq!(report.receipts, 1);
    assert_eq!(report.undelivered, 0);
    assert!(!report.flushed);
    assert_eq!(ledger.chain_len(&node.stream), 1);
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::WriterFailed { .. })),
        1
    );
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::ReceiptsLost { .. })),
        1
    );
    assert!(
        alerts
            .all()
            .contains(&SpoolAlert::ReceiptsLost { count: 3 })
    );
}

#[test]
fn a_signer_panic_on_the_final_checkpoint_loses_no_durable_receipts() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);
    ledger.clock.advance(Duration::from_millis(1));
    let key = ledger.enrol(&node.sa_name, node.stream.pod_uid.clone(), ledger.now());
    let signer = HeldSigner::new(key);
    node.audit_key = signer.clone();
    let alerts = Alerts::new();
    let spool = node.open_observed(100, alerts.clone());
    spool.recorder().record(node.receipt(1)).unwrap();
    wait_until("one durable receipt", || spool.status().receipts == 1);
    signer.panic_on_release();
    let report = spool.shutdown(PATIENCE);
    assert!(!report.flushed);
    assert_eq!(report.lost, 0);
    assert_eq!(report.undelivered, 0);
    assert_eq!(ledger.chain_len(&node.stream), 1);
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::WriterFailed { .. })),
        1
    );
    assert_eq!(
        alerts.count(|a| matches!(a, SpoolAlert::ReceiptsLost { .. })),
        0
    );
}

/// An observer the node supplies that panics. The spool's thread ends, and
/// the end is recorded: a shutdown or a drop returns instead of waiting for
/// the thread for ever.
struct PanickingObserver;

impl tatarus_receipt_spool::SpoolObserver for PanickingObserver {
    fn alert(&self, alert: &SpoolAlert) {
        if matches!(alert, SpoolAlert::LedgerUnreachable) {
            panic!("the observer panics on purpose");
        }
    }
}

#[test]
fn a_panic_on_a_spool_thread_does_not_hang_the_shutdown() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    ledger.set_down(true);
    let spool = node.open_with(node.config(100), spool_key(1), Arc::new(PanickingObserver));
    let recorder = spool.recorder();
    assert_eq!(record_many(&node, &recorder, 2), 2);
    wait_until("2 receipts to be written", || spool.status().receipts == 2);
    // The shipper met the unreachable ledger, told the observer, and died.
    let started = Instant::now();
    let report = spool.shutdown(Duration::from_secs(2));
    assert!(started.elapsed() < Duration::from_secs(10));
    assert!(!report.flushed, "{report:?}");
    // The two receipts and the final checkpoint the shutdown wrote.
    assert_eq!(report.undelivered, 3);
}

/// A spool whose ledger holds more than the spool wrote is not continued:
/// something else wrote to the ledger as this stream, or the spool is not
/// the one the ledger knows. Nothing is shipped and the divergence is
/// reported.
#[test]
fn a_ledger_that_is_ahead_of_the_spool_is_reported_and_not_continued() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    {
        let spool = node.open(100);
        let recorder = spool.recorder();
        assert_eq!(record_many(&node, &recorder, 3), 3);
        let report = spool.shutdown(PATIENCE);
        assert!(report.flushed, "{report:?}");
    }
    // A fresh directory for the same stream: its chain starts from nothing,
    // while the ledger holds three receipts.
    let fresh = tempfile::TempDir::new().unwrap();
    let alerts = Alerts::new();
    let mut config = node.config(100);
    config.directory = fresh.path().join("spool");
    let spool = node.open_with(config, spool_key(1), alerts.clone());
    let recorder = spool.recorder();
    recorder.record(node.receipt(1)).unwrap();
    wait_until("the divergence to be reported", || {
        alerts.count(|a| matches!(a, SpoolAlert::LedgerDiverged { .. })) >= 1
    });
    assert_eq!(spool.status().ledger, LedgerState::Diverged);
    assert_eq!(ledger.chain_len(&node.stream), 3);
    assert!(matches!(
        alerts.all()[0],
        SpoolAlert::LedgerDiverged {
            ledger_receipts: 3,
            spool_receipts: 0 | 1
        }
    ));
}

/// What the ledger would refuse is refused at the door, so that one bad
/// receipt cannot stop every receipt after it: another stream's receipt, one
/// dated before the spool opened, one too far ahead, one with the wrong
/// schema.
#[test]
fn a_receipt_the_ledger_would_refuse_is_refused_before_it_joins_the_chain() {
    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let other = Node::named(&ledger, "other", None);
    let spool = node.open(100);
    let recorder = spool.recorder();

    assert_eq!(
        recorder.record(other.receipt(1)),
        Err(RecordError::Invalid),
        "another stream"
    );
    assert_eq!(
        recorder.record(node.receipt_at(1, T0.minus(Duration::from_millis(1)))),
        Err(RecordError::Invalid),
        "before the spool opened"
    );
    assert_eq!(
        recorder.record(node.receipt_at(1, T0.plus(Duration::from_secs(61)))),
        Err(RecordError::Invalid),
        "too far ahead"
    );
    let mut wrong_schema = node.receipt(1);
    wrong_schema.schema = "nexus-symbiote/runtime-receipt/v0".to_owned();
    assert_eq!(recorder.record(wrong_schema), Err(RecordError::Invalid));
    let mut unlabelled = node.receipt(1);
    unlabelled.mode = tatarus_core::EnforcementMode::Middleware;
    assert_eq!(recorder.record(unlabelled), Err(RecordError::Invalid));

    // Within the skew, and with the number the caller gave ignored.
    let mut numbered = node.receipt_at(1, T0.plus(Duration::from_secs(60)));
    numbered.seq = 999;
    recorder.record(numbered).unwrap();
    wait_until("the ledger to hold 1 receipt", || {
        ledger.chain_len(&node.stream) == 1
    });
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
}

/// A spool directory is one process's: a second opener is refused while the
/// first runs, and a directory that others can read is not used.
#[test]
fn the_directory_is_locked_and_must_be_private() {
    use std::os::unix::fs::PermissionsExt;

    let ledger = Ledger::new();
    let node = Node::new(&ledger);
    let spool = node.open(100);
    assert!(matches!(
        node.try_open_with(
            node.config(100),
            spool_key(1),
            Arc::clone(&node.audit_key),
            Arc::new(NoObserver)
        ),
        Err(SpoolError::InUse)
    ));
    assert!(matches!(
        read_spool(&node.directory, &node.stream, &spool_key(1)),
        Err(SpoolError::InUse)
    ));
    drop(spool);

    let mode = std::fs::metadata(&node.directory)
        .unwrap()
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(mode, 0o700);
    std::fs::set_permissions(&node.directory, std::fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        read_spool(&node.directory, &node.stream, &spool_key(1)),
        Err(SpoolError::InsecurePermissions)
    ));
    assert!(matches!(
        node.try_open_with(
            node.config(100),
            spool_key(1),
            Arc::clone(&node.audit_key),
            Arc::new(NoObserver)
        ),
        Err(SpoolError::InsecurePermissions)
    ));
}

/// Regression: if a checkpoint already matched `self.chain.receipts()` and one more
/// receipt arrives in the same writer batch as `Stop`, shutdown must still emit a
/// closing checkpoint covering the new receipt.
#[test]
fn shutdown_emits_closing_checkpoint_covering_final_receipt_in_same_batch() {
    let ledger = Ledger::new();
    let mut node = Node::new(&ledger);

    // First session records 1 receipt and shuts down cleanly, persisting checkpoint #1
    // at tree_size == 1.
    {
        let spool = node.open(100);
        spool.recorder().record(node.receipt(1)).unwrap();
        let report = spool.shutdown(PATIENCE);
        assert!(report.flushed, "{report:?}");
        assert_eq!(report.receipts, 1);
    }
    assert_eq!(ledger.checkpoints(&node.stream), 1);

    // Advance the clock and rotate the audit key to resume after a flushed-closed stream.
    // Reopened state has `self.chain.receipts() == 1` and `last_checkpoint_size == Some(1)`.
    // Queue receipt #2 and immediately shut down so the writer can drain receipt #2
    // and Stop in the same batch; the closing checkpoint must cover tree_size == 2.
    ledger.clock.advance(Duration::from_secs(1));
    node.rotate_key();
    let mut config = node.config(100);
    config.batch_receipts = 64;
    let spool = node.open_with(config, spool_key(1), Arc::new(NoObserver));
    spool.recorder().record(node.receipt(2)).unwrap();
    let report = spool.shutdown(PATIENCE);
    assert!(report.flushed, "{report:?}");
    assert_eq!(report.receipts, 2);

    let stored = ledger.ledger.lock().unwrap();
    let checkpoints = stored.checkpoints_for_instance(&node.stream);
    let last = checkpoints.last().expect("closing checkpoint must exist");
    assert_eq!(
        last.payload.tree_size, 2,
        "closing checkpoint must cover the final receipt drained with Stop"
    );
}

/// How many of the entries are receipts.
fn receipts_in(spooled: &[Spooled]) -> usize {
    spooled
        .iter()
        .filter(|entry| matches!(entry, Spooled::Receipt(_)))
        .count()
}

/// The sequence number of a receipt the spool wrote.
fn seq_of(receipt: &tatarus_audit_ledger::SignedReceipt) -> u64 {
    let payload: tatarus_audit_ledger::ReceiptEnvelopePayload =
        parse_as(&receipt.envelope.payload, &Limits::new(64 * 1024, 16, 4096)).unwrap();
    payload.body.seq
}

/// The byte offsets of the frames in a segment file.
fn frame_offsets(bytes: &[u8]) -> Vec<usize> {
    let mut offsets = Vec::new();
    let mut at = 0usize;
    while let Some(prefix) = bytes.get(at..at.saturating_add(4)).filter(|p| p.len() == 4) {
        offsets.push(at);
        let length = usize::try_from(u32::from_be_bytes(prefix.try_into().unwrap())).unwrap();
        at = at.saturating_add(4).saturating_add(length);
    }
    offsets
}
