//! Regression tests for defects found in review. Each test fails on the code
//! as it was before the fix it names.

use std::future::Future;
use std::task::{Context, Poll, Waker};

use tatarus_core::KeyCustody;
use tatarus_core::UnixMillis;
use tatarus_wal::framed::{FramedLog, FramedLogOptions, LogError};
use tatarus_wal::statement::Statement;
use tatarus_wal::store::default_log_options;
use tatarus_wal::{VerifiedRecord, WalStore};
use tempfile::TempDir;

use crate::common::{NOW, PATIENCE, Pki, engine, intent, op};

struct World {
    pki: Pki,
    engine: crate::common::Node,
}

fn world() -> World {
    let pki = Pki::new(KeyCustody::Hardware);
    let engine = pki.node(&engine());
    World { pki, engine }
}

impl World {
    fn intent(&self, n: u8) -> VerifiedRecord {
        self.verified_at(n, NOW)
    }

    fn verified_at(&self, n: u8, time: UnixMillis) -> VerifiedRecord {
        self.pki
            .verified(&self.engine, &Statement::Intent(intent(&engine(), n, time)))
    }
}

/// Polls `future` once and then drops it, as a request timeout or a closed
/// connection drops a handler that is waiting for the disk.
fn poll_once_then_drop<F: Future>(future: F) {
    let mut future = std::pin::pin!(future);
    let mut cx = Context::from_waker(Waker::noop());
    assert!(
        matches!(future.as_mut().poll(&mut cx), Poll::Pending),
        "the future must still be waiting when it is dropped"
    );
}

async fn until_last_position(store: &WalStore, position: u64) {
    tokio::time::timeout(PATIENCE, async {
        while store.last_position() < position {
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
}

// ---- A request that is abandoned while its record is being written --------

#[tokio::test]
async fn an_append_that_is_abandoned_mid_write_is_still_indexed_and_a_retry_writes_nothing() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = WalStore::open(&dir.path().join("wal"), default_log_options()).unwrap();
    let record = w.intent(1);

    // The first poll hands the record to the log's writer. Dropping the
    // future then is what a request timeout or a client that hangs up does.
    poll_once_then_drop(store.append(&record));
    until_last_position(&store, 1).await;

    // The record is on disk, so the store must know it.
    let retry = store.append(&record).await.unwrap();
    assert!(retry.duplicate, "the retry wrote the record a second time");
    assert_eq!(retry.position, 1);
    assert_eq!(store.last_position(), 1, "the retry wrote a second copy");
    assert_eq!(store.position_of(&record.digest()), Some(1));
    assert_eq!(store.positions_for_operation(&op(1)), vec![1]);
}

#[tokio::test]
async fn an_abandoned_append_still_holds_its_claim_so_a_contradicting_statement_is_refused() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = WalStore::open(&dir.path().join("wal"), default_log_options()).unwrap();
    poll_once_then_drop(store.append(&w.intent(1)));
    until_last_position(&store, 1).await;
    // The same operation and a different statement: a contradiction.
    let other = w.verified_at(1, NOW.plus(std::time::Duration::from_secs(1)));
    assert!(matches!(
        store.append(&other).await,
        Err(tatarus_wal::StoreError::Conflict { .. })
    ));
    assert_eq!(store.last_position(), 1);
}

// ---- Two openers of one log directory --------------------------------------

#[tokio::test]
async fn a_log_directory_that_is_open_cannot_be_opened_a_second_time() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let options = FramedLogOptions::default();
    let (first, _) = FramedLog::open(&path, options, &mut |_, _| {}).unwrap();
    first.append(vec![1, 2, 3]).await.unwrap();
    let refused = FramedLog::open(&path, options, &mut |_, _| {}).unwrap_err();
    assert!(matches!(refused, LogError::InUse), "{refused}");
    // The first is unharmed.
    first.append(vec![4]).await.unwrap();
    drop(first);
    // Once it is closed the directory can be opened again.
    let mut seen = 0_u64;
    let (_second, report) = FramedLog::open(&path, options, &mut |_, _| seen += 1).unwrap();
    assert_eq!((report.records, seen), (2, 2));
}

// ---- Reading from the middle of a long segment ------------------------------

/// A segment remembers where every 256th frame starts, so that a read does
/// not scan it from the top. Nothing else exercises that index: every other
/// test keeps its records inside the first 256.
#[tokio::test]
async fn a_read_from_the_middle_of_a_long_segment_returns_the_records_at_those_positions() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let options = FramedLogOptions::default();
    let total: u64 = 700;
    let record = |seq: u64| seq.to_le_bytes().repeat(usize::try_from(seq % 7).unwrap() + 1);
    let (log, _) = FramedLog::open(&path, options, &mut |_, _| {}).unwrap();
    for seq in 1..=total {
        assert_eq!(log.append(record(seq)).await.unwrap(), seq);
    }
    let check = |log: FramedLog| async move {
        for from in [1, 2, 255, 256, 257, 258, 511, 512, 513, 514, 699, 700, 701] {
            let entries = log.read(from, 5, usize::MAX).await.unwrap();
            let seqs: Vec<u64> = entries.iter().map(|e| e.seq).collect();
            let expected: Vec<u64> = (from..=total).take(5).collect();
            assert_eq!(seqs, expected, "reading from {from}");
            for entry in &entries {
                assert_eq!(entry.bytes, record(entry.seq), "record {}", entry.seq);
            }
        }
        log
    };
    // While the segment is the active one, and again after a reopen has
    // rebuilt the index by scanning it.
    let log = check(log).await;
    drop(log);
    let (log, report) = FramedLog::open(&path, options, &mut |_, _| {}).unwrap();
    assert_eq!(report.segments, 1);
    check(log).await;
}
