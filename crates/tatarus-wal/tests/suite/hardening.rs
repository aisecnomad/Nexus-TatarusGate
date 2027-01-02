//! Regression tests for defects found in review. Each test fails on the code
//! as it was before the fix it names.

use std::future::Future;
use std::task::{Context, Poll, Waker};

use proptest::prelude::*;
use tatarus_core::KeyCustody;
use tatarus_core::UnixMillis;
use tatarus_wal::framed::{FRAME_HEADER_LEN, FramedLog, FramedLogOptions, LogError};
use tatarus_wal::statement::Statement;
use tatarus_wal::store::default_log_options;
use tatarus_wal::{StatementKind, VerifiedRecord, WalRecord, WalStore};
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
    let record = |seq: u64| {
        seq.to_le_bytes()
            .repeat(usize::try_from(seq % 7).unwrap() + 1)
    };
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

// ---- The rotation boundary ----------------------------------------------------

/// A segment may be filled to exactly its limit and not past it.
#[tokio::test]
async fn a_segment_is_filled_to_its_limit_before_the_log_rotates() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let frame = u64::try_from(FRAME_HEADER_LEN).unwrap() + 10;
    let options = FramedLogOptions {
        max_segment_bytes: frame * 2,
        max_record_bytes: 10,
    };
    let (log, _) = FramedLog::open(&path, options, &mut |_, _| {}).unwrap();
    for seq in 1..=3_u64 {
        assert_eq!(log.append(vec![9; 10]).await.unwrap(), seq);
    }
    let sizes: Vec<u64> = {
        let mut files: Vec<_> = std::fs::read_dir(&path)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files
            .iter()
            .map(|f| std::fs::metadata(f).unwrap().len())
            .collect()
    };
    assert_eq!(sizes, vec![frame * 2, frame]);
}

// ---- Hostile bytes ------------------------------------------------------------

/// Reaching this call means the parser returned instead of panicking. Which
/// answer it gave is not the question here, so the answer is dropped.
fn answered<T, E>(result: Result<T, E>) {
    drop(result);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// Whatever the bytes are, reading them as a stored record or as the
    /// payload of any kind of statement returns an answer and does not panic.
    #[test]
    fn arbitrary_bytes_are_refused_or_read_and_never_panic(
        bytes in proptest::collection::vec(any::<u8>(), 0..2048),
    ) {
        answered(WalRecord::from_stored_bytes(&bytes));
        for kind in StatementKind::ALL {
            answered(Statement::parse(kind, &bytes));
        }
    }

    /// Bytes that resemble a statement more closely: JSON objects with the
    /// right member names and arbitrary values.
    #[test]
    fn json_that_looks_like_a_statement_never_panics(
        a in "[ -~]{0,40}",
        b in any::<i64>(),
        c in any::<bool>(),
    ) {
        let text = format!(
            r#"{{"operation_id":"{a}","node":"{a}","time":{b},"high_impact":{c},"outcome":"{a}","jti":"{a}"}}"#
        );
        for kind in StatementKind::ALL {
            answered(Statement::parse(kind, text.as_bytes()));
        }
    }
}

// ---- Readers while writers rotate the log -----------------------------------------

/// Readers that run while several writers append across many small segments
/// see only whole, consecutive, final records, and never an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_readers_see_only_whole_consecutive_records_while_writers_rotate() {
    let dir = TempDir::new().unwrap();
    let options = FramedLogOptions {
        max_segment_bytes: 600,
        max_record_bytes: 64,
    };
    let (log, _) = FramedLog::open(&dir.path().join("log"), options, &mut |_, _| {}).unwrap();
    let writers = 4_u8;
    let per_writer = 60_u8;
    let done = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));

    let mut tasks = Vec::new();
    for w in 0..writers {
        let log = log.clone();
        let done = done.clone();
        tasks.push(tokio::spawn(async move {
            for i in 0..per_writer {
                log.append(vec![w, i, w ^ i, 7, 7, 7]).await.unwrap();
            }
            done.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }));
    }
    let reader = {
        let log = log.clone();
        let done = done.clone();
        tokio::spawn(async move {
            let mut seen: Vec<(u64, Vec<u8>)> = Vec::new();
            let mut from = 1_u64;
            loop {
                let finished =
                    done.load(std::sync::atomic::Ordering::SeqCst) == usize::from(writers);
                let entries = log.read(from, 7, usize::MAX).await.unwrap();
                for (offset, entry) in entries.iter().enumerate() {
                    assert_eq!(entry.seq, from + u64::try_from(offset).unwrap());
                }
                if let Some(last) = entries.last() {
                    from = last.seq + 1;
                }
                seen.extend(entries.into_iter().map(|e| (e.seq, e.bytes)));
                if finished && log.last_seq() < from {
                    return seen;
                }
                tokio::task::yield_now().await;
            }
        })
    };
    for task in tasks {
        task.await.unwrap();
    }
    let seen = tokio::time::timeout(PATIENCE, reader)
        .await
        .unwrap()
        .unwrap();
    let total = u64::from(writers) * u64::from(per_writer);
    assert_eq!(seen.len() as u64, total);
    // What the reader saw while the log was moving is what the log holds.
    let all = log.read(1, usize::MAX, usize::MAX).await.unwrap();
    assert_eq!(all.len() as u64, total);
    for ((seq, bytes), entry) in seen.iter().zip(&all) {
        assert_eq!((*seq, bytes), (entry.seq, &entry.bytes));
    }
    // Each writer's records are in the order it wrote them.
    for w in 0..writers {
        let mine: Vec<u8> = all
            .iter()
            .filter(|e| e.bytes.first() == Some(&w))
            .map(|e| e.bytes[1])
            .collect();
        assert_eq!(mine, (0..per_writer).collect::<Vec<_>>());
    }
}

#[tokio::test]
async fn framed_log_refuses_parent_traversal_and_writable_parent_directories() {
    use std::os::unix::fs::PermissionsExt;

    let outer = TempDir::new().unwrap();
    let options = FramedLogOptions::default();

    let traversal = outer.path().join("sub").join("..").join("log");
    assert!(matches!(
        FramedLog::open(&traversal, options, &mut |_, _| {}),
        Err(LogError::NotPlain)
    ));

    let writable_parent = outer.path().join("shared");
    std::fs::create_dir(&writable_parent).unwrap();
    std::fs::set_permissions(&writable_parent, std::fs::Permissions::from_mode(0o770)).unwrap();
    assert!(matches!(
        FramedLog::open(&writable_parent.join("log"), options, &mut |_, _| {}),
        Err(LogError::InsecurePermissions)
    ));

    let symlink_parent = outer.path().join("sym");
    std::os::unix::fs::symlink(&writable_parent, &symlink_parent).unwrap();
    assert!(matches!(
        FramedLog::open(&symlink_parent.join("log"), options, &mut |_, _| {}),
        Err(LogError::NotPlain)
    ));

    std::fs::set_permissions(&writable_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    let real_log = writable_parent.join("log");
    let (log, _) = FramedLog::open(&real_log, options, &mut |_, _| {}).unwrap();
    drop(log);
    let log_alias = outer.path().join("log-alias");
    std::os::unix::fs::symlink(&real_log, &log_alias).unwrap();
    let trailing = std::path::PathBuf::from(format!("{}/", log_alias.display()));
    let dotted = log_alias.join(".");
    assert!(matches!(
        FramedLog::open(&trailing, options, &mut |_, _| {}),
        Err(LogError::NotPlain)
    ));
    assert!(matches!(
        FramedLog::open(&dotted, options, &mut |_, _| {}),
        Err(LogError::NotPlain)
    ));

    // Renaming or replacing the WAL directory away from its configured path must
    // fence replacement/compaction rather than silently writing to an unreachable inode.
    let (fenced_log, _) = FramedLog::open(&real_log, options, &mut |_, _| {}).unwrap();
    let moved_log = writable_parent.join("log-moved");
    std::fs::rename(&real_log, &moved_log).unwrap();
    assert!(matches!(
        fenced_log.replace_with(vec![b"after-move".to_vec()]).await,
        Err(LogError::Io { .. })
    ));
    std::fs::create_dir(&real_log).unwrap();
    std::fs::set_permissions(&real_log, std::fs::Permissions::from_mode(0o700)).unwrap();
    assert!(matches!(
        fenced_log.replace_with(vec![b"after-swap".to_vec()]).await,
        Err(LogError::NotPlain)
    ));
    drop(fenced_log);
}

#[tokio::test]
async fn wal_store_max_records_fails_closed_before_oom_while_allowing_duplicate_retries() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = WalStore::open(&dir.path().join("wal"), default_log_options()).unwrap();
    let earlier_clone = store.clone();
    let store = store.with_max_records(2);
    assert_eq!(earlier_clone.max_records(), Some(2));
    assert_eq!(store.max_records(), Some(2));
    assert_eq!(store.indexed_records(), 0);

    let r1 = w.intent(1);
    let r2 = w.intent(2);
    let r3 = w.intent(3);

    assert_eq!(store.append(&r1).await.unwrap().position, 1);
    assert_eq!(store.append(&r2).await.unwrap().position, 2);
    assert_eq!(store.indexed_records(), 2);

    // Distinct 3rd record is refused deterministically with Exhausted.
    assert!(matches!(
        store.append(&r3).await,
        Err(tatarus_wal::StoreError::Log(LogError::Exhausted))
    ));
    assert_eq!(store.indexed_records(), 2);
    // Neither an old handle nor a new builder call can relax the bound.
    let earlier_clone = earlier_clone.with_max_records(3);
    assert!(matches!(
        earlier_clone.append(&r3).await,
        Err(tatarus_wal::StoreError::Log(LogError::Exhausted))
    ));

    // Idempotent retry of already-committed record 1 still succeeds as duplicate.
    let dup = store.append(&r1).await.unwrap();
    assert!(dup.duplicate);
    assert_eq!(dup.position, 1);
}

#[tokio::test]
async fn wal_store_recovery_refuses_a_log_that_already_exceeds_max_records() {
    let w = world();
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("wal");
    let (store, _) = WalStore::open(&path, default_log_options()).unwrap();
    store.append(&w.intent(1)).await.unwrap();
    store.append(&w.intent(2)).await.unwrap();
    store.append(&w.intent(3)).await.unwrap();
    drop(store);

    // A failed open must not repair the tail before detecting the limit.
    use std::io::Write;
    let segment = std::fs::read_dir(&path)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    std::fs::OpenOptions::new()
        .append(true)
        .open(&segment)
        .unwrap()
        .write_all(&[1, 2, 3])
        .unwrap();
    let before = std::fs::read(&segment).unwrap();
    assert!(matches!(
        WalStore::open_for_bounded(
            &path,
            default_log_options(),
            tatarus_wal::WalProfile::PRODUCTION,
            Some(2),
        ),
        Err(tatarus_wal::StoreError::Log(LogError::Exhausted))
    ));
    assert_eq!(std::fs::read(&segment).unwrap(), before);
    let (reopened, report) = WalStore::open_for_bounded(
        &path,
        default_log_options(),
        tatarus_wal::WalProfile::PRODUCTION,
        Some(3),
    )
    .unwrap();
    assert_eq!(report.log.dropped_bytes, 3);
    assert_eq!(reopened.indexed_records(), 3);
}

#[tokio::test]
async fn framed_log_refuses_symlinked_ancestor_directories() {
    use std::os::unix::fs::symlink;

    let outer = TempDir::new().unwrap();
    let real = outer.path().join("real");
    std::fs::create_dir(&real).unwrap();
    let link = outer.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(matches!(
        FramedLog::open(
            &link.join("log"),
            FramedLogOptions::default(),
            &mut |_, _| {}
        ),
        Err(LogError::NotPlain)
    ));
}

#[tokio::test]
async fn compaction_reclaims_capacity_and_keeps_the_shared_ceiling() {
    use tatarus_core::Outcome;

    let w = world();
    let dir = TempDir::new().unwrap();
    let (store, _) = WalStore::open_for_bounded(
        &dir.path().join("wal"),
        default_log_options(),
        tatarus_wal::WalProfile::PRODUCTION,
        Some(2),
    )
    .unwrap();
    let clone = store.clone();
    let resolved = w.pki.verified(
        &w.engine,
        &Statement::Outcome(crate::common::outcome(
            &engine(),
            1,
            NOW,
            Outcome::Committed,
        )),
    );
    store.append(&w.intent(1)).await.unwrap();
    store.append(&resolved).await.unwrap();
    assert_eq!(clone.compact_through(2).await.unwrap().records_removed, 2);
    assert_eq!(store.indexed_records(), 0);
    assert_eq!(store.max_records(), Some(2));
    assert_eq!(store.append(&w.intent(2)).await.unwrap().position, 3);
    assert_eq!(clone.append(&w.intent(3)).await.unwrap().position, 4);
    assert!(matches!(
        store.append(&w.intent(4)).await,
        Err(tatarus_wal::StoreError::Log(LogError::Exhausted))
    ));
}
