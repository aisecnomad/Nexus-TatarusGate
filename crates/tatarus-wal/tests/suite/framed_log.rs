//! `FramedLog` on its own: what an acknowledgement means, what a crash and a
//! failing disk leave behind, and what the log refuses to open.

use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use proptest::prelude::*;
use tatarus_wal::framed::{
    Damage, FRAME_HEADER_LEN, FramedLog, FramedLogOptions, LogError, OpenReport, OsSegments,
    SegmentOpener, SegmentWriter, TornTail, TornTailKind,
};
use tempfile::TempDir;

fn small() -> FramedLogOptions {
    FramedLogOptions {
        max_segment_bytes: 4096,
        max_record_bytes: 1024,
    }
}

type Records = Vec<(u64, Vec<u8>)>;
/// A way of damaging the bytes of a segment.
type Mutation<'a> = &'a dyn Fn(&mut Vec<u8>);

fn open(dir: &Path, options: FramedLogOptions) -> (FramedLog, OpenReport, Records) {
    let mut seen = Vec::new();
    let (log, report) = FramedLog::open(dir, options, &mut |seq, bytes| {
        seen.push((seq, bytes.to_vec()));
    })
    .unwrap();
    (log, report, seen)
}

fn open_err(dir: &Path, options: FramedLogOptions) -> LogError {
    FramedLog::open(dir, options, &mut |_, _| {}).unwrap_err()
}

fn segment_files(dir: &Path) -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = fs::read_dir(dir)
        .unwrap()
        .map(|entry| entry.unwrap().path())
        .collect();
    files.sort();
    files
}

fn last_segment(dir: &Path) -> PathBuf {
    segment_files(dir).pop().unwrap()
}

fn len_of(path: &Path) -> u64 {
    fs::metadata(path).unwrap().len()
}

fn record(n: u8, len: usize) -> Vec<u8> {
    vec![n; len]
}

fn frame_len(record_len: usize) -> u64 {
    u64::try_from(record_len)
        .unwrap()
        .saturating_add(u64::try_from(FRAME_HEADER_LEN).unwrap())
}

// ---- A disk that can be made to fail --------------------------------------

#[derive(Default)]
struct Faults {
    fail_writes: AtomicBool,
    fail_syncs: AtomicBool,
    syncs: AtomicU64,
    sync_delay_millis: AtomicU64,
}

struct FaultyOpener(Arc<Faults>);

struct FaultyWriter {
    inner: Box<dyn SegmentWriter>,
    faults: Arc<Faults>,
}

impl SegmentWriter for FaultyWriter {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        if self.faults.fail_writes.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected write failure"));
        }
        self.inner.write_all(bytes)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        let delay = self.faults.sync_delay_millis.load(Ordering::SeqCst);
        if delay > 0 {
            // This runs on the log's own writer thread, never on the
            // executor.
            std::thread::sleep(Duration::from_millis(delay));
        }
        self.faults.syncs.fetch_add(1, Ordering::SeqCst);
        if self.faults.fail_syncs.load(Ordering::SeqCst) {
            return Err(io::Error::other("injected sync failure"));
        }
        self.inner.sync_data()
    }
}

impl SegmentOpener for FaultyOpener {
    fn create(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        Ok(Box::new(FaultyWriter {
            inner: OsSegments.create(path)?,
            faults: self.0.clone(),
        }))
    }

    fn append(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        Ok(Box::new(FaultyWriter {
            inner: OsSegments.append(path)?,
            faults: self.0.clone(),
        }))
    }
}

fn open_faulty(dir: &Path, options: FramedLogOptions) -> (FramedLog, Arc<Faults>) {
    let faults = Arc::new(Faults::default());
    let (log, _) = FramedLog::open_with(
        dir,
        options,
        Arc::new(FaultyOpener(faults.clone())),
        &mut |_, _| {},
    )
    .unwrap();
    (log, faults)
}

// ---- The contract of an acknowledgement ----------------------------------

#[tokio::test]
async fn a_new_log_is_empty_and_numbers_records_from_one() {
    let dir = TempDir::new().unwrap();
    let (log, report, seen) = open(&dir.path().join("log"), small());
    assert_eq!(report.records, 0);
    assert_eq!(report.dropped_bytes, 0);
    assert_eq!(report.segments, 1);
    assert!(seen.is_empty());
    assert_eq!(log.last_seq(), 0);
    assert_eq!(log.append(record(1, 10)).await.unwrap(), 1);
    assert_eq!(log.append(record(2, 10)).await.unwrap(), 2);
    assert_eq!(log.last_seq(), 2);
}

#[tokio::test]
async fn records_of_zero_bytes_and_of_the_maximum_size_survive_a_reopen() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let options = small();
    let (log, _, _) = open(&path, options);
    let largest = record(9, options.max_record_bytes);
    log.append(Vec::new()).await.unwrap();
    log.append(largest.clone()).await.unwrap();
    log.append(Vec::new()).await.unwrap();
    drop(log);

    let (_, report, seen) = open(&path, options);
    assert_eq!(report.records, 3);
    assert_eq!(report.dropped_bytes, 0);
    assert_eq!(seen, vec![(1, Vec::new()), (2, largest), (3, Vec::new())]);
}

#[tokio::test]
async fn a_record_over_the_limit_is_refused_and_nothing_is_written() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let options = small();
    let (log, _, _) = open(&path, options);
    let before = len_of(&last_segment(&path));
    let error = log
        .append(record(1, options.max_record_bytes.saturating_add(1)))
        .await
        .unwrap_err();
    assert!(matches!(error, LogError::RecordTooLarge { max } if max == options.max_record_bytes));
    assert_eq!(len_of(&last_segment(&path)), before);
    // A refusal for size does not poison the log.
    assert!(!log.is_poisoned());
    assert_eq!(log.append(record(1, 5)).await.unwrap(), 1);
}

#[tokio::test]
async fn options_that_cannot_hold_one_record_are_refused() {
    let dir = TempDir::new().unwrap();
    let too_small = FramedLogOptions {
        max_segment_bytes: 100,
        max_record_bytes: 100,
    };
    assert!(matches!(
        open_err(&dir.path().join("a"), too_small),
        LogError::InvalidOptions
    ));
    let zero = FramedLogOptions {
        max_segment_bytes: 4096,
        max_record_bytes: 0,
    };
    assert!(matches!(
        open_err(&dir.path().join("b"), zero),
        LogError::InvalidOptions
    ));
}

#[tokio::test]
async fn an_append_returns_only_after_the_sync_returned() {
    let dir = TempDir::new().unwrap();
    let (log, faults) = open_faulty(&dir.path().join("log"), small());
    faults.sync_delay_millis.store(150, Ordering::SeqCst);
    let started = Instant::now();
    log.append(record(1, 10)).await.unwrap();
    assert!(
        started.elapsed() >= Duration::from_millis(150),
        "the acknowledgement came before the sync finished"
    );
    assert!(faults.syncs.load(Ordering::SeqCst) >= 1);
}

#[tokio::test]
async fn appends_that_arrive_together_share_a_sync_and_are_all_durable() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let options = FramedLogOptions {
        max_segment_bytes: 1 << 20,
        max_record_bytes: 1024,
    };
    let (log, faults) = open_faulty(&path, options);
    // While the first sync is in progress the other appends queue behind it.
    faults.sync_delay_millis.store(100, Ordering::SeqCst);
    let appends: u8 = 50;
    let mut tasks = Vec::new();
    for n in 0..appends {
        let log = log.clone();
        tasks.push(tokio::spawn(async move { log.append(record(n, 20)).await }));
    }
    let mut seqs = Vec::new();
    for task in tasks {
        seqs.push(task.await.unwrap().unwrap());
    }
    seqs.sort_unstable();
    let expected: Vec<u64> = (1..=u64::from(appends)).collect();
    assert_eq!(seqs, expected, "each append has its own sequence number");
    let syncs = faults.syncs.load(Ordering::SeqCst);
    assert!(
        syncs < u64::from(appends),
        "{syncs} syncs for {appends} appends: no group commit"
    );
    drop(log);
    let (_, report, seen) = open(&path, options);
    assert_eq!(report.records, u64::from(appends));
    assert_eq!(seen.len(), usize::from(appends));
}

// ---- Rotation and reading -------------------------------------------------

#[tokio::test]
async fn the_log_rotates_before_a_segment_passes_its_limit_and_reads_back_in_order() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let options = small();
    let (log, _, _) = open(&path, options);
    for n in 0..40_u8 {
        log.append(record(n, 300)).await.unwrap();
    }
    drop(log);
    let files = segment_files(&path);
    assert!(files.len() > 1, "forty 300-byte records fit in one segment");
    for file in &files {
        assert!(
            len_of(file) <= options.max_segment_bytes,
            "{file:?} is over the limit"
        );
    }
    let (_, report, seen) = open(&path, options);
    assert_eq!(report.records, 40);
    assert_eq!(report.segments, files.len());
    let expected: Records = (0..40_u8)
        .map(|n| (u64::from(n).saturating_add(1), record(n, 300)))
        .collect();
    assert_eq!(seen, expected);
}

#[tokio::test]
async fn sequence_numbers_continue_across_a_reopen_and_a_rotation() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    for n in 0..15_u8 {
        log.append(record(n, 300)).await.unwrap();
    }
    drop(log);
    let (log, _, _) = open(&path, small());
    assert_eq!(log.last_seq(), 15);
    assert_eq!(log.append(record(99, 3)).await.unwrap(), 16);
}

#[tokio::test]
async fn a_read_returns_a_window_within_the_limits_it_was_given() {
    let dir = TempDir::new().unwrap();
    let (log, _, _) = open(&dir.path().join("log"), small());
    for n in 0..30_u8 {
        log.append(record(n, 100)).await.unwrap();
    }
    let window = log.read(5, 3, usize::MAX).await.unwrap();
    assert_eq!(
        window.iter().map(|e| e.seq).collect::<Vec<_>>(),
        vec![5, 6, 7]
    );
    assert_eq!(window[0].bytes, record(4, 100));

    // The byte limit stops the page; the first record is always returned.
    let bytes = log.read(1, 30, 250).await.unwrap();
    assert_eq!(bytes.len(), 2);
    let oversized = log.read(1, 30, 10).await.unwrap();
    assert_eq!(oversized.len(), 1);

    assert!(log.read(31, 10, usize::MAX).await.unwrap().is_empty());
    assert!(log.read(1_000, 10, usize::MAX).await.unwrap().is_empty());
}

// ---- Compaction -----------------------------------------------------------

#[tokio::test]
async fn replace_with_leaves_exactly_the_new_records_after_a_reopen() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    for n in 0..20_u8 {
        log.append(record(n, 300)).await.unwrap();
    }
    log.replace_with(vec![record(200, 7), Vec::new(), record(201, 9)])
        .await
        .unwrap();
    assert_eq!(log.last_seq(), 3);
    drop(log);

    let files = segment_files(&path);
    assert_eq!(files.len(), 1, "the old segments were removed: {files:?}");
    let (_, report, seen) = open(&path, small());
    assert_eq!(report.records, 3);
    assert_eq!(report.generation, 1);
    assert_eq!(
        seen,
        vec![(1, record(200, 7)), (2, Vec::new()), (3, record(201, 9))]
    );
}

#[tokio::test]
async fn appends_after_a_replacement_follow_the_new_records() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    log.append(record(1, 10)).await.unwrap();
    log.replace_with(vec![record(7, 3), record(8, 3)])
        .await
        .unwrap();
    assert_eq!(log.append(record(9, 3)).await.unwrap(), 3);
    drop(log);
    let (_, _, seen) = open(&path, small());
    assert_eq!(
        seen,
        vec![(1, record(7, 3)), (2, record(8, 3)), (3, record(9, 3))]
    );
}

#[tokio::test]
async fn replacing_with_nothing_leaves_an_empty_log() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    log.append(record(1, 10)).await.unwrap();
    log.replace_with(Vec::new()).await.unwrap();
    assert_eq!(log.last_seq(), 0);
    drop(log);
    let (_, report, seen) = open(&path, small());
    assert_eq!(report.records, 0);
    assert!(seen.is_empty());
}

#[tokio::test]
async fn a_crash_before_the_rename_leaves_the_old_log() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    log.append(record(1, 10)).await.unwrap();
    log.append(record(2, 10)).await.unwrap();
    drop(log);
    // The state a crash leaves after the replacement was written and before
    // it was renamed: a temporary file with the next generation's name.
    let temporary = path.join(format!("{:010}-{:020}.log.tmp", 1, 1));
    fs::write(&temporary, b"half of a replacement").unwrap();
    fs::set_permissions(&temporary, fs::Permissions::from_mode(0o600)).unwrap();

    let (_, report, seen) = open(&path, small());
    assert_eq!(report.records, 2);
    assert_eq!(report.generation, 0);
    assert_eq!(seen, vec![(1, record(1, 10)), (2, record(2, 10))]);
    assert!(
        !temporary.exists(),
        "the unfinished replacement was removed"
    );
}

#[tokio::test]
async fn a_crash_after_the_rename_leaves_the_new_log_and_removes_the_old() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    log.append(record(1, 10)).await.unwrap();
    let old = last_segment(&path);
    let old_bytes = fs::read(&old).unwrap();
    log.replace_with(vec![record(5, 4)]).await.unwrap();
    drop(log);
    // The state a crash leaves after the rename and before the old segments
    // were removed: both generations are present.
    fs::write(&old, &old_bytes).unwrap();
    fs::set_permissions(&old, fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(segment_files(&path).len(), 2);

    let (_, report, seen) = open(&path, small());
    assert_eq!(report.generation, 1);
    assert_eq!(seen, vec![(1, record(5, 4))]);
    assert_eq!(segment_files(&path).len(), 1);
}

// ---- A failing disk -------------------------------------------------------

#[tokio::test]
async fn after_a_failed_write_every_later_append_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, faults) = open_faulty(&path, small());
    assert_eq!(log.append(record(1, 10)).await.unwrap(), 1);

    faults.fail_writes.store(true, Ordering::SeqCst);
    assert!(matches!(
        log.append(record(2, 10)).await.unwrap_err(),
        LogError::Io { .. }
    ));
    assert!(log.is_poisoned());

    // The disk recovers. The log does not: it cannot know what was kept.
    faults.fail_writes.store(false, Ordering::SeqCst);
    for n in 3..8_u8 {
        assert!(matches!(
            log.append(record(n, 10)).await.unwrap_err(),
            LogError::Poisoned
        ));
    }
    assert!(matches!(
        log.replace_with(vec![record(1, 1)]).await.unwrap_err(),
        LogError::Poisoned
    ));
    drop(log);

    // Opening again reads what is on the disk: only the acknowledged record.
    let (log, report, seen) = open(&path, small());
    assert_eq!(report.records, 1);
    assert_eq!(seen, vec![(1, record(1, 10))]);
    assert_eq!(log.append(record(2, 10)).await.unwrap(), 2);
}

#[tokio::test]
async fn after_a_failed_sync_the_append_fails_and_every_later_append_is_refused() {
    let dir = TempDir::new().unwrap();
    let (log, faults) = open_faulty(&dir.path().join("log"), small());
    log.append(record(1, 10)).await.unwrap();

    faults.fail_syncs.store(true, Ordering::SeqCst);
    assert!(matches!(
        log.append(record(2, 10)).await.unwrap_err(),
        LogError::Io { .. }
    ));
    assert!(log.is_poisoned());

    // A later sync that would succeed must not turn an earlier failure into
    // an acknowledgement: after a failed fsync the kernel may have dropped
    // the dirty pages.
    faults.fail_syncs.store(false, Ordering::SeqCst);
    assert!(matches!(
        log.append(record(3, 10)).await.unwrap_err(),
        LogError::Poisoned
    ));
}

#[tokio::test]
async fn every_append_in_a_batch_that_fails_to_sync_is_refused() {
    let dir = TempDir::new().unwrap();
    let (log, faults) = open_faulty(&dir.path().join("log"), small());
    faults.sync_delay_millis.store(100, Ordering::SeqCst);
    faults.fail_syncs.store(true, Ordering::SeqCst);
    let mut tasks = Vec::new();
    for n in 0..10_u8 {
        let log = log.clone();
        tasks.push(tokio::spawn(async move { log.append(record(n, 5)).await }));
    }
    for task in tasks {
        assert!(task.await.unwrap().is_err(), "an append was acknowledged");
    }
}

#[tokio::test]
async fn a_replacement_that_fails_to_write_leaves_the_old_log_and_poisons_the_log() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, faults) = open_faulty(&path, small());
    log.append(record(1, 10)).await.unwrap();
    faults.fail_writes.store(true, Ordering::SeqCst);
    assert!(log.replace_with(vec![record(9, 9)]).await.is_err());
    assert!(log.is_poisoned());
    drop(log);
    let (_, report, seen) = open(&path, small());
    assert_eq!(report.generation, 0);
    assert_eq!(seen, vec![(1, record(1, 10))]);
    assert!(
        segment_files(&path)
            .iter()
            .all(|f| f.extension().is_some_and(|e| e == "log")),
        "no temporary file is left"
    );
}

// ---- Torn and damaged tails ----------------------------------------------

async fn log_of_four(path: &Path) -> PathBuf {
    let (log, _, _) = open(path, small());
    for n in 1..=4_u8 {
        log.append(record(n, 50)).await.unwrap();
    }
    drop(log);
    last_segment(path)
}

fn append_bytes(file: &Path, bytes: &[u8]) {
    let mut handle = OpenOptions::new().append(true).open(file).unwrap();
    handle.write_all(bytes).unwrap();
}

#[tokio::test]
async fn a_log_closed_cleanly_reopens_unchanged() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    let bytes = fs::read(&file).unwrap();

    let (log, report, seen) = open(&path, small());
    assert_eq!(report.records, 4);
    assert_eq!(report.dropped_bytes, 0);
    assert_eq!(report.torn_tail, None);
    assert_eq!(seen.len(), 4);
    assert_eq!(fs::read(&file).unwrap(), bytes, "the file was not touched");
    assert_eq!(log.append(record(5, 50)).await.unwrap(), 5);
}

#[tokio::test]
async fn a_torn_final_frame_is_truncated_and_reported() {
    for torn in [3_usize, FRAME_HEADER_LEN, FRAME_HEADER_LEN + 20] {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let file = log_of_four(&path).await;
        let intact = len_of(&file);
        // The start of a frame for a 50-byte record, cut short.
        let mut frame = vec![50, 0, 0, 0, 1, 2, 3, 4];
        frame.extend_from_slice(&[7; 50]);
        append_bytes(&file, &frame[..torn]);

        let (log, report, seen) = open(&path, small());
        assert_eq!(report.records, 4, "torn at {torn}");
        assert_eq!(report.dropped_bytes, u64::try_from(torn).unwrap());
        let kind = if torn < FRAME_HEADER_LEN {
            TornTailKind::ShortHeader
        } else {
            TornTailKind::ShortBody
        };
        assert_eq!(
            report.torn_tail,
            Some(TornTail {
                first_seq: 1,
                offset: intact,
                bytes: u64::try_from(torn).unwrap(),
                kind,
            })
        );
        assert_eq!(seen.len(), 4);
        assert_eq!(len_of(&file), intact, "the file was truncated");
        // The log is usable and continues after the last intact record.
        assert_eq!(log.append(record(5, 50)).await.unwrap(), 5);
    }
}

#[tokio::test]
async fn every_cut_within_the_last_frame_is_a_torn_tail_that_is_repaired() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    for n in 1..=5_u8 {
        log.append(record(n, 50)).await.unwrap();
    }
    drop(log);
    let file = last_segment(&path);
    let whole = fs::read(&file).unwrap();
    let frame = usize::try_from(frame_len(50)).unwrap();
    let intact = whole.len().checked_sub(frame).unwrap();
    let intact_len = u64::try_from(intact).unwrap();

    // `kept` bytes of the fifth frame survive the crash; none of them, or
    // all but the last, or anything in between.
    for kept in 0..frame {
        fs::write(&file, &whole[..intact.checked_add(kept).unwrap()]).unwrap();
        let (log, report, seen) = open(&path, small());
        assert_eq!(report.records, 4, "{kept} bytes kept");
        assert_eq!(seen.len(), 4);
        assert_eq!(report.dropped_bytes, u64::try_from(kept).unwrap());
        assert_eq!(
            len_of(&file),
            intact_len,
            "the file ends at the last good frame"
        );
        let expected = match kept {
            0 => None,
            k if k < FRAME_HEADER_LEN => Some(TornTailKind::ShortHeader),
            _ => Some(TornTailKind::ShortBody),
        };
        assert_eq!(
            report.torn_tail.map(|torn| torn.kind),
            expected,
            "{kept} bytes kept"
        );
        if let Some(torn) = report.torn_tail {
            assert_eq!(torn.first_seq, 1);
            assert_eq!(torn.offset, intact_len);
            assert_eq!(torn.bytes, u64::try_from(kept).unwrap());
        }
        // The next append takes the number the cut frame would have had.
        assert_eq!(log.append(record(5, 50)).await.unwrap(), 5);
        drop(log);
        let (_, report, seen) = open(&path, small());
        assert_eq!(report.records, 5);
        assert_eq!(report.torn_tail, None);
        assert_eq!(seen[4], (5, record(5, 50)));
    }
}

#[tokio::test]
async fn a_last_frame_that_fails_its_checksum_with_nothing_after_it_is_a_torn_tail() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    let frame = frame_len(50);
    let mut bytes = fs::read(&file).unwrap();
    // A byte in the body of the fourth and last record.
    let at = usize::try_from(frame.saturating_mul(3))
        .unwrap()
        .saturating_add(FRAME_HEADER_LEN)
        .saturating_add(5);
    bytes[at] ^= 0x01;
    fs::write(&file, &bytes).unwrap();

    let (log, report, seen) = open(&path, small());
    assert_eq!(report.records, 3);
    assert_eq!(seen.len(), 3);
    assert_eq!(
        report.torn_tail,
        Some(TornTail {
            first_seq: 1,
            offset: frame.saturating_mul(3),
            bytes: frame,
            kind: TornTailKind::Unverified,
        })
    );
    assert_eq!(len_of(&file), frame.saturating_mul(3));
    assert_eq!(log.append(record(4, 50)).await.unwrap(), 4);
}

#[tokio::test]
async fn a_flipped_byte_before_a_good_frame_refuses_to_open_and_leaves_the_file() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    let frame = frame_len(50);
    // A byte in the body of the second record. The third and fourth verify.
    let mut bytes = fs::read(&file).unwrap();
    let at = usize::try_from(frame)
        .unwrap()
        .saturating_add(FRAME_HEADER_LEN)
        .saturating_add(5);
    bytes[at] ^= 0x01;
    fs::write(&file, &bytes).unwrap();

    let error = open_err(&path, small());
    assert!(
        matches!(
            error,
            LogError::Corrupt {
                first_seq: 1,
                offset,
                damaged_seq: 2,
                why: Damage::FrameFollows { resumes_at },
            } if offset == frame && resumes_at == frame.saturating_mul(2)
        ),
        "{error}"
    );
    let text = error.to_string();
    assert!(
        text.contains(&format!("byte {frame}")) && text.contains("record 2"),
        "{text}"
    );
    assert_eq!(
        fs::read(&file).unwrap(),
        bytes,
        "the file was left as it was"
    );
}

#[tokio::test]
async fn a_damaged_length_field_before_a_good_frame_refuses_to_open() {
    let frame = usize::try_from(frame_len(50)).unwrap();
    let third = frame.saturating_mul(2);
    // The length of the third record made shorter, which the checksum covers,
    // and made nonsense, so that the fourth frame has to be searched for.
    let damage: [(&str, Mutation); 2] = [
        ("a shorter length", &|bytes: &mut Vec<u8>| bytes[third] = 49),
        ("a nonsense length", &|bytes: &mut Vec<u8>| {
            bytes[third..third + 4].copy_from_slice(&[0xff; 4]);
        }),
    ];
    for (name, damage) in damage {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let file = log_of_four(&path).await;
        let mut bytes = fs::read(&file).unwrap();
        damage(&mut bytes);
        fs::write(&file, &bytes).unwrap();

        let error = open_err(&path, small());
        assert!(
            matches!(
                error,
                LogError::Corrupt {
                    first_seq: 1,
                    offset,
                    damaged_seq: 3,
                    why: Damage::FrameFollows { resumes_at },
                } if offset == frame_len(50).saturating_mul(2)
                    && resumes_at == frame_len(50).saturating_mul(3)
            ),
            "{name}: {error}"
        );
        assert_eq!(fs::read(&file).unwrap(), bytes, "{name}: the file changed");
    }
}

#[tokio::test]
async fn a_torn_header_that_announces_more_than_the_limit_is_a_torn_tail_and_is_not_allocated() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    // A length of four gigabytes, and what could be a checksum.
    append_bytes(&file, &[0xff, 0xff, 0xff, 0xff, 1, 2, 3, 4, 5, 6]);
    let (_, report, seen) = open(&path, small());
    assert_eq!(report.records, 4);
    assert_eq!(report.dropped_bytes, 10);
    assert_eq!(
        report.torn_tail.map(|torn| torn.kind),
        Some(TornTailKind::ShortBody)
    );
    assert_eq!(seen.len(), 4);
}

#[tokio::test]
async fn a_zero_filled_tail_is_a_torn_tail_whatever_its_length() {
    let options = small();
    let one_frame = frame_len(options.max_record_bytes);
    for zeros in [1_u64, 7, 8, 100, 4096, one_frame.saturating_mul(3)] {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let file = log_of_four(&path).await;
        let intact = len_of(&file);
        append_bytes(&file, &vec![0; usize::try_from(zeros).unwrap()]);

        let (log, report, seen) = open(&path, options);
        assert_eq!(report.records, 4, "{zeros} zeros");
        assert_eq!(seen.len(), 4);
        assert_eq!(
            report.torn_tail,
            Some(TornTail {
                first_seq: 1,
                offset: intact,
                bytes: zeros,
                kind: TornTailKind::Zeros,
            }),
            "{zeros} zeros"
        );
        assert_eq!(len_of(&file), intact);
        assert_eq!(log.append(record(5, 50)).await.unwrap(), 5);
    }
}

#[tokio::test]
async fn a_torn_frame_followed_by_zeros_is_a_torn_tail() {
    // A frame cut after its header and part of its body, then the zeros of
    // the rest of a block the file system extended but never wrote.
    for (kept, zeros) in [
        (3_usize, 4093_usize),
        (FRAME_HEADER_LEN + 20, 3000),
        (57, 1),
    ] {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let file = log_of_four(&path).await;
        let intact = len_of(&file);
        let mut frame = vec![50, 0, 0, 0, 1, 2, 3, 4];
        frame.extend_from_slice(&[7; 50]);
        let mut tail = frame[..kept].to_vec();
        tail.extend(std::iter::repeat_n(0, zeros));
        append_bytes(&file, &tail);

        let (log, report, seen) = open(&path, small());
        assert_eq!(report.records, 4, "{kept} kept, {zeros} zeros");
        assert_eq!(seen.len(), 4);
        let torn = report.torn_tail.unwrap();
        assert_eq!(torn.offset, intact);
        assert_eq!(torn.bytes, u64::try_from(tail.len()).unwrap());
        assert_ne!(torn.kind, TornTailKind::Zeros);
        assert_eq!(len_of(&file), intact);
        assert_eq!(log.append(record(5, 50)).await.unwrap(), 5);
    }
}

#[tokio::test]
async fn garbage_longer_than_one_frame_after_the_last_good_frame_refuses_to_open() {
    let options = small();
    let one_frame = usize::try_from(frame_len(options.max_record_bytes)).unwrap();
    // Bytes in which no frame verifies: every length they spell is over the
    // limit.
    let garbage = |len: usize| vec![0x41_u8; len];

    // Exactly one frame's worth is what a torn write of the largest record
    // can leave, and is repaired.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    let intact = len_of(&file);
    append_bytes(&file, &garbage(one_frame));
    let (_, report, _) = open(&path, options);
    assert_eq!(report.records, 4);
    assert_eq!(report.dropped_bytes, u64::try_from(one_frame).unwrap());
    assert_eq!(len_of(&file), intact);

    // One byte more is not, and the file is left for a person.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    let intact = len_of(&file);
    append_bytes(&file, &garbage(one_frame.saturating_add(1)));
    let before = fs::read(&file).unwrap();
    let error = open_err(&path, options);
    assert!(
        matches!(
            error,
            LogError::Corrupt {
                first_seq: 1,
                offset,
                damaged_seq: 5,
                why: Damage::LongerThanOneFrame { bytes },
            } if offset == intact && bytes == u64::try_from(one_frame).unwrap().saturating_add(1)
        ),
        "{error}"
    );
    assert_eq!(fs::read(&file).unwrap(), before);

    // Zeros after the garbage do not count toward its length.
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let file = log_of_four(&path).await;
    let mut tail = garbage(one_frame);
    tail.extend(std::iter::repeat_n(0, one_frame));
    append_bytes(&file, &tail);
    let (_, report, _) = open(&path, options);
    assert_eq!(report.records, 4);
    assert_eq!(
        report.dropped_bytes,
        u64::try_from(one_frame).unwrap().saturating_mul(2)
    );
}

#[tokio::test]
async fn a_read_of_a_frame_damaged_underneath_an_open_log_names_the_durable_range() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    log.append(record(1, 50)).await.unwrap();
    log.append(record(2, 50)).await.unwrap();
    let file = last_segment(&path);
    let mut bytes = fs::read(&file).unwrap();
    bytes[FRAME_HEADER_LEN + 3] ^= 0xff;
    fs::write(&file, &bytes).unwrap();

    let error = log.read(1, 10, usize::MAX).await.unwrap_err();
    assert!(
        matches!(
            error,
            LogError::Corrupt {
                first_seq: 1,
                offset: 0,
                damaged_seq: 1,
                why: Damage::InDurableRange,
            }
        ),
        "{error}"
    );
}

#[tokio::test]
async fn lowering_max_record_bytes_refuses_to_open_without_truncating_acknowledged_records() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let initial = FramedLogOptions {
        max_segment_bytes: 16 * 1024,
        max_record_bytes: 1024,
    };
    let (log, _, _) = open(&path, initial);
    log.append(record(1, 100)).await.unwrap();
    log.append(record(2, 800)).await.unwrap();
    log.append(record(3, 120)).await.unwrap();
    drop(log);

    let file = last_segment(&path);
    let durable_len = len_of(&file);

    // Reopening with a smaller `max_record_bytes` (`512 < 800`) MUST fail closed
    // with `RecordTooLarge` and leave all acknowledged records intact on disk (`TG-AUD-021`).
    let shrunk = FramedLogOptions {
        max_segment_bytes: 16 * 1024,
        max_record_bytes: 512,
    };
    assert!(matches!(
        open_err(&path, shrunk),
        LogError::RecordTooLarge { max: 512 }
    ));
    assert_eq!(
        len_of(&file),
        durable_len,
        "durable segment must not be truncated"
    );

    // Reopening with the original `max_record_bytes` recovers all 3 acknowledged records.
    let (_, report, seen) = open(&path, initial);
    assert_eq!(report.records, 3);
    assert_eq!(report.dropped_bytes, 0);
    assert_eq!(
        seen,
        vec![
            (1, record(1, 100)),
            (2, record(2, 800)),
            (3, record(3, 120))
        ]
    );
}

#[tokio::test]
async fn damage_before_the_last_segment_refuses_to_open() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    for n in 0..30_u8 {
        log.append(record(n, 300)).await.unwrap();
    }
    drop(log);
    let files = segment_files(&path);
    assert!(files.len() >= 3);
    let mut bytes = fs::read(&files[1]).unwrap();
    // In the body of the segment's first record; its second record verifies.
    bytes[20] ^= 0xff;
    fs::write(&files[1], &bytes).unwrap();
    let error = open_err(&path, small());
    assert!(
        matches!(
            error,
            LogError::Corrupt {
                first_seq,
                offset: 0,
                damaged_seq,
                why: Damage::NotTheLastSegment {
                    resumes_at: Some(resumes_at),
                },
            } if first_seq == damaged_seq && first_seq > 1 && resumes_at == frame_len(300)
        ),
        "{error}"
    );
    assert_eq!(
        fs::read(&files[1]).unwrap(),
        bytes,
        "the file was left as it was"
    );

    // The same damage with nothing good after it is still refused in a
    // segment that is not the last.
    fs::write(
        &files[1],
        &bytes[..usize::try_from(frame_len(300)).unwrap()],
    )
    .unwrap();
    bytes.truncate(usize::try_from(frame_len(300)).unwrap());
    assert!(matches!(
        open_err(&path, small()),
        LogError::Corrupt {
            why: Damage::NotTheLastSegment { resumes_at: None },
            ..
        }
    ));
    assert_eq!(fs::read(&files[1]).unwrap(), bytes);
}

#[tokio::test]
async fn a_missing_segment_refuses_to_open() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    for n in 0..30_u8 {
        log.append(record(n, 300)).await.unwrap();
    }
    drop(log);
    let files = segment_files(&path);
    fs::remove_file(&files[1]).unwrap();
    assert!(matches!(open_err(&path, small()), LogError::Gap));
}

// ---- Permissions ----------------------------------------------------------

#[tokio::test]
async fn the_directory_is_private_and_so_are_the_segments() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    let (log, _, _) = open(&path, small());
    for n in 0..20_u8 {
        log.append(record(n, 300)).await.unwrap();
    }
    drop(log);
    let mode = |p: &Path| fs::metadata(p).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode(&path), 0o700);
    for file in segment_files(&path) {
        assert_eq!(mode(&file), 0o600, "{file:?}");
    }
}

#[tokio::test]
async fn a_directory_that_others_can_enter_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    drop(open(&path, small()));
    fs::set_permissions(&path, fs::Permissions::from_mode(0o750)).unwrap();
    assert!(matches!(
        open_err(&path, small()),
        LogError::InsecurePermissions
    ));
}

#[tokio::test]
async fn a_segment_that_others_can_read_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    drop(open(&path, small()));
    let file = last_segment(&path);
    fs::set_permissions(&file, fs::Permissions::from_mode(0o644)).unwrap();
    assert!(matches!(
        open_err(&path, small()),
        LogError::InsecurePermissions
    ));
}

#[tokio::test]
async fn a_segment_that_is_a_symbolic_link_is_refused() {
    let dir = TempDir::new().unwrap();
    let path = dir.path().join("log");
    drop(open(&path, small()));
    let file = last_segment(&path);
    let elsewhere = dir.path().join("elsewhere");
    fs::rename(&file, &elsewhere).unwrap();
    symlink(&elsewhere, &file).unwrap();
    assert!(matches!(open_err(&path, small()), LogError::NotPlain));
}

#[tokio::test]
async fn a_log_directory_that_is_a_symbolic_link_is_refused() {
    let dir = TempDir::new().unwrap();
    let real = dir.path().join("real");
    drop(open(&real, small()));
    let link = dir.path().join("link");
    symlink(&real, &link).unwrap();
    assert!(matches!(open_err(&link, small()), LogError::NotPlain));
}

// ---- Arbitrary records ----------------------------------------------------

proptest! {
    #![proptest_config(ProptestConfig::with_cases(24))]

    #[test]
    fn any_records_come_back_in_order_after_a_reopen(
        records in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..400),
            0..40,
        ),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        let shared = Arc::new(Mutex::new(Vec::new()));
        runtime.block_on(async {
            let (log, _, _) = open(&path, small());
            for record in &records {
                let seq = log.append(record.clone()).await.unwrap();
                shared.lock().unwrap().push(seq);
            }
        });
        let (_, report, seen) = open(&path, small());
        let expected: Records = records
            .iter()
            .enumerate()
            .map(|(i, r)| (u64::try_from(i).unwrap().saturating_add(1), r.clone()))
            .collect();
        prop_assert_eq!(report.records, u64::try_from(records.len()).unwrap());
        prop_assert_eq!(seen, expected);
        prop_assert_eq!(shared.lock().unwrap().len(), records.len());
    }

    #[test]
    fn a_cut_anywhere_in_the_last_frame_of_any_records_is_repaired(
        records in proptest::collection::vec(
            proptest::collection::vec(any::<u8>(), 0..400),
            1..20,
        ),
        cut_seed in any::<u64>(),
    ) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("log");
        runtime.block_on(async {
            let (log, _, _) = open(&path, small());
            for record in &records {
                log.append(record.clone()).await.unwrap();
            }
        });
        let file = last_segment(&path);
        let whole = fs::read(&file).unwrap();
        let last = records.last().unwrap();
        let frame = usize::try_from(frame_len(last.len())).unwrap();
        let intact = whole.len().checked_sub(frame).unwrap();
        // Keep between one byte and all but one byte of the last frame.
        let within = u64::try_from(frame.checked_sub(1).unwrap()).unwrap();
        let kept = usize::try_from(cut_seed.checked_rem(within).unwrap())
            .unwrap()
            .checked_add(1)
            .unwrap();
        fs::write(&file, &whole[..intact.checked_add(kept).unwrap()]).unwrap();

        let (_, report, seen) = open(&path, small());
        let complete = records.len().checked_sub(1).unwrap();
        prop_assert_eq!(report.records, u64::try_from(complete).unwrap());
        prop_assert_eq!(seen.len(), complete);
        prop_assert_eq!(report.dropped_bytes, u64::try_from(kept).unwrap());
        prop_assert!(report.torn_tail.is_some());
        prop_assert_eq!(len_of(&file), u64::try_from(intact).unwrap());
    }
}
