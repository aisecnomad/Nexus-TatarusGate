#![no_main]
//! The segment log under the WAL (tatarus-wal `FramedLog`), through its
//! public API only: `open`, which decodes and repairs the segment files,
//! `read`, which decodes frames again from disk, and `append`.
//!
//! Each input describes a log directory: options, then up to four segment
//! files of frames that are good, fail their CRC, declare a record over the
//! limit, are torn part-way, or are raw bytes; segment names in the current
//! or an older generation and in or out of sequence; and sometimes an
//! unfinished replacement (`.tmp`), a file the log does not own, a segment
//! readable by others, or options the log cannot meet. The directory is
//! written to tmpfs and opened.
//!
//! The outcome must be the one a reference decoder (CRC-32 written here)
//! derives from the documented format and recovery rules:
//!
//! * when the reference finds a usable log, `open` succeeds, visits exactly
//!   the good frames in order and numbered from 1, reports their count, the
//!   segments, the generation and the bytes cut from the end of the last
//!   segment, and leaves that segment cut to its good prefix, every earlier
//!   segment untouched, older generations and unfinished replacements gone,
//!   and foreign files in place;
//! * when the reference finds damage that is not a torn tail (a gap in the
//!   segment numbers, a bad frame in an earlier segment, a complete frame
//!   over the record limit that passes its CRC, which must never be cut
//!   away), `open` refuses with `Gap`, `Corrupt` or `RecordTooLarge`; a
//!   segment readable by others is `InsecurePermissions`. A refused open
//!   leaves every file byte for byte as it was, except that an unfinished
//!   replacement and the segments of an older generation may already be
//!   gone: recovery removes those before it checks the segments;
//! * after a successful open, `read` returns what its contract says for
//!   fuzzed start points, counts and byte budgets; `append` numbers records
//!   on from the last one and refuses a record over the limit; and opening
//!   again finds every record, old and new, with nothing to cut.
//!
//! Every record is bounded by `max_record_bytes` (at most 4 KiB here), which
//! is also what bounds the log's own allocation for a frame.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, OpenOptions};
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use tatarus_wal::framed::OpenReport;
use tatarus_wal::{FramedLog, FramedLogOptions, LogError};

const HEADER: usize = 8;
const RECORD_LIMITS: [usize; 6] = [1, 8, 64, 255, 1024, 4096];
const SEGMENT_ROOM: [u64; 4] = [0, 16, 256, 4096];

// ---- Reference -------------------------------------------------------------

/// CRC-32/ISO-HDLC, bit by bit: reflected polynomial 0xEDB88320, initial
/// value and final XOR all ones.
fn crc32(parts: &[&[u8]]) -> u32 {
    let mut crc = 0xffff_ffffu32;
    for part in parts {
        for &byte in *part {
            crc ^= u32::from(byte);
            for _ in 0..8 {
                crc = if crc & 1 == 1 {
                    (crc >> 1) ^ 0xedb8_8320
                } else {
                    crc >> 1
                };
            }
        }
    }
    !crc
}

fn frame(record: &[u8]) -> Vec<u8> {
    let len = u32::try_from(record.len())
        .expect("small record")
        .to_le_bytes();
    let mut out = len.to_vec();
    out.extend_from_slice(&crc32(&[&len, record]).to_le_bytes());
    out.extend_from_slice(record);
    out
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Gap,
    Corrupt,
    TooLarge,
    Insecure,
    Options,
}

#[derive(Debug)]
struct Model {
    records: Vec<Vec<u8>>,
    segments: usize,
    generation: u64,
    dropped: u64,
    /// The current-generation segments and the length each must have after
    /// a successful open.
    lengths: Vec<(String, u64)>,
}

/// Decodes one segment as the format defines it: frames until the end, or
/// until a frame that is incomplete or fails its CRC. A complete frame over
/// the limit that passes its CRC is an error, not damage.
fn decode(bytes: &[u8], max_record: usize) -> Result<(Vec<Vec<u8>>, usize), Refusal> {
    let mut records = Vec::new();
    let mut pos = 0usize;
    loop {
        let rest = &bytes[pos..];
        if rest.is_empty() {
            break;
        }
        let Some((header, body)) = rest.split_at_checked(HEADER) else {
            break;
        };
        let len_bytes = &header[..4];
        let len = u32::from_le_bytes(len_bytes.try_into().expect("4 bytes")) as usize;
        let crc = u32::from_le_bytes(header[4..].try_into().expect("4 bytes"));
        let Some(record) = body.get(..len) else {
            break;
        };
        if crc32(&[len_bytes, record]) != crc {
            break;
        }
        if len > max_record {
            return Err(Refusal::TooLarge);
        }
        records.push(record.to_vec());
        pos += HEADER + len;
    }
    Ok((records, pos))
}

struct Written {
    options: FramedLogOptions,
    /// Segment files: name to (generation, first sequence number, bytes,
    /// readable by others).
    segments: BTreeMap<String, (u64, u64, Vec<u8>, bool)>,
    temporary: Option<String>,
    foreign: bool,
}

fn segment_name(generation: u64, first_seq: u64) -> String {
    format!("{generation:010}-{first_seq:020}.log")
}

fn reference(written: &Written) -> Result<Model, Refusal> {
    let options = written.options;
    if options.max_record_bytes == 0
        || options.max_segment_bytes < options.max_record_bytes as u64 + HEADER as u64
    {
        return Err(Refusal::Options);
    }
    if written.segments.values().any(|(_, _, _, open)| *open) {
        return Err(Refusal::Insecure);
    }
    if written.segments.is_empty() {
        return Ok(Model {
            records: Vec::new(),
            segments: 1,
            generation: 0,
            dropped: 0,
            lengths: vec![(segment_name(0, 1), 0)],
        });
    }
    let generation = written
        .segments
        .values()
        .map(|(g, _, _, _)| *g)
        .max()
        .unwrap_or(0);
    let mut current: Vec<(&String, u64, &Vec<u8>)> = written
        .segments
        .iter()
        .filter(|(_, (g, _, _, _))| *g == generation)
        .map(|(name, (_, first, bytes, _))| (name, *first, bytes))
        .collect();
    current.sort_by_key(|(_, first, _)| *first);
    let mut model = Model {
        records: Vec::new(),
        segments: current.len(),
        generation,
        dropped: 0,
        lengths: Vec::new(),
    };
    let last = current.len() - 1;
    for (index, (name, first, bytes)) in current.into_iter().enumerate() {
        if first != model.records.len() as u64 + 1 {
            return Err(Refusal::Gap);
        }
        let (records, valid) = decode(bytes, options.max_record_bytes)?;
        if valid != bytes.len() {
            if index != last {
                return Err(Refusal::Corrupt);
            }
            model.dropped = (bytes.len() - valid) as u64;
        }
        model.records.extend(records);
        model.lengths.push((name.clone(), valid as u64));
    }
    Ok(model)
}

/// What `read` must return, by its contract.
fn expected_read(
    records: &[Vec<u8>],
    from_seq: u64,
    max_records: usize,
    max_bytes: usize,
) -> Vec<(u64, Vec<u8>)> {
    let from_seq = from_seq.max(1);
    let mut out = Vec::new();
    let mut total = 0usize;
    for (seq, record) in (1u64..).zip(records) {
        if seq < from_seq {
            continue;
        }
        if out.len() >= max_records || (!out.is_empty() && total + record.len() > max_bytes) {
            break;
        }
        total += record.len();
        out.push((seq, record.clone()));
    }
    out
}

// ---- Input -----------------------------------------------------------------

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> u8 {
        match self.0.split_first() {
            Some((&b, rest)) => {
                self.0 = rest;
                b
            }
            None => 0,
        }
    }

    /// `n` bytes of input, padded with a pattern when the input runs out.
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        let take = n.min(self.0.len());
        let (head, rest) = self.0.split_at(take);
        self.0 = rest;
        let mut out = head.to_vec();
        out.extend((take..n).map(|i| i as u8));
        out
    }
}

fn describe(input: &mut Input<'_>) -> Written {
    let o = input.byte();
    let max_record = RECORD_LIMITS[usize::from(o) % RECORD_LIMITS.len()];
    let max_segment = if o >= 0xf8 {
        // A segment that cannot hold the largest record.
        max_record as u64 + HEADER as u64 - 1
    } else {
        max_record as u64 + HEADER as u64 + SEGMENT_ROOM[usize::from(o / 8) % SEGMENT_ROOM.len()]
    };
    let options = FramedLogOptions {
        max_segment_bytes: max_segment,
        max_record_bytes: max_record,
    };

    let shape = input.byte();
    let count = usize::from(shape % 5);
    let generation = u64::from(shape / 5 % 3);
    let mut segments = BTreeMap::new();
    let mut next_seq = 1u64;
    for _ in 0..count {
        let s = input.byte();
        let segment_generation = match s % 4 {
            2 => generation.saturating_sub(1),
            _ => generation,
        };
        let first_seq = match s / 4 % 6 {
            0..=2 => next_seq,
            3 => next_seq + 1,
            4 => next_seq.saturating_sub(1),
            _ => 0,
        };
        let frames = usize::from(s / 24 % 8);
        let mut bytes = Vec::new();
        let mut intact = true;
        for _ in 0..frames {
            let kind = input.byte();
            let len_byte = input.byte();
            match kind % 8 {
                0..=3 => {
                    let record = input.bytes(usize::from(len_byte) % (max_record + 1));
                    bytes.extend(frame(&record));
                    if intact {
                        next_seq += 1;
                    }
                }
                4 => {
                    let record = input.bytes(usize::from(len_byte) % (max_record + 1));
                    let mut f = frame(&record);
                    f[4 + usize::from(len_byte % 4)] ^= 1u8 << (kind / 8 % 8);
                    bytes.extend(f);
                    intact = false;
                }
                5 => {
                    let record = input.bytes(max_record + 1 + usize::from(len_byte % 8));
                    let mut f = frame(&record);
                    if kind & 0x80 != 0 {
                        f.truncate(f.len() - 1 - usize::from(kind / 8 % 8));
                    }
                    bytes.extend(f);
                    intact = false;
                }
                6 => {
                    let record = input.bytes(usize::from(len_byte) % (max_record + 1));
                    let f = frame(&record);
                    bytes.extend_from_slice(&f[..usize::from(kind / 8) % f.len()]);
                    intact = false;
                }
                _ => {
                    bytes.extend(input.bytes(usize::from(len_byte % 32)));
                    intact = false;
                }
            }
        }
        let open_to_others = s == 0xff;
        segments.insert(
            segment_name(segment_generation, first_seq),
            (segment_generation, first_seq, bytes, open_to_others),
        );
    }
    let extras = input.byte();
    let temporary = (extras & 1 != 0).then(|| format!("{}.tmp", segment_name(generation + 1, 1)));
    Written {
        options,
        segments,
        temporary,
        foreign: extras & 2 != 0,
    }
}

// ---- Harness ---------------------------------------------------------------

/// A runtime for one input. `FramedLog::read` and `append` run on Tokio's
/// blocking pool, and dropping the runtime joins the pool's threads, so none
/// is left running when the input ends: LeakSanitizer reports the memory of a
/// thread that is still alive at exit as leaked.
fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("a Tokio runtime")
}

/// This process's scratch directory, on tmpfs when there is one, so that the
/// log's fsyncs cost nothing. Each input creates it and removes it again;
/// an input that fails leaves it in place, as the failing input left it.
fn scratch() -> &'static Path {
    static SCRATCH: OnceLock<PathBuf> = OnceLock::new();
    SCRATCH.get_or_init(|| {
        let shm = Path::new("/dev/shm");
        let base = if shm.is_dir() {
            shm.to_path_buf()
        } else {
            std::env::temp_dir()
        };
        base.join(format!("tatarus-fuzz-wal-{}", std::process::id()))
    })
}

const FOREIGN: &str = "NOTES.txt";

fn write_file(path: &Path, bytes: &[u8], mode: u32) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .expect("create a file");
    file.write_all(bytes).expect("write a file");
    // The mode is given again in case the umask removed bits from it.
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("chmod");
}

fn materialise(dir: &Path, written: &Written) {
    drop(fs::remove_dir_all(dir));
    DirBuilder::new()
        .mode(0o700)
        .create(dir)
        .expect("log directory");
    for (name, (_, _, bytes, open)) in &written.segments {
        write_file(&dir.join(name), bytes, if *open { 0o640 } else { 0o600 });
    }
    if let Some(name) = &written.temporary {
        write_file(&dir.join(name), b"half a replacement", 0o600);
    }
    if written.foreign {
        write_file(&dir.join(FOREIGN), b"not the log's", 0o600);
    }
}

fn length(path: &Path) -> Option<u64> {
    fs::metadata(path).ok().map(|m| m.len())
}

/// Every file in `dir`, by name, with its bytes.
fn snapshot(dir: &Path) -> BTreeMap<String, Vec<u8>> {
    let mut files = BTreeMap::new();
    for entry in fs::read_dir(dir).expect("list the log directory") {
        let entry = entry.expect("a directory entry");
        let name = entry.file_name().into_string().expect("a UTF-8 file name");
        files.insert(name, fs::read(entry.path()).expect("read a file"));
    }
    files
}

fn open(
    dir: &Path,
    options: FramedLogOptions,
) -> (
    Result<(FramedLog, OpenReport), LogError>,
    Vec<(u64, Vec<u8>)>,
) {
    let mut visited = Vec::new();
    let result = FramedLog::open(dir, options, &mut |seq, bytes: &[u8]| {
        visited.push((seq, bytes.to_vec()));
    });
    (result, visited)
}

fn numbered(records: &[Vec<u8>]) -> Vec<(u64, Vec<u8>)> {
    (1u64..).zip(records.iter().cloned()).collect()
}

fn check(data: &[u8]) {
    let mut input = Input(data);
    let written = describe(&mut input);
    let scratch = scratch();
    // An input that failed an assertion leaves its directory behind.
    drop(fs::remove_dir_all(scratch));
    DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(scratch)
        .expect("scratch directory");
    let dir = scratch.join("log");
    materialise(&dir, &written);
    let before = snapshot(&dir);
    let want = reference(&written);
    let (result, visited) = open(&dir, written.options);

    let (log, report, model) = match (want, result) {
        (Err(refusal), Ok((_, report))) => {
            panic!("open succeeded ({report:?}) where the reference refuses: {refusal:?}")
        }
        (Ok(model), Err(error)) => {
            panic!("open refused a usable log ({model:?}): {error:?}")
        }
        (Err(refusal), Err(error)) => {
            let fits = match refusal {
                Refusal::Options => matches!(error, LogError::InvalidOptions),
                Refusal::Insecure => matches!(error, LogError::InsecurePermissions),
                Refusal::Gap | Refusal::Corrupt | Refusal::TooLarge => matches!(
                    error,
                    LogError::Gap | LogError::Corrupt { .. } | LogError::RecordTooLarge { .. }
                ),
            };
            assert!(
                fits,
                "refused for another reason: {error:?}, expected {refusal:?}"
            );
            // Every file that was there is still there, byte for byte. The
            // exceptions are the two clean-ups that `recover` (tatarus-wal
            // framed.rs) makes before it checks a single segment: it removes
            // an unfinished replacement (a `.tmp` named after a segment) as
            // it lists the directory, and the segments of an older
            // generation once the listing is done. A later refusal can find
            // either already gone; neither holds a record of the current log.
            let newest = written.segments.values().map(|(g, _, _, _)| *g).max();
            for (name, bytes) in &before {
                match fs::read(dir.join(name)) {
                    Ok(now) => assert!(
                        now == *bytes,
                        "a refused open changed {name} ({} bytes, was {})",
                        now.len(),
                        bytes.len()
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                        let unfinished = written.temporary.as_ref() == Some(name);
                        let older = written
                            .segments
                            .get(name)
                            .is_some_and(|(g, _, _, _)| newest.is_some_and(|n| *g < n));
                        assert!(unfinished || older, "a refused open removed {name}");
                    }
                    Err(error) => panic!("reading {name} after a refused open: {error}"),
                }
            }
            drop(fs::remove_dir_all(scratch));
            return;
        }
        (Ok(model), Ok((log, report))) => (log, report, model),
    };

    assert_eq!(visited, numbered(&model.records), "visited records differ");
    assert_eq!(report.records, model.records.len() as u64);
    assert_eq!(report.segments, model.segments);
    assert_eq!(report.generation, model.generation);
    assert_eq!(report.dropped_bytes, model.dropped);
    assert_eq!(log.last_seq(), model.records.len() as u64);
    for (name, len) in &model.lengths {
        assert_eq!(
            length(&dir.join(name)),
            Some(*len),
            "segment {name} after open"
        );
    }
    for (name, (generation, _, _, _)) in &written.segments {
        if *generation != model.generation {
            assert!(
                !dir.join(name).exists(),
                "an older generation was left behind"
            );
        }
    }
    if let Some(name) = &written.temporary {
        assert!(
            !dir.join(name).exists(),
            "an unfinished replacement was left behind"
        );
    }
    if written.foreign {
        assert!(
            dir.join(FOREIGN).exists(),
            "a file the log does not own was removed"
        );
    }

    let rt = runtime();
    let max_record = written.options.max_record_bytes;
    for _ in 0..input.byte() % 4 {
        let from_seq = u64::from(input.byte()) % (model.records.len() as u64 + 3);
        let max_records = usize::from(input.byte() % 6);
        let max_bytes = usize::from(u16::from_be_bytes([input.byte(), input.byte()]));
        let got = rt
            .block_on(log.read(from_seq, max_records, max_bytes))
            .expect("read of a log that opened");
        let got: Vec<(u64, Vec<u8>)> = got.into_iter().map(|e| (e.seq, e.bytes)).collect();
        assert_eq!(
            got,
            expected_read(&model.records, from_seq, max_records, max_bytes),
            "read({from_seq}, {max_records}, {max_bytes})"
        );
    }

    let mut records = model.records;
    for _ in 0..input.byte() % 4 {
        let len = usize::from(input.byte()) % (max_record + 2);
        let record = input.bytes(len);
        match rt.block_on(log.append(record.clone())) {
            Ok(seq) => {
                assert!(record.len() <= max_record);
                records.push(record);
                assert_eq!(
                    seq,
                    records.len() as u64,
                    "appended record numbered out of order"
                );
            }
            Err(LogError::RecordTooLarge { max }) => {
                assert_eq!(max, max_record);
                assert!(record.len() > max_record);
            }
            Err(other) => panic!("append failed: {other:?}"),
        }
    }
    assert_eq!(log.last_seq(), records.len() as u64);
    let all = rt
        .block_on(log.read(1, usize::MAX, usize::MAX))
        .expect("read everything");
    let all: Vec<(u64, Vec<u8>)> = all.into_iter().map(|e| (e.seq, e.bytes)).collect();
    assert_eq!(all, numbered(&records));
    drop(log);
    drop(rt);

    let (again, visited) = open(&dir, written.options);
    let (log, report) = again.expect("a log reopens after a clean close");
    assert_eq!(visited, numbered(&records));
    assert_eq!(report.records, records.len() as u64);
    assert_eq!(
        report.dropped_bytes, 0,
        "a clean close left something to cut"
    );
    assert_eq!(report.generation, model.generation);
    drop(log);
    drop(fs::remove_dir_all(scratch));
}

fuzz_target!(|data: &[u8]| {
    check(data);
});
