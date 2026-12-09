//! `FramedLog`: an append-only directory of segment files that stores opaque
//! byte records and acknowledges a record only when it is on disk.
//!
//! The Receipt WAL replica keeps its records on this log, and so will the
//! state journals of the Token Service and the Revocation service. The log
//! knows nothing about what it stores.
//!
//! # Layout
//!
//! A log is a directory, mode 0700, of segment files, mode 0600, named
//! `<generation>-<first sequence number>.log` with fixed-width decimal
//! numbers. A segment is a sequence of frames:
//!
//! ```text
//! +----------------+----------------+------------------+
//! | length: u32 LE | CRC-32: u32 LE | record bytes ... |
//! +----------------+----------------+------------------+
//! ```
//!
//! The checksum covers the four length bytes and the record, so a damaged
//! length cannot pass as a shorter record. Records are numbered from 1 in
//! the order they were acknowledged. A segment ends and the next begins when
//! the current one would pass `max_segment_bytes`.
//!
//! # One opener at a time
//!
//! [`FramedLog::open`] takes an exclusive advisory lock (`flock`) on the log
//! directory and holds it until the last handle to the log is dropped. A
//! second opener, in this process or another, gets [`LogError::InUse`]. A
//! file system that cannot lock makes `open` fail with [`LogError::Io`]: the
//! log never opens without the lock.
//!
//! Two writers on one directory would both number records from the same point
//! and interleave their frames, and the second one's recovery would cut the
//! first one's frame that was still being written.
//!
//! # What `Ok` means
//!
//! [`FramedLog::append`] returns `Ok(seq)` only after the frame has been
//! written to the segment file **and** `fdatasync` on that file has
//! returned success. When the frame is the first of a new segment, the
//! directory has been synchronised too, so the segment's name is durable.
//! After a power failure or a crash of the process, [`FramedLog::open`] finds
//! every record that was acknowledged, in the order it was acknowledged.
//!
//! `Err` means the record is not acknowledged. It may still be on disk: the
//! write can have completed and the synchronisation failed, and a later
//! [`FramedLog::open`] will then show it. A caller that retries after a
//! failure must therefore tolerate a duplicate. The Receipt WAL does, by
//! identifying each record with a digest.
//!
//! # After a failure
//!
//! A failed write or a failed synchronisation **poisons** the log. Every
//! later append, and every later replacement, returns
//! [`LogError::Poisoned`] until the log is opened again. After a failed
//! `fsync` the kernel may have discarded the dirty pages and may report
//! success on the next call, so no further acknowledgement could be trusted.
//! Opening again reads what is really on disk and repairs the tail. Every
//! clone of the poisoned handle must be dropped first: an open handle keeps
//! the directory locked, and [`LogError::InUse`] is the answer until it is
//! gone.
//!
//! # Group commit
//!
//! One dedicated thread owns the files, so that no disk wait happens on an
//! async executor thread. Appends that arrive while a synchronisation is in
//! progress are written together and share the next one. Each is
//! acknowledged only after that synchronisation has returned.
//!
//! # Recovery
//!
//! A crash can leave an incomplete frame at the end of the last segment.
//! [`FramedLog::open`] reads every segment frame by frame and stops at the
//! first frame that does not verify: one cut short before the end of its
//! header, one whose header announces more bytes than the file holds, or one
//! whose checksum does not match. What follows that point is inspected
//! before anything is done to it.
//!
//! The rest of the last segment is a **torn tail** when both of these hold:
//!
//! - no frame verifies at any byte offset within it: at no offset does a
//!   header announce a length within `max_record_bytes` such that the frame
//!   ends within the file and its CRC-32 matches;
//! - once its trailing zero bytes are set aside, it is no longer than one
//!   frame of the largest size the log accepts, [`FRAME_HEADER_LEN`] plus
//!   `max_record_bytes`.
//!
//! That is what one interrupted append leaves behind: the frame's header cut
//! short, its body cut short, or the frame on disk to its announced end with
//! blocks the file system never wrote, which read as zeros, possibly followed
//! by zeros where the file was extended or preallocated. None of it was
//! acknowledged: an append is acknowledged only after `fdatasync` has
//! returned, and a frame that is on disk whole and verifies is kept whether
//! or not its acknowledgement was sent. A torn tail is truncated at open,
//! described in [`OpenReport::torn_tail`] and logged at `warn` level.
//!
//! Anything else is damage, and the log refuses to open with
//! [`LogError::Corrupt`], which names the segment, the offset of the first
//! bad byte, the sequence number of the first record the damage hides and
//! what makes it damage ([`Damage`]): a frame that verifies after the bad
//! one, so that the damage is inside the written log and truncating would
//! cut a record that was written whole; a region of more than one frame; or
//! a segment that is not the last, since the log goes on to another segment
//! only once a segment is complete and synchronised. The file is left as it
//! was for a person to inspect, with the other replicas at hand. A missing
//! segment is [`LogError::Gap`].
//!
//! Two things follow from frames carrying nothing but a length and a
//! checksum. A damaged frame that is the very last one, with nothing
//! verifying after it, cannot be told from a torn write and is repaired:
//! that is the one record the log can lose (`known-limits` W8). And a record
//! whose bytes happen to contain what reads as a frame can make a true torn
//! tail look like damage, which errs toward refusing.
//!
//! # Compaction
//!
//! [`FramedLog::replace_with`] swaps the whole log for a new one, as a
//! journal does when it writes a snapshot. The new records are written to a
//! temporary file and synchronised, and the file is renamed to a name with a
//! higher generation number. That rename is the single commit point, and the
//! directory is synchronised after it. A crash before it leaves the old log, a
//! crash after it leaves the new one, and [`FramedLog::open`] removes
//! whatever the other side left behind.

use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread::JoinHandle;

use tokio::sync::oneshot;

use crate::crc32::{Crc32Hasher, crc32};

/// Bytes in the header of a frame: the length and the checksum.
pub const FRAME_HEADER_LEN: usize = 8;

/// Every this many records, the offset of the frame is remembered, so that a
/// read does not scan a whole segment to find its start.
const OFFSET_STRIDE: u64 = 256;
/// How many commands may wait for the writer thread. A caller that finds the
/// queue full is told so and is not made to wait: a replica that cannot keep
/// up answers 503 and the writer's quorum goes elsewhere.
const QUEUE_DEPTH: usize = 4096;
/// The most commands one group commit takes.
const MAX_BATCH: usize = 1024;
/// The mode of a log directory.
const DIRECTORY_MODE: u32 = 0o700;
/// The mode of a segment file.
const FILE_MODE: u32 = 0o600;
/// The permission bits that belong to the group and to others.
const OTHERS_MASK: u32 = 0o077;
/// The largest buffer read at once when scanning a segment.
const SCAN_BUFFER: usize = 64 * 1024;

/// What a log is allowed to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FramedLogOptions {
    /// The size at which the log starts a new segment. A segment is never
    /// larger, except one written by [`FramedLog::replace_with`], which is a
    /// single segment whatever its size.
    pub max_segment_bytes: u64,
    /// The largest record, in bytes. Longer records are refused when they are
    /// appended and are taken as damage when they are read, so that a damaged
    /// length field cannot make the log allocate without bound.
    pub max_record_bytes: usize,
}

impl Default for FramedLogOptions {
    fn default() -> Self {
        Self {
            max_segment_bytes: 64 * 1024 * 1024,
            max_record_bytes: 1024 * 1024,
        }
    }
}

impl FramedLogOptions {
    /// The size of the frame that holds a record of `len` bytes, or `None` if
    /// it overflows.
    fn frame_len(len: usize) -> Option<u64> {
        u64::try_from(len)
            .ok()?
            .checked_add(u64::try_from(FRAME_HEADER_LEN).ok()?)
    }

    fn check(&self) -> Result<(), LogError> {
        // A segment that cannot hold one record of the largest size would
        // rotate on every append, and the rotation rule could not be met.
        let largest = Self::frame_len(self.max_record_bytes).ok_or(LogError::InvalidOptions)?;
        if self.max_record_bytes == 0 || self.max_segment_bytes < largest {
            return Err(LogError::InvalidOptions);
        }
        // Record lengths are stored as 32-bit numbers.
        if u32::try_from(self.max_record_bytes).is_err() {
            return Err(LogError::InvalidOptions);
        }
        Ok(())
    }
}

/// Why a log operation did not complete.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// The log directory, or a file in it, can be read or written by
    /// someone other than its owner.
    #[error("the log directory or a file in it is accessible to others than its owner")]
    InsecurePermissions,
    /// Another handle, in this process or another, has the log open.
    #[error("the log directory is open elsewhere")]
    InUse,
    /// Something in the log directory that should be a plain file or
    /// directory is something else, such as a symbolic link.
    #[error("an entry of the log directory is not a plain file or directory")]
    NotPlain,
    /// The options cannot be met: a record limit of zero, or a segment that
    /// cannot hold a record of the largest size.
    #[error("the log options are not usable")]
    InvalidOptions,
    /// The record is longer than the log accepts.
    #[error("the record is longer than the limit of {max} bytes")]
    RecordTooLarge {
        /// The limit, in bytes.
        max: usize,
    },
    /// A segment is damaged inside the part of it that was written whole:
    /// what follows the damage is not a torn tail (see the module
    /// documentation, "Recovery"). The file is left as it was.
    #[error(
        "segment starting at record {first_seq} is damaged at byte {offset}, where record {damaged_seq} should begin: {why}"
    )]
    Corrupt {
        /// The sequence number of the first record of the damaged segment.
        first_seq: u64,
        /// The offset of the first byte that is not part of a frame that
        /// verifies.
        offset: u64,
        /// The sequence number of the record whose frame should begin at
        /// `offset`: the first record the damage hides. Frames carry no
        /// sequence number, so the first frame that verifies after the
        /// damage has a number above this one, and `damaged_seq + 1`
        /// exactly if the damage is one frame long.
        damaged_seq: u64,
        /// What makes the region damage rather than a torn tail.
        why: Damage,
    },
    /// A segment is missing, or the segments do not follow one another.
    #[error("the log is missing a segment or its segments do not follow one another")]
    Gap,
    /// An earlier write or synchronisation failed. The log accepts nothing
    /// until it is opened again.
    #[error("an earlier write or sync failed; the log must be reopened")]
    Poisoned,
    /// The writer's queue is full.
    #[error("the log writer is busy")]
    Busy,
    /// The writer thread has stopped.
    #[error("the log is closed")]
    Closed,
    /// The log was replaced while it was being read.
    #[error("the log was replaced while it was being read")]
    Replaced,
    /// The log has used every sequence number.
    #[error("the log has no sequence numbers left")]
    Exhausted,
    /// The operating system refused an operation.
    #[error("i/o error while {during}")]
    Io {
        /// What the log was doing.
        during: &'static str,
        /// What the operating system said.
        #[source]
        source: io::Error,
    },
}

/// Why the bytes after the last frame that verifies are damage and not a
/// torn tail, as [`LogError::Corrupt`] reports it. The module documentation,
/// "Recovery", defines a torn tail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Damage {
    /// The damaged segment is not the last one. The log goes on to another
    /// segment only once a segment is complete and synchronised, so every
    /// frame in this one was acknowledged.
    NotTheLastSegment {
        /// The offset of the first frame after the damage that verifies, if
        /// one was found.
        resumes_at: Option<u64>,
    },
    /// A frame that verifies begins after the damage. A frame that is on disk
    /// whole was written before the crash, so the damage is inside the
    /// written log, and truncating at the damage would cut that frame too.
    FrameFollows {
        /// The offset of the first frame after the damage that verifies.
        resumes_at: u64,
    },
    /// Trailing zeros aside, the bytes after the last good frame are more
    /// than one frame of the largest size the log accepts, which one
    /// interrupted append cannot leave.
    LongerThanOneFrame {
        /// How many bytes precede the trailing zeros.
        bytes: u64,
    },
    /// A frame inside the durable range failed to read. Every frame there was
    /// written and synchronised by this process, or verified when the log
    /// was opened, so the file changed underneath the log.
    InDurableRange,
}

impl std::fmt::Display for Damage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NotTheLastSegment {
                resumes_at: Some(at),
            } => write!(
                f,
                "the segment is not the last one, and a frame that verifies follows at byte {at}"
            ),
            Self::NotTheLastSegment { resumes_at: None } => {
                f.write_str("the segment is not the last one")
            }
            Self::FrameFollows { resumes_at } => write!(
                f,
                "a frame that verifies follows at byte {resumes_at}, so the damage is inside the written log"
            ),
            Self::LongerThanOneFrame { bytes } => write!(
                f,
                "{bytes} bytes before the trailing zeros is more than one frame, which one interrupted append cannot leave"
            ),
            Self::InDurableRange => f.write_str(
                "the frame is inside the durable range, which was verified when the log was opened",
            ),
        }
    }
}

fn io_error(during: &'static str) -> impl FnOnce(io::Error) -> LogError {
    move |source| LogError::Io { during, source }
}

/// The write side of one segment file. A trait so that a test can make a
/// write or a synchronisation fail.
pub trait SegmentWriter: Send + 'static {
    /// Appends `bytes` to the file. A short write is an error.
    ///
    /// # Errors
    /// Returns the operating system's error.
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()>;

    /// Makes everything written so far durable, including the file's length,
    /// as `fdatasync` does.
    ///
    /// # Errors
    /// Returns the operating system's error.
    fn sync_data(&mut self) -> io::Result<()>;
}

/// How segment files are created and reopened. [`OsSegments`] is the real
/// thing; a test supplies one whose files fail on demand.
pub trait SegmentOpener: Send + Sync + 'static {
    /// Creates a new, empty file, mode 0600, and fails if the path exists.
    ///
    /// # Errors
    /// Returns the operating system's error.
    fn create(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>>;

    /// Opens an existing file for appending.
    ///
    /// # Errors
    /// Returns the operating system's error.
    fn append(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>>;
}

/// Segment files on the local disk.
#[derive(Debug, Clone, Copy, Default)]
pub struct OsSegments;

struct OsSegment(File);

impl SegmentWriter for OsSegment {
    fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        Write::write_all(&mut self.0, bytes)
    }

    fn sync_data(&mut self) -> io::Result<()> {
        self.0.sync_data()
    }
}

impl SegmentOpener for OsSegments {
    fn create(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        let file = OpenOptions::new()
            .create_new(true)
            .append(true)
            .mode(FILE_MODE)
            .open(path)?;
        Ok(Box::new(OsSegment(file)))
    }

    fn append(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        let file = OpenOptions::new().append(true).open(path)?;
        Ok(Box::new(OsSegment(file)))
    }
}

/// What opening a log found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenReport {
    /// How many records the log holds.
    pub records: u64,
    /// How many segment files it has.
    pub segments: usize,
    /// How many bytes were cut from the end of the last segment because they
    /// were a torn tail: the `bytes` of [`OpenReport::torn_tail`], or zero
    /// after a clean shutdown.
    pub dropped_bytes: u64,
    /// The generation of the log: how many times it has been replaced.
    pub generation: u64,
    /// The torn tail that was cut from the last segment, if there was one.
    /// The module documentation, "Recovery", says what counts as one.
    pub torn_tail: Option<TornTail>,
}

/// A torn tail that [`FramedLog::open`] cut from the last segment.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TornTail {
    /// The sequence number of the first record of the segment.
    pub first_seq: u64,
    /// The offset at which the segment was truncated: the end of its last
    /// frame that verifies, which is the file's length now.
    pub offset: u64,
    /// How many bytes were cut.
    pub bytes: u64,
    /// What the cut bytes were.
    pub kind: TornTailKind,
}

/// What a torn tail was found to hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TornTailKind {
    /// Fewer bytes than a frame header: the header was cut short.
    ShortHeader,
    /// A header whose announced length reaches past the end of the file: the
    /// body was cut short.
    ShortBody,
    /// A frame that is present to its announced end and does not verify:
    /// its blocks were not all written, or it was the last frame and was
    /// damaged, which the log cannot tell apart.
    Unverified,
    /// Nothing but zero bytes: space that was extended or preallocated and
    /// never written.
    Zeros,
}

/// One record read from the log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogEntry {
    /// The sequence number of the record, counted from 1.
    pub seq: u64,
    /// The record.
    pub bytes: Vec<u8>,
}

/// What is known about one segment file.
#[derive(Debug, Clone)]
struct SegmentInfo {
    path: PathBuf,
    first_seq: u64,
    count: u64,
    /// The length of the valid part of the file.
    len: u64,
    /// The offset of frame 0, `OFFSET_STRIDE`, twice that and so on.
    offsets: Vec<u64>,
}

impl SegmentInfo {
    fn empty(path: PathBuf, first_seq: u64) -> Self {
        Self {
            path,
            first_seq,
            count: 0,
            len: 0,
            offsets: Vec::new(),
        }
    }

    /// Notes a frame of `frame_len` bytes appended at the current end.
    fn note_frame(&mut self, frame_len: u64) -> Option<()> {
        if self.count.is_multiple_of(OFFSET_STRIDE) {
            self.offsets.push(self.len);
        }
        self.count = self.count.checked_add(1)?;
        self.len = self.len.checked_add(frame_len)?;
        Some(())
    }

    fn next_seq(&self) -> Option<u64> {
        self.first_seq.checked_add(self.count)
    }
}

/// The view of the log that readers see: only what is durable.
#[derive(Debug)]
struct Meta {
    generation: u64,
    /// The last element is the active segment, as of the last
    /// synchronisation.
    segments: Vec<SegmentInfo>,
}

impl Meta {
    fn last_seq(&self) -> u64 {
        self.segments.last().map_or(0, |segment| {
            segment
                .first_seq
                .saturating_add(segment.count)
                .saturating_sub(1)
        })
    }
}

struct Shared {
    dir: PathBuf,
    options: FramedLogOptions,
    meta: Mutex<Meta>,
    poisoned: AtomicBool,
}

impl Shared {
    fn meta(&self) -> MutexGuard<'_, Meta> {
        // The metadata is replaced whole under the lock, so it is consistent
        // at every point a panic could reach.
        self.meta.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

type Reply<T> = oneshot::Sender<Result<T, LogError>>;

enum Command {
    Append {
        record: Vec<u8>,
        reply: Reply<u64>,
    },
    Replace {
        records: Vec<Vec<u8>>,
        reply: Reply<()>,
    },
}

struct Inner {
    shared: Arc<Shared>,
    sender: Option<SyncSender<Command>>,
    thread: Mutex<Option<JoinHandle<()>>>,
    /// Held for as long as the log is open. It is declared last so that it is
    /// released after `drop` has waited for the writer thread, which is the
    /// last thing to use the files.
    _directory_lock: File,
}

impl Drop for Inner {
    fn drop(&mut self) {
        // Closing the queue ends the writer thread once it has answered what
        // it already holds. Waiting for it means the files are closed when
        // the last handle is gone, so the directory can be opened again.
        drop(self.sender.take());
        let handle = self
            .thread
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(handle) = handle {
            drop(handle.join());
        }
    }
}

/// An append-only log of byte records. See the module documentation for what
/// an acknowledgement means. Cloning gives another handle to the same log.
#[derive(Clone)]
pub struct FramedLog {
    inner: Arc<Inner>,
}

impl std::fmt::Debug for FramedLog {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FramedLog")
            .field("dir", &self.inner.shared.dir)
            .field("poisoned", &self.is_poisoned())
            .finish_non_exhaustive()
    }
}

impl FramedLog {
    /// Opens the log in `dir`, creating it if the directory does not exist.
    ///
    /// `visit` is called with the sequence number and bytes of every record
    /// in the log, in order, before this function returns. It reads from the
    /// disk and blocks: call it before serving, or from a blocking task.
    ///
    /// # Errors
    /// Returns [`LogError`] when the directory or a file in it is accessible
    /// to others, when a segment is damaged beyond a torn tail (see the
    /// module documentation, "Recovery") or missing, or when the operating
    /// system refuses.
    pub fn open(
        dir: &Path,
        options: FramedLogOptions,
        visit: &mut dyn FnMut(u64, &[u8]),
    ) -> Result<(Self, OpenReport), LogError> {
        Self::open_with(dir, options, Arc::new(OsSegments), visit)
    }

    /// As [`FramedLog::open`], with files made by `opener`.
    ///
    /// # Errors
    /// As [`FramedLog::open`].
    pub fn open_with(
        dir: &Path,
        options: FramedLogOptions,
        opener: Arc<dyn SegmentOpener>,
        visit: &mut dyn FnMut(u64, &[u8]),
    ) -> Result<(Self, OpenReport), LogError> {
        options.check()?;
        prepare_directory(dir)?;
        // The lock comes before anything is read: recovery may truncate the
        // last segment, which is only safe when nobody else is appending.
        let directory_lock = lock_directory(dir)?;
        let recovered = recover(dir, &options, opener.as_ref(), visit)?;
        let report = OpenReport {
            records: recovered.records,
            segments: recovered.segments.len(),
            dropped_bytes: recovered.torn_tail.map_or(0, |torn| torn.bytes),
            generation: recovered.generation,
            torn_tail: recovered.torn_tail,
        };
        let active = recovered.segments.last().cloned().ok_or(LogError::Gap)?;
        let file = opener
            .append(&active.path)
            .map_err(io_error("opening the last segment"))?;
        let next_seq = active.next_seq().ok_or(LogError::Exhausted)?;
        let shared = Arc::new(Shared {
            dir: dir.to_path_buf(),
            options,
            meta: Mutex::new(Meta {
                generation: recovered.generation,
                segments: recovered.segments,
            }),
            poisoned: AtomicBool::new(false),
        });
        let writer = Writer {
            shared: shared.clone(),
            opener,
            generation: recovered.generation,
            active,
            file,
            next_seq,
            poisoned: false,
        };
        let (sender, receiver) = mpsc::sync_channel(QUEUE_DEPTH);
        let handle = std::thread::Builder::new()
            .name("tatarus-wal-writer".to_owned())
            .spawn(move || writer.run(&receiver))
            .map_err(io_error("starting the writer thread"))?;
        Ok((
            Self {
                inner: Arc::new(Inner {
                    shared,
                    sender: Some(sender),
                    thread: Mutex::new(Some(handle)),
                    _directory_lock: directory_lock,
                }),
            },
            report,
        ))
    }

    /// Appends one record and returns its sequence number once it is
    /// durable. See the module documentation for the exact guarantee.
    ///
    /// # Errors
    /// Returns [`LogError::RecordTooLarge`] for a record over the limit,
    /// [`LogError::Poisoned`] when an earlier write or synchronisation
    /// failed, [`LogError::Busy`] when the writer's queue is full, and
    /// [`LogError::Io`] when this record's write or synchronisation failed.
    pub async fn append(&self, record: Vec<u8>) -> Result<u64, LogError> {
        let max = self.inner.shared.options.max_record_bytes;
        if record.len() > max {
            return Err(LogError::RecordTooLarge { max });
        }
        let (reply, answer) = oneshot::channel();
        self.submit(Command::Append { record, reply })?;
        answer.await.map_err(|_| LogError::Closed)?
    }

    /// Replaces the whole log with `records`, which are numbered from 1.
    ///
    /// The new records are written to a temporary file, synchronised and
    /// renamed over the log, and the directory is synchronised. A crash at
    /// any point leaves either the old log or the new one. The replacement is
    /// one segment, whatever its size: the next append starts another.
    ///
    /// Appends queued before this call are acknowledged first, and appends
    /// queued after it go to the new log.
    ///
    /// # Errors
    /// Returns [`LogError::RecordTooLarge`] when a record is over the limit
    /// and [`LogError::Poisoned`] when the log is poisoned. When writing or
    /// synchronising the new file fails the old log is intact and this log is
    /// poisoned. When the temporary file cannot be created or renamed the old
    /// log is intact and in use.
    pub async fn replace_with(&self, records: Vec<Vec<u8>>) -> Result<(), LogError> {
        let max = self.inner.shared.options.max_record_bytes;
        if records.iter().any(|record| record.len() > max) {
            return Err(LogError::RecordTooLarge { max });
        }
        let (reply, answer) = oneshot::channel();
        self.submit(Command::Replace { records, reply })?;
        answer.await.map_err(|_| LogError::Closed)?
    }

    /// Reads records from the log, starting at `from_seq`.
    ///
    /// At most `max_records` records are returned, and their total size stays
    /// within `max_bytes` unless the first record alone is larger. Only
    /// records that are already durable are read. A `from_seq` past the end
    /// returns nothing.
    ///
    /// # Errors
    /// Returns [`LogError::Corrupt`] when a record inside the durable range
    /// fails its checksum, [`LogError::Replaced`] when the log was replaced
    /// during the read, and [`LogError::Io`] when the disk refuses.
    pub async fn read(
        &self,
        from_seq: u64,
        max_records: usize,
        max_bytes: usize,
    ) -> Result<Vec<LogEntry>, LogError> {
        let shared = self.inner.shared.clone();
        tokio::task::spawn_blocking(move || read_entries(&shared, from_seq, max_records, max_bytes))
            .await
            .map_err(|_| LogError::Closed)?
    }

    /// The sequence number of the last durable record, or 0 for an empty
    /// log.
    #[must_use]
    pub fn last_seq(&self) -> u64 {
        self.inner.shared.meta().last_seq()
    }

    /// Whether a write or synchronisation has failed since the log was
    /// opened. A poisoned log accepts nothing.
    #[must_use]
    pub fn is_poisoned(&self) -> bool {
        self.inner.shared.poisoned.load(Ordering::SeqCst)
    }

    fn submit(&self, command: Command) -> Result<(), LogError> {
        if self.is_poisoned() {
            return Err(LogError::Poisoned);
        }
        let sender = self.inner.sender.as_ref().ok_or(LogError::Closed)?;
        match sender.try_send(command) {
            Ok(()) => Ok(()),
            Err(TrySendError::Full(_)) => Err(LogError::Busy),
            Err(TrySendError::Disconnected(_)) => Err(LogError::Closed),
        }
    }
}

// ---- File names ----------------------------------------------------------

const SEGMENT_SUFFIX: &str = ".log";
const TEMPORARY_SUFFIX: &str = ".tmp";

fn segment_name(generation: u64, first_seq: u64) -> String {
    format!("{generation:010}-{first_seq:020}{SEGMENT_SUFFIX}")
}

fn digits(text: &str, width: usize) -> Option<u64> {
    if text.len() != width || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse().ok()
}

/// Reads `<generation>-<first_seq>.log`, or `None` for any other name.
fn parse_segment_name(name: &str) -> Option<(u64, u64)> {
    let stem = name.strip_suffix(SEGMENT_SUFFIX)?;
    let (generation, first_seq) = stem.split_once('-')?;
    Some((digits(generation, 10)?, digits(first_seq, 20)?))
}

fn sync_directory(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

// ---- Recovery ------------------------------------------------------------

struct Recovered {
    generation: u64,
    segments: Vec<SegmentInfo>,
    records: u64,
    torn_tail: Option<TornTail>,
}

/// Checks that `path` is a plain file or directory of the expected kind that
/// only its owner can use.
fn check_plain(path: &Path, directory: bool) -> Result<fs::Metadata, LogError> {
    let metadata = fs::symlink_metadata(path).map_err(io_error("inspecting the log directory"))?;
    let kind_ok = if directory {
        metadata.file_type().is_dir()
    } else {
        metadata.file_type().is_file()
    };
    if !kind_ok {
        return Err(LogError::NotPlain);
    }
    if metadata.mode() & OTHERS_MASK != 0 {
        return Err(LogError::InsecurePermissions);
    }
    Ok(metadata)
}

fn prepare_directory(dir: &Path) -> Result<(), LogError> {
    match fs::symlink_metadata(dir) {
        Ok(_) => check_plain(dir, true).map(drop),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DirBuilder::new()
                .mode(DIRECTORY_MODE)
                .create(dir)
                .map_err(io_error("creating the log directory"))?;
            if let Some(parent) = dir.parent().filter(|p| !p.as_os_str().is_empty()) {
                sync_directory(parent).map_err(io_error("syncing the parent directory"))?;
            }
            Ok(())
        }
        Err(source) => Err(LogError::Io {
            during: "inspecting the log directory",
            source,
        }),
    }
}

/// Takes the exclusive lock that keeps a second opener out of `dir`.
///
/// The lock is on the directory itself, so the log has no file of its own for
/// it. It belongs to the open file description, so the operating system
/// releases it when the process ends, however it ends: a crashed process
/// leaves nothing behind that blocks its successor.
fn lock_directory(dir: &Path) -> Result<File, LogError> {
    let file = File::open(dir).map_err(io_error("opening the log directory to lock it"))?;
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(LogError::InUse),
        Err(fs::TryLockError::Error(source)) => Err(LogError::Io {
            during: "locking the log directory",
            source,
        }),
    }
}

fn recover(
    dir: &Path,
    options: &FramedLogOptions,
    opener: &dyn SegmentOpener,
    visit: &mut dyn FnMut(u64, &[u8]),
) -> Result<Recovered, LogError> {
    let mut found: Vec<(u64, u64, PathBuf)> = Vec::new();
    for entry in fs::read_dir(dir).map_err(io_error("listing the log directory"))? {
        let entry = entry.map_err(io_error("listing the log directory"))?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let path = entry.path();
        if let Some(stem) = name.strip_suffix(TEMPORARY_SUFFIX) {
            // A temporary file is an unfinished replacement. Its rename never
            // happened, so the log it was meant to replace is the log.
            if parse_segment_name(stem).is_some() {
                fs::remove_file(&path).map_err(io_error("removing an unfinished replacement"))?;
            }
            continue;
        }
        if let Some((generation, first_seq)) = parse_segment_name(name) {
            check_plain(&path, false)?;
            found.push((generation, first_seq, path));
        }
    }

    if found.is_empty() {
        let path = dir.join(segment_name(0, 1));
        drop(
            opener
                .create(&path)
                .map_err(io_error("creating the first segment"))?,
        );
        sync_directory(dir).map_err(io_error("syncing the log directory"))?;
        found.push((0, 1, path));
    }

    let generation = found.iter().map(|(g, _, _)| *g).max().unwrap_or(0);
    let mut stale = false;
    found.retain(|(g, _, path)| {
        if *g == generation {
            return true;
        }
        // The replacement that wrote the higher generation was committed
        // before the crash; what it was meant to remove is removed now.
        stale = true;
        drop(fs::remove_file(path));
        false
    });
    if stale {
        sync_directory(dir).map_err(io_error("syncing the log directory"))?;
    }
    found.sort_by_key(|(_, first_seq, _)| *first_seq);

    let mut segments: Vec<SegmentInfo> = Vec::with_capacity(found.len());
    let mut expected = 1u64;
    let mut torn_tail = None;
    let last_index = found.len().saturating_sub(1);
    for (index, (_, first_seq, path)) in found.into_iter().enumerate() {
        if first_seq != expected {
            return Err(LogError::Gap);
        }
        let is_last = index == last_index;
        let scan = scan_segment(&path, first_seq, options.max_record_bytes, visit)?;
        if scan.valid_len != scan.file_len {
            torn_tail = Some(judge_tail(&path, first_seq, &scan, options, is_last)?);
        }
        expected = first_seq
            .checked_add(scan.count)
            .ok_or(LogError::Exhausted)?;
        segments.push(SegmentInfo {
            path,
            first_seq,
            count: scan.count,
            len: scan.valid_len,
            offsets: scan.offsets,
        });
    }
    Ok(Recovered {
        generation,
        segments,
        records: expected.saturating_sub(1),
        torn_tail,
    })
}

/// Decides what the bytes after the last frame that verifies are. A torn
/// tail, as the module documentation defines it, is truncated and described;
/// anything else is damage, and the file is left as it is.
fn judge_tail(
    path: &Path,
    first_seq: u64,
    scan: &Scan,
    options: &FramedLogOptions,
    is_last: bool,
) -> Result<TornTail, LogError> {
    let offset = scan.valid_len;
    let damaged_seq = first_seq
        .checked_add(scan.count)
        .ok_or(LogError::Exhausted)?;
    let tail = inspect_tail(path, offset, scan.file_len, options.max_record_bytes)?;
    let corrupt = |why: Damage| LogError::Corrupt {
        first_seq,
        offset,
        damaged_seq,
        why,
    };
    if !is_last {
        return Err(corrupt(Damage::NotTheLastSegment {
            resumes_at: tail.resumes_at,
        }));
    }
    if let Some(resumes_at) = tail.resumes_at {
        return Err(corrupt(Damage::FrameFollows { resumes_at }));
    }
    let one_frame =
        FramedLogOptions::frame_len(options.max_record_bytes).ok_or(LogError::InvalidOptions)?;
    if tail.written_len > one_frame {
        return Err(corrupt(Damage::LongerThanOneFrame {
            bytes: tail.written_len,
        }));
    }
    let bytes = scan.file_len.saturating_sub(offset);
    let kind = tail.kind(bytes);
    truncate(path, offset)?;
    tracing::warn!(
        segment = first_seq,
        offset,
        bytes,
        ?kind,
        "cut a torn tail from the last segment of the log"
    );
    Ok(TornTail {
        first_seq,
        offset,
        bytes,
        kind,
    })
}

/// What the bytes after the last frame that verifies were found to hold.
struct Tail {
    /// The first bytes of the region, up to a frame header's worth.
    header: [u8; FRAME_HEADER_LEN],
    /// How many of `header` were read: fewer than [`FRAME_HEADER_LEN`] when
    /// the region is shorter than a header.
    header_len: usize,
    /// How many bytes of the region precede its trailing zeros. Zero when the
    /// region is all zeros.
    written_len: u64,
    /// The offset of the first frame that verifies after the first byte of
    /// the region, if there is one.
    resumes_at: Option<u64>,
}

impl Tail {
    /// What a region of `len` bytes that was judged a torn tail holds.
    fn kind(&self, len: u64) -> TornTailKind {
        if self.written_len == 0 {
            return TornTailKind::Zeros;
        }
        if self.header_len < FRAME_HEADER_LEN {
            return TornTailKind::ShortHeader;
        }
        let announced = split_header(&self.header).map_or(u64::MAX, |(length_bytes, _)| {
            u64::from(u32::from_le_bytes(length_bytes)).saturating_add(header_len_u64())
        });
        if announced > len {
            TornTailKind::ShortBody
        } else {
            TornTailKind::Unverified
        }
    }
}

fn header_len_u64() -> u64 {
    u64::try_from(FRAME_HEADER_LEN).unwrap_or(8)
}

/// Reads the bytes of `path` from `start`, where no frame verifies, to
/// `file_len`, and finds out whether a frame verifies at any later offset
/// and how far the non-zero bytes reach.
///
/// Every offset is tried: the frame at `start` may have a damaged length
/// field, so the next frame can begin anywhere. A candidate costs a checksum
/// of at most `max_record` bytes, and only a header that announces a length
/// within the limit and a frame that ends within the file is a candidate.
fn inspect_tail(
    path: &Path,
    start: u64,
    file_len: u64,
    max_record: usize,
) -> Result<Tail, LogError> {
    let mut file = File::open(path).map_err(io_error("opening a segment to inspect its tail"))?;
    file.seek(SeekFrom::Start(start))
        .map_err(io_error("seeking in a segment"))?;
    // Candidates are checked through a second handle, so that the sweep
    // below keeps its place.
    let mut verifier =
        File::open(path).map_err(io_error("opening a segment to inspect its tail"))?;
    let mut reader =
        BufReader::with_capacity(SCAN_BUFFER, file.take(file_len.saturating_sub(start)));
    let mut tail = Tail {
        header: [0; FRAME_HEADER_LEN],
        header_len: 0,
        written_len: 0,
        resumes_at: None,
    };
    // The last `FRAME_HEADER_LEN` bytes read, and the offset of the first.
    let mut window = [0u8; FRAME_HEADER_LEN];
    let mut in_window = 0usize;
    let mut window_start = start;
    let mut position = start;
    let mut chunk = vec![0u8; SCAN_BUFFER];
    loop {
        let read = read_fully(&mut reader, &mut chunk).map_err(io_error("reading a segment"))?;
        if read == 0 {
            return Ok(tail);
        }
        for &byte in chunk.get(..read).unwrap_or_default() {
            if byte != 0 {
                tail.written_len = position.saturating_sub(start).saturating_add(1);
            }
            if let Some(slot) = tail.header.get_mut(tail.header_len) {
                *slot = byte;
                tail.header_len = tail.header_len.saturating_add(1);
            }
            if in_window < FRAME_HEADER_LEN {
                if let Some(slot) = window.get_mut(in_window) {
                    *slot = byte;
                }
                in_window = in_window.saturating_add(1);
            } else {
                window.rotate_left(1);
                if let Some(last) = window.last_mut() {
                    *last = byte;
                }
                window_start = window_start.saturating_add(1);
            }
            position = position.saturating_add(1);
            if in_window == FRAME_HEADER_LEN
                && window_start > start
                && frame_verifies_at(&mut verifier, &window, window_start, file_len, max_record)?
            {
                tail.resumes_at = Some(window_start);
                return Ok(tail);
            }
        }
    }
}

/// Whether a frame that verifies begins at `offset`, whose header is
/// `header`: the announced length is within `max_record`, the frame ends
/// within the file and the checksum matches.
fn frame_verifies_at(
    file: &mut File,
    header: &[u8; FRAME_HEADER_LEN],
    offset: u64,
    file_len: u64,
    max_record: usize,
) -> Result<bool, LogError> {
    let Some((length_bytes, crc_bytes)) = split_header(header) else {
        return Ok(false);
    };
    let raw_len = u32::from_le_bytes(length_bytes);
    let Ok(length) = usize::try_from(raw_len) else {
        return Ok(false);
    };
    if length > max_record {
        return Ok(false);
    }
    let body_start = offset.saturating_add(header_len_u64());
    let fits = body_start
        .checked_add(u64::from(raw_len))
        .is_some_and(|end| end <= file_len);
    if !fits {
        return Ok(false);
    }
    file.seek(SeekFrom::Start(body_start))
        .map_err(io_error("seeking in a segment"))?;
    stream_crc_matches(file, &length_bytes, u32::from_le_bytes(crc_bytes), length)
        .map_err(io_error("reading a segment"))
}

/// Splits a frame header into its length and checksum fields.
fn split_header(header: &[u8; FRAME_HEADER_LEN]) -> Option<([u8; 4], [u8; 4])> {
    let (length_bytes, crc_bytes) = header.split_at(4);
    Some((
        <[u8; 4]>::try_from(length_bytes).ok()?,
        <[u8; 4]>::try_from(crc_bytes).ok()?,
    ))
}

fn truncate(path: &Path, len: u64) -> Result<(), LogError> {
    let file = OpenOptions::new()
        .write(true)
        .open(path)
        .map_err(io_error("opening the last segment to repair it"))?;
    file.set_len(len)
        .map_err(io_error("truncating the last segment"))?;
    file.sync_all()
        .map_err(io_error("syncing the repaired segment"))
}

struct Scan {
    count: u64,
    valid_len: u64,
    file_len: u64,
    offsets: Vec<u64>,
}

/// Reads until `buf` is full or the file ends, and returns how many bytes it
/// read.
fn read_fully(reader: &mut impl Read, buf: &mut [u8]) -> io::Result<usize> {
    let mut filled = 0usize;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        match reader.read(rest) {
            Ok(0) => break,
            Ok(n) => filled = filled.saturating_add(n),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(filled)
}

/// The result of reading one frame.
enum Frame {
    /// The file ends cleanly before this frame.
    End,
    /// The frame is incomplete or fails its checksum.
    Bad,
    /// The frame is complete on disk and passes CRC-32, but exceeds `max_record`
    /// (`TG-AUD-021`: must refuse reopen rather than truncate durable records).
    ValidOverLimit,
    /// A good frame of this many bytes in total.
    Good(u64),
}

fn stream_verify_oversized_crc(
    reader: &mut impl Read,
    length_bytes: &[u8; 4],
    expected_crc: u32,
    remaining: usize,
) -> io::Result<Frame> {
    if stream_crc_matches(reader, length_bytes, expected_crc, remaining)? {
        Ok(Frame::ValidOverLimit)
    } else {
        Ok(Frame::Bad)
    }
}

/// Whether the checksum over `length_bytes` and the next `remaining` bytes of
/// `reader` is `expected_crc`, without holding the body in memory. A body
/// the reader cannot supply in full does not match.
fn stream_crc_matches(
    reader: &mut impl Read,
    length_bytes: &[u8; 4],
    expected_crc: u32,
    mut remaining: usize,
) -> io::Result<bool> {
    let mut hasher = Crc32Hasher::new();
    hasher.update(length_bytes);
    let mut chunk = [0u8; 8 * 1024];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let Some(slice) = chunk.get_mut(..want) else {
            return Ok(false);
        };
        if read_fully(reader, slice)? < want {
            return Ok(false);
        }
        hasher.update(slice);
        remaining = remaining.saturating_sub(want);
    }
    Ok(hasher.finalize() == expected_crc)
}

fn read_frame(
    reader: &mut impl Read,
    max_record: usize,
    remaining_after_header: Option<u64>,
    buffer: &mut Vec<u8>,
) -> io::Result<Frame> {
    let mut header = [0u8; FRAME_HEADER_LEN];
    match read_fully(reader, &mut header)? {
        0 => return Ok(Frame::End),
        n if n < FRAME_HEADER_LEN => return Ok(Frame::Bad),
        _ => {}
    }
    let Some((length_bytes, crc_bytes)) = split_header(&header) else {
        return Ok(Frame::Bad);
    };
    let raw_len = u32::from_le_bytes(length_bytes);
    let expected_crc = u32::from_le_bytes(crc_bytes);
    let Ok(length) = usize::try_from(raw_len) else {
        return Ok(Frame::Bad);
    };
    if length > max_record {
        let fits_in_file = remaining_after_header.is_some_and(|rem| u64::from(raw_len) <= rem);
        if !fits_in_file {
            return Ok(Frame::Bad);
        }
        return stream_verify_oversized_crc(reader, &length_bytes, expected_crc, length);
    }
    buffer.clear();
    buffer.resize(length, 0);
    if read_fully(reader, buffer)? < length {
        return Ok(Frame::Bad);
    }
    if crc32(&[length_bytes.as_slice(), buffer.as_slice()]) != expected_crc {
        return Ok(Frame::Bad);
    }
    let total = FramedLogOptions::frame_len(length).unwrap_or(u64::MAX);
    Ok(Frame::Good(total))
}

fn scan_segment(
    path: &Path,
    first_seq: u64,
    max_record: usize,
    visit: &mut dyn FnMut(u64, &[u8]),
) -> Result<Scan, LogError> {
    let file = File::open(path).map_err(io_error("opening a segment"))?;
    let file_len = file
        .metadata()
        .map_err(io_error("reading a segment's size"))?
        .len();
    let mut reader = BufReader::with_capacity(SCAN_BUFFER, file);
    let mut buffer = Vec::new();
    let mut info = SegmentInfo::empty(path.to_path_buf(), first_seq);
    loop {
        let remaining_after_header = file_len
            .checked_sub(info.len)
            .and_then(|rem| rem.checked_sub(header_len_u64()));
        match read_frame(&mut reader, max_record, remaining_after_header, &mut buffer)
            .map_err(io_error("reading a segment"))?
        {
            Frame::End | Frame::Bad => break,
            Frame::ValidOverLimit => {
                return Err(LogError::RecordTooLarge { max: max_record });
            }
            Frame::Good(total) => {
                let seq = first_seq
                    .checked_add(info.count)
                    .ok_or(LogError::Exhausted)?;
                info.note_frame(total).ok_or(LogError::Exhausted)?;
                visit(seq, &buffer);
            }
        }
    }
    Ok(Scan {
        count: info.count,
        valid_len: info.len,
        file_len,
        offsets: info.offsets,
    })
}

// ---- Reading -------------------------------------------------------------

fn read_entries(
    shared: &Shared,
    from_seq: u64,
    max_records: usize,
    max_bytes: usize,
) -> Result<Vec<LogEntry>, LogError> {
    let from_seq = from_seq.max(1);
    // The segment list is copied so that the lock is not held while the disk
    // is read. Only the durable part of each segment is read.
    let segments: Vec<SegmentInfo> = {
        let meta = shared.meta();
        meta.segments
            .iter()
            .filter(|segment| {
                segment.count > 0 && segment.first_seq.saturating_add(segment.count) > from_seq
            })
            .cloned()
            .collect()
    };
    let mut out: Vec<LogEntry> = Vec::new();
    let mut bytes_so_far = 0usize;
    let mut buffer = Vec::new();
    for segment in segments {
        let skip = from_seq.saturating_sub(segment.first_seq);
        let stride_index = usize::try_from(skip / OFFSET_STRIDE).unwrap_or(usize::MAX);
        // Start at the nearest remembered frame at or before `from_seq`. If
        // the index has no such entry, start at the beginning of the segment.
        let (start_offset, skipped_records) = match segment.offsets.get(stride_index) {
            Some(offset) => (*offset, stride_index_to_records(stride_index)),
            None => (0, 0),
        };
        let mut seq = segment.first_seq.saturating_add(skipped_records);
        let mut file = match File::open(&segment.path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(LogError::Replaced);
            }
            Err(source) => {
                return Err(LogError::Io {
                    during: "opening a segment to read it",
                    source,
                });
            }
        };
        file.seek(SeekFrom::Start(start_offset))
            .map_err(io_error("seeking in a segment"))?;
        let mut reader = BufReader::with_capacity(
            SCAN_BUFFER,
            file.take(segment.len.saturating_sub(start_offset)),
        );
        let segment_end = segment.first_seq.saturating_add(segment.count);
        while seq < segment_end {
            match read_frame(
                &mut reader,
                shared.options.max_record_bytes,
                None,
                &mut buffer,
            )
            .map_err(io_error("reading a segment"))?
            {
                Frame::Good(_) => {}
                // Inside the durable range every frame was written and
                // synchronised by this process, so a bad one is damage.
                Frame::End | Frame::Bad | Frame::ValidOverLimit => {
                    return Err(LogError::Corrupt {
                        first_seq: segment.first_seq,
                        offset: start_offset,
                        damaged_seq: seq,
                        why: Damage::InDurableRange,
                    });
                }
            }
            if seq >= from_seq {
                if out.len() >= max_records {
                    return Ok(out);
                }
                let would_be = bytes_so_far.saturating_add(buffer.len());
                if !out.is_empty() && would_be > max_bytes {
                    return Ok(out);
                }
                bytes_so_far = would_be;
                out.push(LogEntry {
                    seq,
                    bytes: buffer.clone(),
                });
            }
            seq = seq.saturating_add(1);
        }
    }
    Ok(out)
}

fn stride_index_to_records(stride_index: usize) -> u64 {
    u64::try_from(stride_index)
        .unwrap_or(u64::MAX)
        .saturating_mul(OFFSET_STRIDE)
}

// ---- The writer thread ---------------------------------------------------

struct Writer {
    shared: Arc<Shared>,
    opener: Arc<dyn SegmentOpener>,
    generation: u64,
    /// The active segment, including frames written and not yet synchronised.
    active: SegmentInfo,
    file: Box<dyn SegmentWriter>,
    next_seq: u64,
    poisoned: bool,
}

/// Records written to the file and waiting for the synchronisation that
/// acknowledges them.
type Waiting = Vec<(Reply<u64>, u64)>;

impl Writer {
    fn run(mut self, receiver: &Receiver<Command>) {
        while let Ok(first) = receiver.recv() {
            // Whatever is already queued is written with this command and
            // shares its synchronisation: that is the group commit.
            let mut batch = vec![first];
            while batch.len() < MAX_BATCH {
                match receiver.try_recv() {
                    Ok(command) => batch.push(command),
                    Err(_) => break,
                }
            }
            self.process(batch);
        }
    }

    fn process(&mut self, batch: Vec<Command>) {
        let mut waiting: Waiting = Vec::new();
        for command in batch {
            match command {
                Command::Append { record, reply } => {
                    if self.poisoned {
                        drop(reply.send(Err(LogError::Poisoned)));
                        continue;
                    }
                    match self.write_record(&record, &mut waiting) {
                        Ok(seq) => waiting.push((reply, seq)),
                        Err(error) => {
                            self.poison();
                            drop(reply.send(Err(error)));
                            Self::fail_all(&mut waiting);
                        }
                    }
                }
                Command::Replace { records, reply } => {
                    self.commit(&mut waiting);
                    let result = if self.poisoned {
                        Err(LogError::Poisoned)
                    } else {
                        self.replace(&records)
                    };
                    drop(reply.send(result));
                }
            }
        }
        self.commit(&mut waiting);
    }

    fn poison(&mut self) {
        self.poisoned = true;
        self.shared.poisoned.store(true, Ordering::SeqCst);
    }

    /// Answers every waiting append with a failure. Their frames were written
    /// but not synchronised, so none of them is acknowledged.
    fn fail_all(waiting: &mut Waiting) {
        for (reply, _) in waiting.drain(..) {
            drop(reply.send(Err(LogError::Io {
                during: "writing the log",
                source: io::Error::other("an earlier write in the same group failed"),
            })));
        }
    }

    /// Synchronises the active segment, publishes what it holds and
    /// acknowledges the appends that were waiting for it.
    fn commit(&mut self, waiting: &mut Waiting) {
        if waiting.is_empty() {
            return;
        }
        match self.file.sync_data() {
            Ok(()) => {
                self.publish_active();
                for (reply, seq) in waiting.drain(..) {
                    drop(reply.send(Ok(seq)));
                }
            }
            Err(source) => {
                self.poison();
                let kind = source.kind();
                for (reply, _) in waiting.drain(..) {
                    drop(reply.send(Err(LogError::Io {
                        during: "syncing the log",
                        source: io::Error::from(kind),
                    })));
                }
            }
        }
    }

    fn publish_active(&self) {
        let mut meta = self.shared.meta();
        match meta.segments.last_mut() {
            Some(last) if last.first_seq == self.active.first_seq => *last = self.active.clone(),
            _ => meta.segments.push(self.active.clone()),
        }
    }

    fn write_record(&mut self, record: &[u8], waiting: &mut Waiting) -> Result<u64, LogError> {
        let frame_len = FramedLogOptions::frame_len(record.len()).ok_or(LogError::Exhausted)?;
        let would_be = self
            .active
            .len
            .checked_add(frame_len)
            .ok_or(LogError::Exhausted)?;
        if self.active.count > 0 && would_be > self.shared.options.max_segment_bytes {
            self.rotate(waiting)?;
        }
        let length = u32::try_from(record.len()).map_err(|_| LogError::RecordTooLarge {
            max: self.shared.options.max_record_bytes,
        })?;
        let length_bytes = length.to_le_bytes();
        let crc = crc32(&[length_bytes.as_slice(), record]);
        let mut frame = Vec::with_capacity(usize::try_from(frame_len).unwrap_or(0));
        frame.extend_from_slice(&length_bytes);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(record);
        self.file
            .write_all(&frame)
            .map_err(io_error("writing a frame"))?;
        let seq = self.next_seq;
        self.next_seq = seq.checked_add(1).ok_or(LogError::Exhausted)?;
        self.active
            .note_frame(frame_len)
            .ok_or(LogError::Exhausted)?;
        Ok(seq)
    }

    /// Closes the active segment and starts the next. What the old segment
    /// holds is synchronised and acknowledged first, so that a segment is
    /// complete and durable before another one exists.
    fn rotate(&mut self, waiting: &mut Waiting) -> Result<(), LogError> {
        self.commit(waiting);
        if self.poisoned {
            return Err(LogError::Poisoned);
        }
        let path = self
            .shared
            .dir
            .join(segment_name(self.generation, self.next_seq));
        let file = self
            .opener
            .create(&path)
            .map_err(io_error("creating a segment"))?;
        sync_directory(&self.shared.dir).map_err(io_error("syncing the log directory"))?;
        self.file = file;
        self.active = SegmentInfo::empty(path, self.next_seq);
        self.publish_active();
        Ok(())
    }

    /// The compaction described on [`FramedLog::replace_with`].
    fn replace(&mut self, records: &[Vec<u8>]) -> Result<(), LogError> {
        let new_generation = self.generation.checked_add(1).ok_or(LogError::Exhausted)?;
        let final_path = self.shared.dir.join(segment_name(new_generation, 1));
        let mut temporary_name = segment_name(new_generation, 1);
        temporary_name.push_str(TEMPORARY_SUFFIX);
        let temporary_path = self.shared.dir.join(temporary_name);

        // A leftover from an earlier attempt would make the create fail. It
        // holds nothing the log depends on.
        if let Err(error) = fs::remove_file(&temporary_path)
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(LogError::Io {
                during: "clearing an old temporary file",
                source: error,
            });
        }
        let mut file = self
            .opener
            .create(&temporary_path)
            .map_err(io_error("creating the replacement"))?;
        let mut info = SegmentInfo::empty(final_path.clone(), 1);
        if let Err(error) = write_replacement(file.as_mut(), records, &mut info) {
            // The old log is untouched. A failed write or sync still poisons
            // the log: the process cannot tell what the kernel kept.
            self.poison();
            drop(fs::remove_file(&temporary_path));
            return Err(error);
        }
        if let Err(source) = fs::rename(&temporary_path, &final_path) {
            drop(fs::remove_file(&temporary_path));
            return Err(LogError::Io {
                during: "committing the replacement",
                source,
            });
        }
        // The rename is the commit. If syncing the directory fails, whether
        // the new log survives a crash is unknown, so nothing more is
        // acknowledged until the log has been opened and its state is read
        // from the disk.
        if let Err(source) = sync_directory(&self.shared.dir) {
            self.poison();
            return Err(LogError::Io {
                during: "syncing the log directory after the replacement",
                source,
            });
        }

        let old_paths: Vec<PathBuf> = {
            let mut meta = self.shared.meta();
            let old = meta.segments.iter().map(|s| s.path.clone()).collect();
            meta.generation = new_generation;
            meta.segments = vec![info.clone()];
            old
        };
        self.generation = new_generation;
        self.next_seq = info.next_seq().ok_or(LogError::Exhausted)?;
        self.active = info;
        self.file = file;
        for path in old_paths {
            // Failing to remove an old file is not an error: the next open
            // finds the higher generation and removes it.
            if let Err(error) = fs::remove_file(&path) {
                tracing::warn!(%error, "an old log segment could not be removed after compaction");
            }
        }
        if let Err(error) = sync_directory(&self.shared.dir) {
            tracing::warn!(%error, "the log directory could not be synced after compaction");
        }
        Ok(())
    }
}

fn write_replacement(
    file: &mut dyn SegmentWriter,
    records: &[Vec<u8>],
    info: &mut SegmentInfo,
) -> Result<(), LogError> {
    for record in records {
        let frame_len = FramedLogOptions::frame_len(record.len()).ok_or(LogError::Exhausted)?;
        let length = u32::try_from(record.len()).map_err(|_| LogError::Exhausted)?;
        let length_bytes = length.to_le_bytes();
        let crc = crc32(&[length_bytes.as_slice(), record]);
        let mut frame = Vec::with_capacity(usize::try_from(frame_len).unwrap_or(0));
        frame.extend_from_slice(&length_bytes);
        frame.extend_from_slice(&crc.to_le_bytes());
        frame.extend_from_slice(record);
        file.write_all(&frame)
            .map_err(io_error("writing the replacement"))?;
        info.note_frame(frame_len).ok_or(LogError::Exhausted)?;
    }
    file.sync_data()
        .map_err(io_error("syncing the replacement"))
}
