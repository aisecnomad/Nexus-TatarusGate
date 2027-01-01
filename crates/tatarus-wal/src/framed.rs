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
//! A crash can leave a partly written frame at the end of the last segment.
//! [`FramedLog::open`] reads the last segment up to the first frame that is
//! incomplete or fails its checksum, truncates the file there and reports how
//! many bytes it dropped in [`OpenReport::dropped_bytes`]. Damage anywhere
//! else, in an earlier segment or between segments, is not a crash artefact:
//! the log refuses to open with [`LogError::Corrupt`] or [`LogError::Gap`]
//! rather than silently lose acknowledged records.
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

use std::fs::{self, File};
use std::io::{self, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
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
    /// A segment other than the tail of the last one is damaged.
    #[error("segment {first_seq} is damaged at byte {offset}")]
    Corrupt {
        /// The sequence number of the first record of the damaged segment.
        first_seq: u64,
        /// The offset of the first bad frame.
        offset: u64,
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

    /// Creates a new segment file named `name` relative to the pinned `dir_fd`,
    /// falling back to [`Self::create`] for custom test openers.
    ///
    /// # Errors
    /// Returns the operating system's error.
    fn create_at(
        &self,
        _dir_fd: &File,
        path: &Path,
        _name: &std::ffi::OsStr,
    ) -> io::Result<Box<dyn SegmentWriter>> {
        self.create(path)
    }

    /// Opens an existing segment file named `name` relative to the pinned
    /// `dir_fd`, falling back to [`Self::append`] for custom test openers.
    ///
    /// # Errors
    /// Returns the operating system's error.
    fn append_at(
        &self,
        _dir_fd: &File,
        path: &Path,
        _name: &std::ffi::OsStr,
    ) -> io::Result<Box<dyn SegmentWriter>> {
        self.append(path)
    }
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

fn verify_opened_segment(file: &File) -> io::Result<()> {
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "WAL segment is not a plain singly-linked file",
        ));
    }
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & OTHERS_MASK != 0 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "WAL segment has insecure ownership or permissions",
        ));
    }
    Ok(())
}

impl SegmentOpener for OsSegments {
    fn create(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        let file = File::from(rustix::fs::open(
            path,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(FILE_MODE),
        )?);
        Ok(Box::new(OsSegment(file)))
    }

    fn append(&self, path: &Path) -> io::Result<Box<dyn SegmentWriter>> {
        let file = File::from(rustix::fs::open(
            path,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?);
        verify_opened_segment(&file)?;
        Ok(Box::new(OsSegment(file)))
    }

    fn create_at(
        &self,
        dir_fd: &File,
        _path: &Path,
        name: &std::ffi::OsStr,
    ) -> io::Result<Box<dyn SegmentWriter>> {
        let file = File::from(rustix::fs::openat(
            dir_fd,
            name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(FILE_MODE),
        )?);
        Ok(Box::new(OsSegment(file)))
    }

    fn append_at(
        &self,
        dir_fd: &File,
        _path: &Path,
        name: &std::ffi::OsStr,
    ) -> io::Result<Box<dyn SegmentWriter>> {
        let file = File::from(rustix::fs::openat(
            dir_fd,
            name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )?);
        verify_opened_segment(&file)?;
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
    /// were a partly written or damaged frame. Zero after a clean shutdown.
    pub dropped_bytes: u64,
    /// The generation of the log: how many times it has been replaced.
    pub generation: u64,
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
    fn first_seq(&self) -> u64 {
        self.segments.first().map_or(1, |segment| segment.first_seq)
    }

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
    dir_fd: File,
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
        first_seq: u64,
        records: Vec<Vec<u8>>,
        reply: Reply<()>,
    },
    CompactPrefix {
        first_seq: u64,
        reply: Reply<u64>,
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
    /// to others, when a segment other than the tail is damaged or missing,
    /// or when the operating system refuses.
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
        Self::open_with_checked(dir, options, opener, |seq, bytes| {
            visit(seq, bytes);
            Ok::<(), LogError>(())
        })
    }

    pub(crate) fn open_checked<E, F>(
        dir: &Path,
        options: FramedLogOptions,
        visit: F,
    ) -> Result<(Self, OpenReport), E>
    where
        E: From<LogError>,
        F: FnMut(u64, &[u8]) -> Result<(), E>,
    {
        Self::open_with_checked(dir, options, Arc::new(OsSegments), visit)
    }

    fn open_with_checked<E, F>(
        dir: &Path,
        options: FramedLogOptions,
        opener: Arc<dyn SegmentOpener>,
        mut visit: F,
    ) -> Result<(Self, OpenReport), E>
    where
        E: From<LogError>,
        F: FnMut(u64, &[u8]) -> Result<(), E>,
    {
        options.check().map_err(E::from)?;
        // Validate every ancestor without following symlinks, create the leaf
        // via mkdirat when missing, and lock the pinned directory descriptor
        // before reading or repairing any segment.
        let directory_lock = open_and_lock_directory(dir).map_err(E::from)?;
        let dir_fd = directory_lock
            .try_clone()
            .map_err(io_error("cloning the log directory descriptor"))?;
        let recovered = recover(dir, &dir_fd, &options, opener.as_ref(), &mut visit)?;
        let report = OpenReport {
            records: recovered.records,
            segments: recovered.segments.len(),
            dropped_bytes: recovered.dropped_bytes,
            generation: recovered.generation,
        };
        let active = recovered
            .segments
            .last()
            .cloned()
            .ok_or(LogError::Gap)
            .map_err(E::from)?;
        let active_name = segment_name(recovered.generation, active.first_seq);
        let file = opener
            .append_at(&dir_fd, &active.path, std::ffi::OsStr::new(&active_name))
            .map_err(io_error("opening the last segment"))?;
        let next_seq = active.next_seq().ok_or(LogError::Exhausted)?;
        let shared = Arc::new(Shared {
            dir: dir.to_path_buf(),
            dir_fd,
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
        self.replace_starting_at(1, records).await
    }

    /// Replaces the log with `records`, preserving monotonic sequence numbers
    /// starting at `first_seq` (`first_seq >= 1`).
    ///
    /// When `first_seq > 1`, a CRC-32-authenticated `<generation>.base` file is
    /// written and synced before the new segment is committed by rename, so
    /// recovery distinguishes intentional prefix compaction from a missing
    /// segment (`LogError::Gap`).
    ///
    /// # Errors
    /// Returns [`LogError::InvalidOptions`] when `first_seq == 0`,
    /// [`LogError::Exhausted`] when sequence numbers would overflow,
    /// [`LogError::RecordTooLarge`] when a record exceeds the limit, and
    /// [`LogError::Poisoned`] or [`LogError::Io`] on write/sync failure.
    pub async fn replace_starting_at(
        &self,
        first_seq: u64,
        records: Vec<Vec<u8>>,
    ) -> Result<(), LogError> {
        if first_seq == 0 {
            return Err(LogError::InvalidOptions);
        }
        let count = u64::try_from(records.len()).map_err(|_| LogError::Exhausted)?;
        if first_seq.checked_add(count).is_none() {
            return Err(LogError::Exhausted);
        }
        let max = self.inner.shared.options.max_record_bytes;
        if records.iter().any(|record| record.len() > max) {
            return Err(LogError::RecordTooLarge { max });
        }
        let (reply, answer) = oneshot::channel();
        self.submit(Command::Replace {
            first_seq,
            records,
            reply,
        })?;
        answer.await.map_err(|_| LogError::Closed)?
    }

    /// Streams all durable records with sequence numbers at or above `first_seq`
    /// into a new log generation without loading the retained history into RAM,
    /// returning the count of retained records.
    ///
    /// Preserves monotonic sequence numbers via the CRC-32-authenticated
    /// `<generation>.base` manifest (`first_seq > 1`) synced before the atomic
    /// segment rename.
    ///
    /// # Errors
    /// Returns [`LogError::InvalidOptions`] when `first_seq == 0`,
    /// [`LogError::Gap`] if `first_seq` precedes the current first sequence or
    /// exceeds `last_seq() + 1`, [`LogError::Corrupt`] if a durable frame is
    /// damaged, and [`LogError::Poisoned`] or [`LogError::Io`] on write/sync
    /// failure.
    pub async fn compact_prefix(&self, first_seq: u64) -> Result<u64, LogError> {
        if first_seq == 0 {
            return Err(LogError::InvalidOptions);
        }
        let (reply, answer) = oneshot::channel();
        self.submit(Command::CompactPrefix { first_seq, reply })?;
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

    /// The first sequence number retained in the log (1 for an uncompacted
    /// log, or `compacted_through + 1` after prefix compaction).
    #[must_use]
    pub fn first_seq(&self) -> u64 {
        self.inner.shared.meta().first_seq()
    }

    /// The sequence number of the last durable record, or 0 for an empty
    /// uncompacted log (or `first_seq - 1` when compacted empty).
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
const BASE_SUFFIX: &str = ".base";
const TEMPORARY_SUFFIX: &str = ".tmp";
const BASE_MAGIC: [u8; 4] = *b"TWB1";
const BASE_FILE_LEN: usize = 24;

fn segment_name(generation: u64, first_seq: u64) -> String {
    format!("{generation:010}-{first_seq:020}{SEGMENT_SUFFIX}")
}

fn base_name(generation: u64) -> String {
    format!("{generation:010}{BASE_SUFFIX}")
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

/// Reads `<generation>.base`, or `None` for any other name.
fn parse_base_name(name: &str) -> Option<u64> {
    let stem = name.strip_suffix(BASE_SUFFIX)?;
    digits(stem, 10)
}

fn write_base_file(dir_fd: &File, generation: u64, first_seq: u64) -> Result<(), LogError> {
    let mut buf = [0u8; BASE_FILE_LEN];
    let (payload, crc_slot) = buf.split_at_mut(20);
    let (magic_slot, rest) = payload.split_at_mut(4);
    let (gen_slot, seq_slot) = rest.split_at_mut(8);
    magic_slot.copy_from_slice(&BASE_MAGIC);
    gen_slot.copy_from_slice(&generation.to_le_bytes());
    seq_slot.copy_from_slice(&first_seq.to_le_bytes());
    let crc = crc32(&[payload]);
    crc_slot.copy_from_slice(&crc.to_le_bytes());

    let final_name = base_name(generation);
    let temp_name = format!("{final_name}{TEMPORARY_SUFFIX}");
    match rustix::fs::unlinkat(dir_fd, &temp_name, rustix::fs::AtFlags::empty()) {
        Ok(()) | Err(rustix::io::Errno::NOENT) => {}
        Err(error) => {
            return Err(LogError::Io {
                during: "clearing an old base marker temporary file",
                source: error.into(),
            });
        }
    }
    let mut file = File::from(
        rustix::fs::openat(
            dir_fd,
            &temp_name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(FILE_MODE),
        )
        .map_err(|source| io_error("creating the base marker")(source.into()))?,
    );
    if let Err(source) = file.write_all(&buf).and_then(|()| file.sync_data()) {
        if let Err(cleanup_err) =
            rustix::fs::unlinkat(dir_fd, &temp_name, rustix::fs::AtFlags::empty())
        {
            tracing::warn!(error = %cleanup_err, "base marker temporary file could not be removed");
        }
        return Err(LogError::Io {
            during: "writing and syncing the base marker",
            source,
        });
    }
    drop(file);
    if let Err(source) = rustix::fs::renameat(dir_fd, &temp_name, dir_fd, &final_name) {
        if let Err(cleanup_err) =
            rustix::fs::unlinkat(dir_fd, &temp_name, rustix::fs::AtFlags::empty())
        {
            tracing::warn!(error = %cleanup_err, "base marker temporary file could not be removed");
        }
        return Err(LogError::Io {
            during: "committing the base marker",
            source: source.into(),
        });
    }
    dir_fd
        .sync_all()
        .map_err(io_error("syncing the log directory after base marker"))
}

fn read_base_file(
    dir_fd: &File,
    name: &std::ffi::OsStr,
    expected_generation: u64,
) -> Result<u64, LogError> {
    let mut file = File::from(
        rustix::fs::openat(
            dir_fd,
            name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|source| io_error("opening the base marker")(source.into()))?,
    );
    let meta = require_private_file(
        &file,
        "reading the base marker's metadata",
        SegmentAccess::Recovery,
    )?;
    let expected_len = u64::try_from(BASE_FILE_LEN).unwrap_or(24);
    if meta.len() != expected_len {
        return Err(LogError::Corrupt {
            first_seq: 0,
            offset: 0,
        });
    }
    let mut buf = [0u8; BASE_FILE_LEN];
    if read_fully(&mut file, &mut buf).map_err(io_error("reading the base marker"))?
        != BASE_FILE_LEN
    {
        return Err(LogError::Corrupt {
            first_seq: 0,
            offset: 0,
        });
    }
    let (payload, crc_slice) = buf.split_at(20);
    let (magic, rest) = payload.split_at(4);
    let (gen_bytes, seq_bytes) = rest.split_at(8);
    let (Ok(gen_arr), Ok(seq_arr), Ok(crc_arr)) = (
        <[u8; 8]>::try_from(gen_bytes),
        <[u8; 8]>::try_from(seq_bytes),
        <[u8; 4]>::try_from(crc_slice),
    ) else {
        return Err(LogError::Corrupt {
            first_seq: 0,
            offset: 0,
        });
    };
    if magic != BASE_MAGIC || crc32(&[payload]) != u32::from_le_bytes(crc_arr) {
        return Err(LogError::Corrupt {
            first_seq: 0,
            offset: 0,
        });
    }
    let generation = u64::from_le_bytes(gen_arr);
    let first_seq = u64::from_le_bytes(seq_arr);
    if generation != expected_generation || first_seq == 0 {
        return Err(LogError::Corrupt {
            first_seq: 0,
            offset: 0,
        });
    }
    Ok(first_seq)
}
// ---- Recovery ------------------------------------------------------------

struct Recovered {
    generation: u64,
    segments: Vec<SegmentInfo>,
    records: u64,
    dropped_bytes: u64,
}

/// Checks that `name` inside `dir_fd` is a plain file or directory of the
/// expected kind that only its owner can use.
fn check_plain_at(dir_fd: &File, name: &std::ffi::OsStr, directory: bool) -> Result<(), LogError> {
    let metadata = rustix::fs::statat(dir_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|source| io_error("inspecting the log directory")(source.into()))?;
    let file_type = rustix::fs::FileType::from_raw_mode(metadata.st_mode);
    let kind_ok = if directory {
        file_type == rustix::fs::FileType::Directory
    } else {
        file_type == rustix::fs::FileType::RegularFile
    };
    if !kind_ok {
        return Err(LogError::NotPlain);
    }
    if metadata.st_uid != rustix::process::geteuid().as_raw() {
        return Err(LogError::InsecurePermissions);
    }
    if metadata.st_mode & OTHERS_MASK != 0 {
        return Err(LogError::InsecurePermissions);
    }
    Ok(())
}

fn is_trusted_ancestor(uid: u32, mode: u32, euid: u32) -> bool {
    let trusted_owner = uid == 0 || uid == euid;
    trusted_owner && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

fn open_dir_nofollow(parent: &File, name: &std::ffi::OsStr) -> Result<File, rustix::io::Errno> {
    rustix::fs::openat(
        parent,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::DIRECTORY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
}

/// Validates every ancestor from `/` without following symlinks, creates `dir`
/// via `mkdirat` when missing, checks leaf ownership/permissions, and takes the
/// exclusive advisory lock on the pinned directory descriptor.
fn open_and_lock_directory(dir: &Path) -> Result<File, LogError> {
    if dir.as_os_str().is_empty()
        || dir
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(LogError::NotPlain);
    }
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(io_error("resolving the current directory"))?
            .join(dir)
    };
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for component in absolute.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => parts.push(seg.to_os_string()),
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(LogError::NotPlain);
            }
        }
    }
    let Some((leaf, ancestors)) = parts.split_last() else {
        return Err(LogError::NotPlain);
    };
    let euid = rustix::process::geteuid().as_raw();
    let dir_flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    let mut cur = File::from(
        rustix::fs::open("/", dir_flags, rustix::fs::Mode::empty())
            .map_err(|source| io_error("opening root directory")(source.into()))?,
    );
    let root_meta = cur
        .metadata()
        .map_err(io_error("inspecting root directory"))?;
    if !root_meta.is_dir() {
        return Err(LogError::NotPlain);
    }
    if !is_trusted_ancestor(root_meta.uid(), root_meta.mode(), euid) {
        return Err(LogError::InsecurePermissions);
    }
    for seg in ancestors {
        let next = match open_dir_nofollow(&cur, seg.as_os_str()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err(LogError::NotPlain);
            }
            Err(source) => {
                return Err(io_error("inspecting a log ancestor directory")(
                    source.into(),
                ));
            }
        };
        let meta = next
            .metadata()
            .map_err(io_error("inspecting a log ancestor directory"))?;
        if !meta.is_dir() {
            return Err(LogError::NotPlain);
        }
        if !is_trusted_ancestor(meta.uid(), meta.mode(), euid) {
            return Err(LogError::InsecurePermissions);
        }
        cur = next;
    }
    let file = match open_dir_nofollow(&cur, leaf.as_os_str()) {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => {
            rustix::fs::mkdirat(
                &cur,
                leaf.as_os_str(),
                rustix::fs::Mode::from_raw_mode(DIRECTORY_MODE),
            )
            .map_err(|source| io_error("creating the log directory")(source.into()))?;
            cur.sync_all()
                .map_err(io_error("syncing the parent directory"))?;
            match open_dir_nofollow(&cur, leaf.as_os_str()) {
                Ok(fd) => fd,
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    return Err(LogError::NotPlain);
                }
                Err(source) => {
                    return Err(io_error("opening the log directory to lock it")(
                        source.into(),
                    ));
                }
            }
        }
        Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
            return Err(LogError::NotPlain);
        }
        Err(source) => {
            return Err(io_error("opening the log directory to lock it")(
                source.into(),
            ));
        }
    };
    let meta = file
        .metadata()
        .map_err(io_error("inspecting the opened log directory"))?;
    if !meta.is_dir() {
        return Err(LogError::NotPlain);
    }
    if meta.uid() != euid || meta.mode() & OTHERS_MASK != 0 {
        return Err(LogError::InsecurePermissions);
    }
    match file.try_lock() {
        Ok(()) => Ok(file),
        Err(fs::TryLockError::WouldBlock) => Err(LogError::InUse),
        Err(fs::TryLockError::Error(source)) => Err(LogError::Io {
            during: "locking the log directory",
            source,
        }),
    }
}

fn recover<E, F>(
    dir: &Path,
    dir_fd: &File,
    options: &FramedLogOptions,
    opener: &dyn SegmentOpener,
    visit: &mut F,
) -> Result<Recovered, E>
where
    E: From<LogError>,
    F: FnMut(u64, &[u8]) -> Result<(), E>,
{
    let mut found: Vec<(u64, u64, std::ffi::OsString, PathBuf)> = Vec::new();
    let mut found_bases: Vec<(u64, std::ffi::OsString)> = Vec::new();
    let mut temp_names: Vec<std::ffi::OsString> = Vec::new();
    let scan_fd = rustix::fs::openat(
        dir_fd,
        ".",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(|source| io_error("listing the log directory")(source.into()))?;
    let iter = rustix::fs::Dir::read_from(&scan_fd)
        .map_err(|source| io_error("listing the log directory")(source.into()))?;
    for entry in iter {
        let entry = entry.map_err(|source| io_error("listing the log directory")(source.into()))?;
        let Ok(name) = entry.file_name().to_str() else {
            continue;
        };
        let os_name = std::ffi::OsString::from(name);
        if let Some(stem) = name.strip_suffix(TEMPORARY_SUFFIX) {
            // A temporary file is an unfinished replacement. Its rename never
            // happened, so the log it was meant to replace is the log.
            if parse_segment_name(stem).is_some() || parse_base_name(stem).is_some() {
                temp_names.push(os_name);
            }
            continue;
        }
        if let Some(generation) = parse_base_name(name) {
            check_plain_at(dir_fd, os_name.as_os_str(), false)?;
            found_bases.push((generation, os_name));
            continue;
        }
        if let Some((generation, first_seq)) = parse_segment_name(name) {
            check_plain_at(dir_fd, os_name.as_os_str(), false)?;
            let path = dir.join(&os_name);
            found.push((generation, first_seq, os_name, path));
        }
    }

    if found.is_empty() {
        if !found_bases.is_empty() {
            // A committed base marker without any segment file means segments
            // were deleted outside the log. Refuse to reopen empty.
            return Err(LogError::Gap.into());
        }
        for name in temp_names.drain(..) {
            rustix::fs::unlinkat(dir_fd, name.as_os_str(), rustix::fs::AtFlags::empty())
                .map_err(|source| io_error("removing an unfinished replacement")(source.into()))?;
        }
        let first_name = segment_name(0, 1);
        let first_os = std::ffi::OsString::from(&first_name);
        let path = dir.join(&first_os);
        drop(
            opener
                .create_at(dir_fd, &path, first_os.as_os_str())
                .map_err(io_error("creating the first segment"))?,
        );
        dir_fd
            .sync_all()
            .map_err(io_error("syncing the log directory"))?;
        found.push((0, 1, first_os, path));
    }

    let generation = found.iter().map(|(g, _, _, _)| *g).max().unwrap_or(0);
    let mut stale_names: Vec<std::ffi::OsString> = Vec::new();
    let mut base_seq = 1u64;
    for (base_gen, base_os_name) in found_bases {
        if base_gen == generation {
            base_seq = read_base_file(dir_fd, base_os_name.as_os_str(), generation)?;
        } else {
            stale_names.push(base_os_name);
        }
    }
    found.retain(|(g, _, name, _)| {
        if *g == generation {
            return true;
        }
        stale_names.push(name.clone());
        false
    });
    found.sort_by_key(|(_, first_seq, _, _)| *first_seq);

    let mut segments: Vec<SegmentInfo> = Vec::with_capacity(found.len());
    let mut expected = base_seq;
    let mut dropped_bytes = 0u64;
    let mut truncate_tail: Option<(std::ffi::OsString, u64)> = None;
    let last_index = found.len().saturating_sub(1);
    for (index, (_, first_seq, name, path)) in found.into_iter().enumerate() {
        if first_seq != expected {
            return Err(LogError::Gap.into());
        }
        let is_last = index == last_index;
        let scan = scan_segment_at(
            dir_fd,
            name.as_os_str(),
            &path,
            first_seq,
            options.max_record_bytes,
            visit,
        )?;
        if scan.valid_len != scan.file_len {
            if !is_last {
                return Err(LogError::Corrupt {
                    first_seq,
                    offset: scan.valid_len,
                }
                .into());
            }
            truncate_tail = Some((name, scan.valid_len));
            dropped_bytes = scan.file_len.saturating_sub(scan.valid_len);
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

    // Mutate disk state only after every segment and visitor check succeeded so
    // an invalid or wrong-writer open leaves forensic files untouched.
    let mut dir_changed = false;
    for name in temp_names {
        rustix::fs::unlinkat(dir_fd, name.as_os_str(), rustix::fs::AtFlags::empty())
            .map_err(|source| io_error("removing an unfinished replacement")(source.into()))?;
        dir_changed = true;
    }
    for name in stale_names {
        // The replacement that wrote the higher generation was committed
        // before the crash; what it was meant to remove is removed now.
        if let Err(error) =
            rustix::fs::unlinkat(dir_fd, name.as_os_str(), rustix::fs::AtFlags::empty())
        {
            tracing::warn!(%error, "a stale log segment could not be removed during recovery");
        }
        dir_changed = true;
    }
    if dir_changed {
        dir_fd
            .sync_all()
            .map_err(io_error("syncing the log directory"))?;
    }
    if let Some((name, valid_len)) = truncate_tail {
        truncate_at(dir_fd, name.as_os_str(), valid_len)?;
    }

    Ok(Recovered {
        generation,
        segments,
        records: expected.saturating_sub(base_seq),
        dropped_bytes,
    })
}

enum SegmentAccess {
    Read,
    Recovery,
}

fn require_private_file(
    file: &File,
    during: &'static str,
    access: SegmentAccess,
) -> Result<fs::Metadata, LogError> {
    let meta = file.metadata().map_err(io_error(during))?;
    // Compaction may unlink a reader's segment between open and fstat.
    // Treat this just like ENOENT at open. Recovery holds exclusive access.
    if matches!(access, SegmentAccess::Read) && meta.is_file() && meta.nlink() == 0 {
        return Err(LogError::Replaced);
    }
    if !meta.is_file() || meta.nlink() != 1 {
        return Err(LogError::NotPlain);
    }
    if meta.uid() != rustix::process::geteuid().as_raw() || meta.mode() & OTHERS_MASK != 0 {
        return Err(LogError::InsecurePermissions);
    }
    Ok(meta)
}

fn truncate_at(dir_fd: &File, name: &std::ffi::OsStr, len: u64) -> Result<(), LogError> {
    let file = File::from(
        rustix::fs::openat(
            dir_fd,
            name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(|source| io_error("opening the last segment to repair it")(source.into()))?,
    );
    require_private_file(
        &file,
        "reading the last segment's metadata",
        SegmentAccess::Recovery,
    )?;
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
    mut remaining: usize,
) -> io::Result<Frame> {
    let mut hasher = Crc32Hasher::new();
    hasher.update(length_bytes);
    let mut chunk = [0u8; 8 * 1024];
    while remaining > 0 {
        let want = remaining.min(chunk.len());
        let Some(slice) = chunk.get_mut(..want) else {
            return Ok(Frame::Bad);
        };
        if read_fully(reader, slice)? < want {
            return Ok(Frame::Bad);
        }
        hasher.update(slice);
        remaining = remaining.saturating_sub(want);
    }
    if hasher.finalize() == expected_crc {
        Ok(Frame::ValidOverLimit)
    } else {
        Ok(Frame::Bad)
    }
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
    let (length_bytes, crc_bytes) = header.split_at(4);
    let (Ok(length_bytes), Ok(crc_bytes)) = (
        <[u8; 4]>::try_from(length_bytes),
        <[u8; 4]>::try_from(crc_bytes),
    ) else {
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

fn scan_segment_at<E, F>(
    dir_fd: &File,
    name: &std::ffi::OsStr,
    path: &Path,
    first_seq: u64,
    max_record: usize,
    visit: &mut F,
) -> Result<Scan, E>
where
    E: From<LogError>,
    F: FnMut(u64, &[u8]) -> Result<(), E>,
{
    let file = rustix::fs::openat(
        dir_fd,
        name,
        rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(|source| io_error("opening a segment")(source.into()))?;
    let meta = require_private_file(
        &file,
        "reading a segment's metadata",
        SegmentAccess::Recovery,
    )?;
    let file_len = meta.len();
    let mut reader = BufReader::with_capacity(SCAN_BUFFER, file);
    let mut buffer = Vec::new();
    let mut info = SegmentInfo::empty(path.to_path_buf(), first_seq);
    let header_len_u64 = u64::try_from(FRAME_HEADER_LEN).unwrap_or(8);
    loop {
        let remaining_after_header = file_len
            .checked_sub(info.len)
            .and_then(|rem| rem.checked_sub(header_len_u64));
        match read_frame(&mut reader, max_record, remaining_after_header, &mut buffer)
            .map_err(io_error("reading a segment"))?
        {
            Frame::End | Frame::Bad => break,
            Frame::ValidOverLimit => {
                return Err(LogError::RecordTooLarge { max: max_record }.into());
            }
            Frame::Good(total) => {
                let seq = first_seq
                    .checked_add(info.count)
                    .ok_or(LogError::Exhausted)?;
                info.note_frame(total).ok_or(LogError::Exhausted)?;
                visit(seq, &buffer)?;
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
    let (generation, segments): (u64, Vec<SegmentInfo>) = {
        let meta = shared.meta();
        let segs = meta
            .segments
            .iter()
            .filter(|segment| {
                segment.count > 0 && segment.first_seq.saturating_add(segment.count) > from_seq
            })
            .cloned()
            .collect();
        (meta.generation, segs)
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
        let name = segment_name(generation, segment.first_seq);
        let mut file = match rustix::fs::openat(
            &shared.dir_fd,
            &name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map(File::from)
        .map_err(io::Error::from)
        {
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
        require_private_file(&file, "reading a segment's metadata", SegmentAccess::Read)?;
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
                Command::Replace {
                    first_seq,
                    records,
                    reply,
                } => {
                    self.commit(&mut waiting);
                    let result = if self.poisoned {
                        Err(LogError::Poisoned)
                    } else {
                        self.replace(first_seq, &records)
                    };
                    drop(reply.send(result));
                }
                Command::CompactPrefix { first_seq, reply } => {
                    self.commit(&mut waiting);
                    let result = if self.poisoned {
                        Err(LogError::Poisoned)
                    } else {
                        self.compact_prefix(first_seq)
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
        let name = segment_name(self.generation, self.next_seq);
        let path = self.shared.dir.join(&name);
        let file = self
            .opener
            .create_at(&self.shared.dir_fd, &path, std::ffi::OsStr::new(&name))
            .map_err(io_error("creating a segment"))?;
        self.shared
            .dir_fd
            .sync_all()
            .map_err(io_error("syncing the log directory"))?;
        self.file = file;
        self.active = SegmentInfo::empty(path, self.next_seq);
        self.publish_active();
        Ok(())
    }

    /// The compaction described on [`FramedLog::replace_with`] and
    /// [`FramedLog::replace_starting_at`].
    fn replace(&mut self, first_seq: u64, records: &[Vec<u8>]) -> Result<(), LogError> {
        let old_generation = self.generation;
        let new_generation = self.generation.checked_add(1).ok_or(LogError::Exhausted)?;
        let base_file_name = (first_seq > 1).then(|| base_name(new_generation));
        if first_seq > 1 {
            write_base_file(&self.shared.dir_fd, new_generation, first_seq)?;
        }
        let final_name = segment_name(new_generation, first_seq);
        let final_path = self.shared.dir.join(&final_name);
        let mut temporary_name = segment_name(new_generation, first_seq);
        temporary_name.push_str(TEMPORARY_SUFFIX);
        let temporary_path = self.shared.dir.join(&temporary_name);

        // A leftover from an earlier attempt would make the create fail. It
        // holds nothing the log depends on.
        match rustix::fs::unlinkat(
            &self.shared.dir_fd,
            &temporary_name,
            rustix::fs::AtFlags::empty(),
        ) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                if let Some(base) = &base_file_name
                    && let Err(cleanup_err) = rustix::fs::unlinkat(
                        &self.shared.dir_fd,
                        base,
                        rustix::fs::AtFlags::empty(),
                    )
                {
                    tracing::warn!(error = %cleanup_err, "base marker could not be removed");
                }
                return Err(LogError::Io {
                    during: "clearing an old temporary file",
                    source: error.into(),
                });
            }
        }
        let mut file = match self.opener.create_at(
            &self.shared.dir_fd,
            &temporary_path,
            std::ffi::OsStr::new(&temporary_name),
        ) {
            Ok(file) => file,
            Err(source) => {
                if let Some(base) = &base_file_name
                    && let Err(cleanup_err) = rustix::fs::unlinkat(
                        &self.shared.dir_fd,
                        base,
                        rustix::fs::AtFlags::empty(),
                    )
                {
                    tracing::warn!(error = %cleanup_err, "base marker could not be removed");
                }
                return Err(LogError::Io {
                    during: "creating the replacement",
                    source,
                });
            }
        };
        let mut info = SegmentInfo::empty(final_path, first_seq);
        if let Err(error) = write_replacement(file.as_mut(), records, &mut info) {
            // The old log is untouched. A failed write or sync still poisons
            // the log: the process cannot tell what the kernel kept.
            self.poison();
            if let Err(cleanup_err) = rustix::fs::unlinkat(
                &self.shared.dir_fd,
                &temporary_name,
                rustix::fs::AtFlags::empty(),
            ) {
                tracing::warn!(error = %cleanup_err, "temporary replacement file could not be removed");
            }
            if let Some(base) = &base_file_name
                && let Err(cleanup_err) =
                    rustix::fs::unlinkat(&self.shared.dir_fd, base, rustix::fs::AtFlags::empty())
            {
                tracing::warn!(error = %cleanup_err, "base marker could not be removed");
            }
            return Err(error);
        }
        if let Err(source) = rustix::fs::renameat(
            &self.shared.dir_fd,
            &temporary_name,
            &self.shared.dir_fd,
            &final_name,
        ) {
            if let Err(cleanup_err) = rustix::fs::unlinkat(
                &self.shared.dir_fd,
                &temporary_name,
                rustix::fs::AtFlags::empty(),
            ) {
                tracing::warn!(error = %cleanup_err, "temporary replacement file could not be removed");
            }
            if let Some(base) = &base_file_name
                && let Err(cleanup_err) =
                    rustix::fs::unlinkat(&self.shared.dir_fd, base, rustix::fs::AtFlags::empty())
            {
                tracing::warn!(error = %cleanup_err, "base marker could not be removed");
            }
            return Err(LogError::Io {
                during: "committing the replacement",
                source: source.into(),
            });
        }
        // The rename is the commit. If syncing the directory fails, whether
        // the new log survives a crash is unknown, so nothing more is
        // acknowledged until the log has been opened and its state is read
        // from the disk.
        if let Err(source) = self.shared.dir_fd.sync_all() {
            self.poison();
            return Err(LogError::Io {
                during: "syncing the log directory after the replacement",
                source,
            });
        }

        let old_names: Vec<String> = {
            let mut meta = self.shared.meta();
            let old = meta
                .segments
                .iter()
                .map(|s| segment_name(meta.generation, s.first_seq))
                .collect();
            meta.generation = new_generation;
            meta.segments = vec![info.clone()];
            old
        };
        self.generation = new_generation;
        self.next_seq = info.next_seq().ok_or(LogError::Exhausted)?;
        self.active = info;
        self.file = file;
        for name in old_names {
            // Failing to remove an old file is not an error: the next open
            // finds the higher generation and removes it.
            if let Err(error) =
                rustix::fs::unlinkat(&self.shared.dir_fd, &name, rustix::fs::AtFlags::empty())
            {
                tracing::warn!(%error, "an old log segment could not be removed after compaction");
            }
        }
        let old_base = base_name(old_generation);
        match rustix::fs::unlinkat(&self.shared.dir_fd, &old_base, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                tracing::warn!(%error, "an old log base marker could not be removed after compaction");
            }
        }
        if let Err(error) = self.shared.dir_fd.sync_all() {
            tracing::warn!(%error, "the log directory could not be synced after compaction");
        }
        Ok(())
    }

    /// Streams all durable frames with `seq >= first_seq` into a new log
    /// generation using O(1) record buffers, then commits atomically by rename.
    fn compact_prefix(&mut self, first_seq: u64) -> Result<u64, LogError> {
        let (current_first, current_segments) = {
            let meta = self.shared.meta();
            (meta.first_seq(), meta.segments.clone())
        };
        if first_seq < current_first || first_seq > self.next_seq {
            return Err(LogError::Gap);
        }
        let expected_retained = self.next_seq.saturating_sub(first_seq);
        let old_generation = self.generation;
        let new_generation = self.generation.checked_add(1).ok_or(LogError::Exhausted)?;
        let base_file_name = (first_seq > 1).then(|| base_name(new_generation));
        if first_seq > 1 {
            write_base_file(&self.shared.dir_fd, new_generation, first_seq)?;
        }
        let final_name = segment_name(new_generation, first_seq);
        let final_path = self.shared.dir.join(&final_name);
        let mut temporary_name = segment_name(new_generation, first_seq);
        temporary_name.push_str(TEMPORARY_SUFFIX);
        let temporary_path = self.shared.dir.join(&temporary_name);

        match rustix::fs::unlinkat(
            &self.shared.dir_fd,
            &temporary_name,
            rustix::fs::AtFlags::empty(),
        ) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                if let Some(base) = &base_file_name
                    && let Err(cleanup_err) = rustix::fs::unlinkat(
                        &self.shared.dir_fd,
                        base,
                        rustix::fs::AtFlags::empty(),
                    )
                {
                    tracing::warn!(error = %cleanup_err, "base marker could not be removed");
                }
                return Err(LogError::Io {
                    during: "clearing an old temporary file",
                    source: error.into(),
                });
            }
        }
        let mut file = match self.opener.create_at(
            &self.shared.dir_fd,
            &temporary_path,
            std::ffi::OsStr::new(&temporary_name),
        ) {
            Ok(file) => file,
            Err(source) => {
                if let Some(base) = &base_file_name
                    && let Err(cleanup_err) = rustix::fs::unlinkat(
                        &self.shared.dir_fd,
                        base,
                        rustix::fs::AtFlags::empty(),
                    )
                {
                    tracing::warn!(error = %cleanup_err, "base marker could not be removed");
                }
                return Err(LogError::Io {
                    during: "creating the replacement",
                    source,
                });
            }
        };
        let mut info = SegmentInfo::empty(final_path, first_seq);
        let max_record_bytes = self.shared.options.max_record_bytes;
        match stream_retained_segments(
            &self.shared.dir_fd,
            old_generation,
            &current_segments,
            first_seq,
            expected_retained,
            max_record_bytes,
            file.as_mut(),
            &mut info,
        ) {
            Ok(()) => {}
            Err(error) => {
                self.poison();
                if let Err(cleanup_err) = rustix::fs::unlinkat(
                    &self.shared.dir_fd,
                    &temporary_name,
                    rustix::fs::AtFlags::empty(),
                ) {
                    tracing::warn!(error = %cleanup_err, "temporary replacement file could not be removed");
                }
                if let Some(base) = &base_file_name
                    && let Err(cleanup_err) = rustix::fs::unlinkat(
                        &self.shared.dir_fd,
                        base,
                        rustix::fs::AtFlags::empty(),
                    )
                {
                    tracing::warn!(error = %cleanup_err, "base marker could not be removed");
                }
                return Err(error);
            }
        }
        if let Err(source) = rustix::fs::renameat(
            &self.shared.dir_fd,
            &temporary_name,
            &self.shared.dir_fd,
            &final_name,
        ) {
            if let Err(cleanup_err) = rustix::fs::unlinkat(
                &self.shared.dir_fd,
                &temporary_name,
                rustix::fs::AtFlags::empty(),
            ) {
                tracing::warn!(error = %cleanup_err, "temporary replacement file could not be removed");
            }
            if let Some(base) = &base_file_name
                && let Err(cleanup_err) =
                    rustix::fs::unlinkat(&self.shared.dir_fd, base, rustix::fs::AtFlags::empty())
            {
                tracing::warn!(error = %cleanup_err, "base marker could not be removed");
            }
            return Err(LogError::Io {
                during: "committing the replacement",
                source: source.into(),
            });
        }
        if let Err(source) = self.shared.dir_fd.sync_all() {
            self.poison();
            return Err(LogError::Io {
                during: "syncing the log directory after the replacement",
                source,
            });
        }

        let old_names: Vec<String> = {
            let mut meta = self.shared.meta();
            let old = meta
                .segments
                .iter()
                .map(|s| segment_name(meta.generation, s.first_seq))
                .collect();
            meta.generation = new_generation;
            meta.segments = vec![info.clone()];
            old
        };
        self.generation = new_generation;
        self.next_seq = info.next_seq().ok_or(LogError::Exhausted)?;
        self.active = info;
        self.file = file;
        for name in old_names {
            if let Err(error) =
                rustix::fs::unlinkat(&self.shared.dir_fd, &name, rustix::fs::AtFlags::empty())
            {
                tracing::warn!(%error, "an old log segment could not be removed after compaction");
            }
        }
        let old_base = base_name(old_generation);
        match rustix::fs::unlinkat(&self.shared.dir_fd, &old_base, rustix::fs::AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(error) => {
                tracing::warn!(%error, "an old log base marker could not be removed after compaction");
            }
        }
        if let Err(error) = self.shared.dir_fd.sync_all() {
            tracing::warn!(%error, "the log directory could not be synced after compaction");
        }
        Ok(expected_retained)
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "descriptor-relative streaming compaction tracks dir_fd, generation, bounds, writer, and output info explicitly"
)]
fn stream_retained_segments(
    dir_fd: &File,
    generation: u64,
    segments: &[SegmentInfo],
    first_seq: u64,
    expected_retained: u64,
    max_record_bytes: usize,
    out_file: &mut dyn SegmentWriter,
    info: &mut SegmentInfo,
) -> Result<(), LogError> {
    let mut buffer = Vec::new();
    let mut frame = Vec::new();
    let mut expected_seq = first_seq;
    let mut written = 0u64;

    for segment in segments {
        if segment.count == 0 || segment.first_seq.saturating_add(segment.count) <= first_seq {
            continue;
        }
        let skip = first_seq.saturating_sub(segment.first_seq);
        let stride_index = usize::try_from(skip / OFFSET_STRIDE).unwrap_or(usize::MAX);
        let (start_offset, skipped_records) = match segment.offsets.get(stride_index) {
            Some(offset) => (*offset, stride_index_to_records(stride_index)),
            None => (0, 0),
        };
        let mut seq = segment.first_seq.saturating_add(skipped_records);
        let name = segment_name(generation, segment.first_seq);
        let mut file = File::from(
            rustix::fs::openat(
                dir_fd,
                &name,
                rustix::fs::OFlags::RDONLY
                    | rustix::fs::OFlags::NOFOLLOW
                    | rustix::fs::OFlags::NONBLOCK
                    | rustix::fs::OFlags::CLOEXEC,
                rustix::fs::Mode::empty(),
            )
            .map_err(|source| io_error("opening a segment for compaction")(source.into()))?,
        );
        require_private_file(
            &file,
            "reading a segment's metadata for compaction",
            SegmentAccess::Read,
        )?;
        file.seek(SeekFrom::Start(start_offset))
            .map_err(io_error("seeking in a segment for compaction"))?;
        let mut reader = BufReader::with_capacity(
            SCAN_BUFFER,
            file.take(segment.len.saturating_sub(start_offset)),
        );
        let segment_end = segment.first_seq.saturating_add(segment.count);
        while seq < segment_end {
            match read_frame(&mut reader, max_record_bytes, None, &mut buffer)
                .map_err(io_error("reading a segment for compaction"))?
            {
                Frame::Good(_) => {}
                Frame::End | Frame::Bad | Frame::ValidOverLimit => {
                    return Err(LogError::Corrupt {
                        first_seq: segment.first_seq,
                        offset: start_offset,
                    });
                }
            }
            if seq >= first_seq {
                if seq != expected_seq {
                    return Err(LogError::Gap);
                }
                let frame_len =
                    FramedLogOptions::frame_len(buffer.len()).ok_or(LogError::Exhausted)?;
                let length = u32::try_from(buffer.len()).map_err(|_| LogError::Exhausted)?;
                let length_bytes = length.to_le_bytes();
                let crc = crc32(&[length_bytes.as_slice(), &buffer]);
                frame.clear();
                frame.extend_from_slice(&length_bytes);
                frame.extend_from_slice(&crc.to_le_bytes());
                frame.extend_from_slice(&buffer);
                out_file
                    .write_all(&frame)
                    .map_err(io_error("writing the replacement"))?;
                info.note_frame(frame_len).ok_or(LogError::Exhausted)?;
                expected_seq = expected_seq.checked_add(1).ok_or(LogError::Exhausted)?;
                written = written.checked_add(1).ok_or(LogError::Exhausted)?;
            }
            seq = seq.saturating_add(1);
        }
    }
    if written != expected_retained {
        return Err(LogError::Gap);
    }
    out_file
        .sync_data()
        .map_err(io_error("syncing the replacement"))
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use super::{SegmentAccess, check_plain_at, require_private_file, scan_segment_at};
    use crate::LogError;

    #[test]
    fn a_segment_unlinked_after_open_is_replaced_only_for_readers() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("segment.wal");
        let alias = dir.path().join("alias.wal");
        let file = std::fs::File::create_new(&path).unwrap();
        file.set_permissions(std::fs::Permissions::from_mode(0o600))
            .unwrap();
        let check = |access| require_private_file(&file, "checking an open segment", access);

        std::fs::hard_link(&path, &alias).unwrap();
        assert!(matches!(
            check(SegmentAccess::Read),
            Err(LogError::NotPlain)
        ));
        std::fs::remove_file(&alias).unwrap();
        check(SegmentAccess::Read).unwrap();

        // Reproduce compaction removing the old name before the reader's fstat.
        std::fs::remove_file(&path).unwrap();
        assert!(matches!(
            check(SegmentAccess::Read),
            Err(LogError::Replaced)
        ));
        assert!(matches!(
            check(SegmentAccess::Recovery),
            Err(LogError::NotPlain)
        ));
    }

    #[test]
    fn check_plain_and_scan_segment_refuse_symlink_hardlink_and_fifo() {
        let dir = tempfile::tempdir().unwrap();
        let dir_fd = std::fs::File::open(dir.path()).unwrap();
        let target = dir.path().join("target.wal");
        std::fs::write(&target, b"").unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o600)).unwrap();

        let link = dir.path().join("link.wal");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            check_plain_at(&dir_fd, std::ffi::OsStr::new("link.wal"), false),
            Err(LogError::NotPlain)
        ));
        assert!(matches!(
            scan_segment_at::<LogError, _>(
                &dir_fd,
                std::ffi::OsStr::new("link.wal"),
                &link,
                1,
                1024,
                &mut |_, _| Ok(()),
            ),
            Err(LogError::Io { .. })
        ));

        let fifo = dir.path().join("fifo.wal");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(matches!(
            check_plain_at(&dir_fd, std::ffi::OsStr::new("fifo.wal"), false),
            Err(LogError::NotPlain)
        ));
        assert!(matches!(
            scan_segment_at::<LogError, _>(
                &dir_fd,
                std::ffi::OsStr::new("fifo.wal"),
                &fifo,
                1,
                1024,
                &mut |_, _| Ok(()),
            ),
            Err(LogError::NotPlain)
        ));

        let alias = dir.path().join("alias.wal");
        std::fs::hard_link(&target, &alias).unwrap();
        assert!(matches!(
            scan_segment_at::<LogError, _>(
                &dir_fd,
                std::ffi::OsStr::new("target.wal"),
                &target,
                1,
                1024,
                &mut |_, _| Ok(()),
            ),
            Err(LogError::NotPlain)
        ));
    }

    #[test]
    fn ancestor_strictly_refuses_group_or_world_writable_non_sticky() {
        let (euid, other) = (10001, 10002);
        assert!(super::is_trusted_ancestor(0, 0o755, euid));
        assert!(super::is_trusted_ancestor(0, 0o1777, euid));
        assert!(super::is_trusted_ancestor(euid, 0o700, euid));
        assert!(!super::is_trusted_ancestor(0, 0o2775, euid));
        assert!(!super::is_trusted_ancestor(0, 0o2770, euid));
        assert!(!super::is_trusted_ancestor(0, 0o775, euid));
        assert!(!super::is_trusted_ancestor(euid, 0o770, euid));
        assert!(!super::is_trusted_ancestor(0, 0o777, euid));
        assert!(!super::is_trusted_ancestor(other, 0o755, euid));
    }
}
