//! The spool's directory and segment files: opening, recovery after a crash,
//! appending and reading frames.

use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use tatarus_audit_ledger::merkle::hash_leaf;
use tatarus_audit_ledger::{
    CheckpointPayload, NodeInstanceId, ReceiptEnvelopePayload, SignedCheckpoint, SignedReceipt,
};
use tatarus_canon::{Limits, parse_as};
use tatarus_core::{KeyId, Sha256Digest};
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::sha256;

use crate::SpoolError;
use crate::format::{
    ChainState, Entry, FrameError, LENGTH_PREFIX, LENGTH_PREFIX_BYTES, MAX_SEALED_BYTES,
    SEGMENT_FORMAT, SegmentHeader, open_frame, parse_segment_name, seal_frame, segment_name,
};

/// The mode of the spool directory.
const DIRECTORY_MODE: u32 = 0o700;
/// The mode of a segment file.
const FILE_MODE: u32 = 0o600;
/// The permission bits of the group and of others.
const OTHERS_MASK: u32 = 0o077;
/// Limits for parsing a payload inside an entry the spool wrote itself.
const PAYLOAD_LIMITS: Limits = Limits::new(MAX_SEALED_BYTES, 16, 4096);

pub(crate) fn io_error(during: &'static str) -> impl FnOnce(io::Error) -> SpoolError {
    move |source| SpoolError::Io { during, source }
}

/// The spool directory, locked against a second opener for as long as this
/// value lives. The lock belongs to the open file description, so the
/// operating system releases it when the process ends, however it ends.
#[derive(Debug)]
pub(crate) struct Directory {
    pub(crate) path: PathBuf,
    dir_fd: File,
    dev: u64,
    ino: u64,
}

fn is_trusted_ancestor(uid: u32, mode: u32, euid: u32) -> bool {
    let trusted_owner = uid == 0 || uid == euid;
    trusted_owner && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

fn path_spelling_is_plain(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || (bytes != b"/" && bytes.ends_with(b"/")) {
        return false;
    }
    let absolute = bytes.first() == Some(&b'/');
    bytes
        .split(|byte| *byte == b'/')
        .enumerate()
        .all(|(index, segment)| {
            if segment.is_empty() {
                absolute && index == 0
            } else {
                segment != b"." && segment != b".."
            }
        })
}

fn split_verified_components(path: &Path) -> Result<Vec<std::ffi::OsString>, SpoolError> {
    if !path_spelling_is_plain(path)
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(SpoolError::NotPlain);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(io_error("resolving the current directory"))?
            .join(path)
    };
    let mut parts = Vec::new();
    for component in absolute.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => parts.push(seg.to_os_string()),
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(SpoolError::NotPlain);
            }
        }
    }
    if parts.is_empty() {
        return Err(SpoolError::NotPlain);
    }
    Ok(parts)
}

fn open_verified_parent(parts: &[std::ffi::OsString]) -> Result<File, SpoolError> {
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
        return Err(SpoolError::NotPlain);
    }
    if !is_trusted_ancestor(root_meta.uid(), root_meta.mode(), euid) {
        return Err(SpoolError::InsecurePermissions);
    }
    for seg in parts {
        let next =
            match rustix::fs::openat(&cur, seg.as_os_str(), dir_flags, rustix::fs::Mode::empty()) {
                Ok(fd) => File::from(fd),
                Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                    return Err(SpoolError::NotPlain);
                }
                Err(source) => {
                    return Err(io_error("inspecting a spool ancestor directory")(
                        source.into(),
                    ));
                }
            };
        let meta = next
            .metadata()
            .map_err(io_error("inspecting a spool ancestor directory"))?;
        if !meta.is_dir() {
            return Err(SpoolError::NotPlain);
        }
        if !is_trusted_ancestor(meta.uid(), meta.mode(), euid) {
            return Err(SpoolError::InsecurePermissions);
        }
        cur = next;
    }
    Ok(cur)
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

impl Directory {
    /// Checks that `path` is a plain directory that only its owner can use,
    /// creating it with mode 0700 first if `create` is set and it does not
    /// exist, and locks it.
    pub(crate) fn open(path: &Path, create: bool) -> Result<Self, SpoolError> {
        let parts = split_verified_components(path)?;
        let Some((leaf, ancestors)) = parts.split_last() else {
            return Err(SpoolError::NotPlain);
        };
        let parent_fd = open_verified_parent(ancestors)?;
        let lock = match open_dir_nofollow(&parent_fd, leaf.as_os_str()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) if create => {
                rustix::fs::mkdirat(
                    &parent_fd,
                    leaf.as_os_str(),
                    rustix::fs::Mode::from_raw_mode(DIRECTORY_MODE),
                )
                .map_err(|source| io_error("creating the spool directory")(source.into()))?;
                parent_fd
                    .sync_all()
                    .map_err(io_error("syncing the parent directory"))?;
                match open_dir_nofollow(&parent_fd, leaf.as_os_str()) {
                    Ok(fd) => fd,
                    Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                        return Err(SpoolError::NotPlain);
                    }
                    Err(source) => {
                        return Err(io_error("opening the spool directory")(source.into()));
                    }
                }
            }
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err(SpoolError::NotPlain);
            }
            Err(source) => {
                return Err(io_error("opening the spool directory")(source.into()));
            }
        };
        let lock_meta = lock
            .metadata()
            .map_err(io_error("inspecting the opened spool directory"))?;
        if !lock_meta.is_dir() {
            return Err(SpoolError::NotPlain);
        }
        if lock_meta.uid() != rustix::process::geteuid().as_raw()
            || lock_meta.mode() & OTHERS_MASK != 0
        {
            return Err(SpoolError::InsecurePermissions);
        }
        match lock.try_lock() {
            Ok(()) => {}
            Err(fs::TryLockError::WouldBlock) => return Err(SpoolError::InUse),
            Err(fs::TryLockError::Error(source)) => {
                return Err(SpoolError::Io {
                    during: "locking the spool directory",
                    source,
                });
            }
        }
        let absolute = if path.is_absolute() {
            path.to_path_buf()
        } else {
            std::env::current_dir()
                .map_err(io_error("resolving the current directory"))?
                .join(path)
        };
        Ok(Self {
            path: absolute,
            dir_fd: lock,
            dev: lock_meta.dev(),
            ino: lock_meta.ino(),
        })
    }

    /// Verifies the directory path still resolves without symlinks through
    /// trusted ancestors to the locked `(dev, ino)` descriptor.
    pub(crate) fn check_fenced(&self) -> Result<(), SpoolError> {
        let parts = split_verified_components(&self.path)?;
        let Some((leaf, ancestors)) = parts.split_last() else {
            return Err(SpoolError::NotPlain);
        };
        let parent_fd = open_verified_parent(ancestors)?;
        let current_fd = match open_dir_nofollow(&parent_fd, leaf.as_os_str()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::LOOP | rustix::io::Errno::NOTDIR) => {
                return Err(SpoolError::NotPlain);
            }
            Err(source) => {
                return Err(io_error("rechecking the spool directory")(source.into()));
            }
        };
        let current = current_fd
            .metadata()
            .map_err(io_error("rechecking the spool directory"))?;
        if !current.is_dir() {
            return Err(SpoolError::NotPlain);
        }
        if current.dev() != self.dev
            || current.ino() != self.ino
            || current.uid() != rustix::process::geteuid().as_raw()
            || current.mode() & OTHERS_MASK != 0
        {
            return Err(SpoolError::InsecurePermissions);
        }
        Ok(())
    }

    /// Makes the directory's entries durable on the pinned directory descriptor.
    pub(crate) fn sync(&self) -> Result<(), SpoolError> {
        self.check_fenced()?;
        self.dir_fd
            .sync_all()
            .map_err(io_error("syncing the spool directory"))
    }
}

/// Checks that `name` inside `dir_fd` is a plain directory or file, not a link,
/// owned by the current effective user, that only its owner can use.
fn check_plain_at(
    dir_fd: &File,
    name: &std::ffi::OsStr,
    directory: bool,
) -> Result<(), SpoolError> {
    let metadata = rustix::fs::statat(dir_fd, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW)
        .map_err(|source| io_error("inspecting an entry of the spool")(source.into()))?;
    let file_type = rustix::fs::FileType::from_raw_mode(metadata.st_mode);
    let kind = if directory {
        file_type == rustix::fs::FileType::Directory
    } else {
        file_type == rustix::fs::FileType::RegularFile
    };
    if !kind {
        return Err(SpoolError::NotPlain);
    }
    if metadata.st_uid != rustix::process::geteuid().as_raw() {
        return Err(SpoolError::InsecurePermissions);
    }
    if metadata.st_mode & OTHERS_MASK != 0 {
        return Err(SpoolError::InsecurePermissions);
    }
    Ok(())
}

/// What is known about one segment file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Segment {
    /// The index of its header, which names it.
    pub(crate) first_index: u64,
    /// The audit key that signs its entries.
    pub(crate) signer: KeyId,
    /// Where it is.
    pub(crate) path: PathBuf,
    /// Its durable length in bytes.
    pub(crate) len: u64,
    /// The index of its last durable entry.
    pub(crate) last_index: u64,
    /// Cumulative receipts in the chain after this segment's last entry.
    pub(crate) end_receipts: u64,
    /// Cumulative checkpoints in the chain after this segment's last entry.
    pub(crate) end_checkpoints: u64,
}

impl Segment {
    /// The receipts and checkpoints in it: every entry but the header.
    pub(crate) const fn entries(&self) -> u64 {
        self.last_index.saturating_sub(self.first_index)
    }
}

/// Whether recovery may change the files.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mode<'a> {
    /// Cut what a crash left partly written, and start a new spool, written
    /// by this audit key, in an empty directory.
    Repair(&'a KeyId),
    /// Change nothing: ignore a partly written end.
    ReadOnly,
}

/// What recovery found in the directory.
#[derive(Debug)]
pub(crate) struct Recovered {
    /// The segments, oldest first. Empty only for an empty directory read
    /// without repair.
    pub(crate) segments: Vec<Segment>,
    /// The chain after the last entry.
    pub(crate) chain: ChainState,
}

/// Reads every segment, checks that the entries form one unbroken chain of
/// this stream and, when repairing, cuts a partly written frame from the end
/// of the last segment.
///
/// With [`Mode::Repair`] an empty directory gets the first segment of a new
/// spool.
pub(crate) fn recover(
    dir: &Directory,
    stream: &NodeInstanceId,
    key: &SealingKey,
    mode: Mode<'_>,
) -> Result<Recovered, SpoolError> {
    let repair = matches!(mode, Mode::Repair(_));
    let mut found: Vec<(u64, std::ffi::OsString, PathBuf)> = Vec::new();
    let scan_fd = rustix::fs::openat(
        &dir.dir_fd,
        ".",
        rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::DIRECTORY | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(|source| io_error("listing the spool directory")(source.into()))?;
    let iter = rustix::fs::Dir::read_from(&scan_fd)
        .map_err(|source| io_error("listing the spool directory")(source.into()))?;
    for entry in iter {
        let entry =
            entry.map_err(|source| io_error("listing the spool directory")(source.into()))?;
        let raw_name = entry.file_name();
        let Ok(name_str) = raw_name.to_str() else {
            continue;
        };
        let Some(first_index) = parse_segment_name(name_str) else {
            continue;
        };
        let name = std::ffi::OsString::from(name_str);
        check_plain_at(&dir.dir_fd, name.as_os_str(), false)?;
        let path = dir.path.join(&name);
        found.push((first_index, name, path));
    }
    found.sort_by_key(|(first_index, _, _)| *first_index);

    let last_position = found.len().checked_sub(1);
    let mut segments: Vec<Segment> = Vec::with_capacity(found.len());
    let mut chain: Option<ChainState> = None;
    for (position, (first_index, name, path)) in found.into_iter().enumerate() {
        let is_last = Some(position) == last_position;
        if let Some(previous) = segments.last()
            && previous.last_index.checked_add(1) != Some(first_index)
        {
            return Err(SpoolError::Gap);
        }
        let scanned = scan_segment_at(
            &dir.dir_fd,
            name.as_os_str(),
            &path,
            first_index,
            stream,
            key,
            chain.as_ref(),
            is_last,
        )
        .map_err(|error| {
            // Nothing of the spool opens: the key, or the stream, is not
            // the one it was written for.
            if segments.is_empty() && matches!(error, SpoolError::Damaged { offset: 0, .. }) {
                SpoolError::WrongKey
            } else {
                error
            }
        })?;
        match scanned {
            Scanned::Complete {
                segment,
                chain: end,
                cut,
            } => {
                if cut > 0 && repair {
                    let file = rustix::fs::openat(
                        &dir.dir_fd,
                        name.as_os_str(),
                        rustix::fs::OFlags::WRONLY
                            | rustix::fs::OFlags::NOFOLLOW
                            | rustix::fs::OFlags::NONBLOCK
                            | rustix::fs::OFlags::CLOEXEC,
                        rustix::fs::Mode::empty(),
                    )
                    .map(File::from)
                    .map_err(|source| {
                        io_error("opening a segment to cut its tail")(source.into())
                    })?;
                    require_private_file(&file)?;
                    file.set_len(segment.len)
                        .map_err(io_error("cutting a partly written frame"))?;
                    file.sync_all()
                        .map_err(io_error("syncing a segment after cutting it"))?;
                }
                segments.push(segment);
                chain = Some(*end);
            }
            Scanned::NoHeader => {
                // Only the last segment can lack its header: the writer was
                // creating it when the process ended, and the segment before
                // it, which the writer had not finished with, holds the chain.
                // A segment alone always has its header, since the header of
                // a segment is durable before an older one is deleted. The
                // first segment of a new spool is the one exception: it
                // holds nothing, and starts the chain from nothing. So a
                // spool that holds nothing opens under any key.
                if segments.is_empty() && first_index != 1 {
                    return Err(SpoolError::WrongKey);
                }
                if repair {
                    dir.check_fenced()?;
                    rustix::fs::unlinkat(
                        &dir.dir_fd,
                        name.as_os_str(),
                        rustix::fs::AtFlags::empty(),
                    )
                    .map_err(|source| {
                        io_error("removing a segment with no header")(source.into())
                    })?;
                    dir.sync()?;
                }
            }
        }
    }

    match chain {
        Some(chain) => Ok(Recovered { segments, chain }),
        None => {
            let chain = ChainState::genesis();
            let Mode::Repair(signer) = mode else {
                return Ok(Recovered {
                    segments: Vec::new(),
                    chain,
                });
            };
            let (_, segment) = create_segment(dir, stream, key, signer, 1, &chain)?;
            Ok(Recovered {
                segments: vec![segment],
                chain,
            })
        }
    }
}

enum Scanned {
    Complete {
        segment: Segment,
        chain: Box<ChainState>,
        /// Bytes after the last whole frame, to be cut.
        cut: u64,
    },
    /// The file has no complete header frame. Allowed only for the last.
    NoHeader,
}

/// What every open of an existing segment must establish about the file it
/// got, on the descriptor and not on the path: it is a plain file with no
/// other name, owned by this process's user, and closed to group and others.
/// `O_NOFOLLOW` only stops a link at the last component; a hard link, a
/// device or a file another user can write passes it. Checking the open file
/// leaves no gap between the check and the use.
fn require_private_file(file: &File) -> Result<fs::Metadata, SpoolError> {
    let metadata = file.metadata().map_err(io_error("inspecting a segment"))?;
    if !metadata.is_file() || metadata.nlink() != 1 {
        return Err(SpoolError::NotPlain);
    }
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & OTHERS_MASK != 0 {
        return Err(SpoolError::InsecurePermissions);
    }
    Ok(metadata)
}

/// Reads one segment and replays its entries over `before`, the chain at the
/// end of the segment before it. The writer rotates *between batches*, so a
/// valid segment can exceed the rotation threshold by many frames. Bound
/// memory by one frame and verify every entry before advancing.
///
/// Only the end of the last segment may be cut, and only what a crash can
/// leave there: a frame that runs past the end of the file, or a frame that
/// does not open with nothing but zero bytes after it (a file system may show
/// zeros where an unsynchronised write did not land). Anything else that does
/// not open, or that opens and does not continue the chain, is damage.
#[allow(clippy::too_many_arguments)]
fn scan_segment_at(
    dir_fd: &File,
    name: &std::ffi::OsStr,
    path: &Path,
    first_index: u64,
    stream: &NodeInstanceId,
    key: &SealingKey,
    before: Option<&ChainState>,
    is_last: bool,
) -> Result<Scanned, SpoolError> {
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
    let total = require_private_file(&file)?.len();
    let damaged = |offset| SpoolError::Damaged {
        first_index,
        offset,
    };
    let frame_bytes = u64::try_from(LENGTH_PREFIX + MAX_SEALED_BYTES).map_err(|_| damaged(0))?;
    // No segment can contain more frames than the key can seal. Cap reads
    // at the size observed on the descriptor, including after a short read.
    let max_bytes = crate::MAX_ENTRIES_PER_KEY.saturating_mul(frame_bytes);
    if total > max_bytes {
        return Err(damaged(max_bytes));
    }
    let mut reader = BufReader::new((&file).take(total));
    let mut frame = Vec::new();
    let mut offset = 0u64;
    let mut index = first_index;
    let mut state: Option<(KeyId, ChainState)> = None;
    while offset < total {
        if index > crate::MAX_ENTRIES_PER_KEY {
            return Err(damaged(offset));
        }
        let frame_end = match read_frame(&mut reader, total.saturating_sub(offset), &mut frame)
            .map_err(io_error("reading a segment"))?
        {
            Split::Whole(len) => offset.checked_add(len).ok_or_else(|| damaged(offset))?,
            Split::Incomplete if is_last => break,
            Split::Incomplete | Split::TooLong => return Err(damaged(offset)),
        };
        let entry = match open_frame(key, stream, first_index, index, &frame) {
            Ok(entry) => entry,
            Err(FrameError::Damaged) if is_last => {
                // Never scan an arbitrarily large unauthenticated zero tail.
                let limit = offset
                    .saturating_add(crate::MAX_SEGMENT_BYTES)
                    .saturating_add(frame_bytes);
                if total > limit {
                    return Err(damaged(limit));
                }
                if only_zeros(&mut reader, total.saturating_sub(frame_end))
                    .map_err(io_error("checking a segment tail"))?
                {
                    break;
                }
                return Err(damaged(offset));
            }
            Err(FrameError::Damaged | FrameError::Encode | FrameError::Seal(_)) => {
                return Err(damaged(offset));
            }
        };
        state = Some(match state.take() {
            None => {
                let Entry::Segment(header) = entry else {
                    return Err(damaged(offset));
                };
                let chain = check_header(&header, stream, first_index, before)
                    .ok_or_else(|| damaged(offset))?;
                (header.signer, chain)
            }
            Some((signer, mut chain)) => {
                replay(&mut chain, &entry, stream).ok_or_else(|| damaged(offset))?;
                (signer, chain)
            }
        });
        offset = frame_end;
        index = index.checked_add(1).ok_or_else(|| damaged(offset))?;
    }

    if require_private_file(&file)?.len() != total {
        return Err(damaged(offset));
    }
    let Some((signer, chain)) = state else {
        return if is_last {
            Ok(Scanned::NoHeader)
        } else {
            Err(damaged(0))
        };
    };
    Ok(Scanned::Complete {
        segment: Segment {
            first_index,
            signer,
            path: path.to_path_buf(),
            len: offset,
            last_index: index.checked_sub(1).ok_or_else(|| damaged(offset))?,
            end_receipts: chain.receipts(),
            end_checkpoints: chain.checkpoints(),
        },
        chain: Box::new(chain),
        cut: total.saturating_sub(offset),
    })
}

/// How the bytes at the start of a frame read.
enum Split {
    /// The full size including the length prefix.
    Whole(u64),
    /// The length, or the bytes it announces, run past the end.
    Incomplete,
    /// The length is over the limit. The writer never writes one.
    TooLong,
}

/// Only a frame cut short in the original file can be a crash tail. An
/// unexpected EOF during the scan is an I/O error, never a reason to repair.
fn read_frame(reader: &mut impl Read, remaining: u64, frame: &mut Vec<u8>) -> io::Result<Split> {
    if remaining < LENGTH_PREFIX_BYTES {
        return Ok(Split::Incomplete);
    }
    let mut prefix = [0u8; LENGTH_PREFIX];
    reader.read_exact(&mut prefix)?;
    let length = u32::from_be_bytes(prefix);
    let Ok(size) = usize::try_from(length) else {
        return Ok(Split::TooLong);
    };
    if size > MAX_SEALED_BYTES {
        return Ok(Split::TooLong);
    }
    let len = LENGTH_PREFIX_BYTES.saturating_add(u64::from(length));
    if len > remaining {
        return Ok(Split::Incomplete);
    }
    frame.resize(size, 0);
    reader.read_exact(frame)?;
    Ok(Split::Whole(len))
}

fn only_zeros(reader: &mut impl BufRead, mut remaining: u64) -> io::Result<bool> {
    while remaining > 0 {
        let bytes = reader.fill_buf()?;
        if bytes.is_empty() {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if bytes.iter().any(|byte| *byte != 0) {
            return Ok(false);
        }
        let len = bytes.len();
        remaining = remaining.saturating_sub(u64::try_from(len).unwrap_or(u64::MAX));
        reader.consume(len);
    }
    Ok(true)
}

/// The chain a header starts, if the header belongs here.
fn check_header(
    header: &SegmentHeader,
    stream: &NodeInstanceId,
    first_index: u64,
    before: Option<&ChainState>,
) -> Option<ChainState> {
    let fits = header.format == SEGMENT_FORMAT
        && &header.stream == stream
        && header.first_index == first_index
        && header.chain.is_consistent()
        // The chain as the segments before it left it, or that chain with
        // its checkpoints resumed: what a compaction writes, found next to
        // the segments it was to replace when a crash came between.
        && before.is_none_or(|before| before == &header.chain || header.chain.resumes(before))
        && (before.is_some() || first_index != 1 || header.chain == ChainState::genesis());
    fits.then(|| header.chain.clone())
}

/// Applies one receipt or checkpoint to `chain`, if it continues it.
pub(crate) fn replay(chain: &mut ChainState, entry: &Entry, stream: &NodeInstanceId) -> Option<()> {
    match entry {
        Entry::Segment(_) => None,
        Entry::Receipt(receipt) => {
            let link = receipt_link(receipt, chain, stream)?;
            chain.tree.push(link.leaf)?;
            chain.prev_link = Some(link.hash);
            chain.next_seq = chain.next_seq.checked_add(1)?;
            Some(())
        }
        Entry::Checkpoint(checkpoint) => {
            let payload = checkpoint_payload(checkpoint)?;
            let continues = &payload.instance_id() == stream
                && payload.checkpoint_seq == chain.next_checkpoint_seq
                && payload.tree_size == chain.tree.size
                && payload.merkle_root == chain.tree.root()
                && payload.last_receipt_link_hash == chain.prev_link
                && chain
                    .last_checkpoint_at
                    .is_none_or(|last| payload.signed_at >= last);
            if !continues {
                return None;
            }
            chain.next_checkpoint_seq = chain.next_checkpoint_seq.checked_add(1)?;
            chain.last_checkpoint_at = Some(payload.signed_at);
            chain.last_checkpoint_size = Some(payload.tree_size);
            Some(())
        }
    }
}

/// The two hashes a receipt adds to the chain.
pub(crate) struct Link {
    /// What the next receipt records as `prev_receipt_hash`.
    pub(crate) hash: Sha256Digest,
    /// The RFC 6962 leaf hash of the receipt in the Merkle tree.
    pub(crate) leaf: Sha256Digest,
}

/// The links of `receipt`, if it is the next receipt of `stream`'s chain.
fn receipt_link(
    receipt: &SignedReceipt,
    chain: &ChainState,
    stream: &NodeInstanceId,
) -> Option<Link> {
    let payload: ReceiptEnvelopePayload =
        parse_as(&receipt.envelope.payload, &PAYLOAD_LIMITS).ok()?;
    let continues = &payload.body.instance_id() == stream
        && payload.body.seq == chain.next_seq
        && payload.prev_receipt_hash == chain.prev_link;
    continues.then(|| Link {
        hash: sha256(&receipt.envelope.payload),
        leaf: hash_leaf(&receipt.envelope.payload),
    })
}

/// The payload a checkpoint envelope carries.
pub(crate) fn checkpoint_payload(checkpoint: &SignedCheckpoint) -> Option<CheckpointPayload> {
    parse_as(&checkpoint.envelope.payload, &PAYLOAD_LIMITS).ok()
}

/// The sequence number of a receipt the spool wrote.
pub(crate) fn receipt_seq(receipt: &SignedReceipt) -> Option<u64> {
    let payload: ReceiptEnvelopePayload =
        parse_as(&receipt.envelope.payload, &PAYLOAD_LIMITS).ok()?;
    Some(payload.body.seq)
}

/// Creates the segment that starts at `first_index`, writes its header with
/// `chain`, and makes both the file and its name durable.
pub(crate) fn create_segment(
    dir: &Directory,
    stream: &NodeInstanceId,
    key: &SealingKey,
    signer: &KeyId,
    first_index: u64,
    chain: &ChainState,
) -> Result<(File, Segment), SpoolError> {
    if first_index > crate::MAX_ENTRIES_PER_KEY {
        return Err(SpoolError::Key);
    }
    let header = Entry::Segment(SegmentHeader {
        format: SEGMENT_FORMAT.to_owned(),
        stream: stream.clone(),
        first_index,
        signer: signer.clone(),
        chain: chain.clone(),
    });
    let frame =
        seal_frame(key, stream, first_index, first_index, &header).map_err(|_| SpoolError::Key)?;
    dir.check_fenced()?;
    let name = segment_name(first_index);
    let path = dir.path.join(&name);
    let mut file = File::from(
        rustix::fs::openat(
            &dir.dir_fd,
            &name,
            rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::APPEND
                | rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::EXCL
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(FILE_MODE),
        )
        .map_err(|source| io_error("creating a segment")(source.into()))?,
    );
    file.write_all(&frame)
        .map_err(io_error("writing a segment header"))?;
    file.sync_data()
        .map_err(io_error("syncing a segment header"))?;
    dir.sync()?;
    let len = u64::try_from(frame.len()).map_err(|_| SpoolError::Key)?;
    Ok((
        file,
        Segment {
            first_index,
            signer: signer.clone(),
            path,
            len,
            last_index: first_index,
            end_receipts: chain.receipts(),
            end_checkpoints: chain.checkpoints(),
        },
    ))
}

/// Replaces `segments` by one segment that holds only `end`, the chain after
/// their last entry, signed from then on by `signer`. Only once the ledger
/// holds every entry in them: what they hold is not kept.
pub(crate) fn compact(
    dir: &Directory,
    stream: &NodeInstanceId,
    key: &SealingKey,
    signer: &KeyId,
    segments: &[Segment],
    end: &ChainState,
) -> Result<Option<Segment>, SpoolError> {
    let Some(last) = segments.last() else {
        return Ok(None);
    };
    if segments.len() == 1 && last.entries() == 0 && &last.signer == signer {
        return Ok(None);
    }
    let first_index = last.last_index.checked_add(1).ok_or(SpoolError::Gap)?;
    let (_file, segment) = create_segment(dir, stream, key, signer, first_index, end)?;
    for old in segments {
        remove_segment(dir, old)?;
    }
    Ok(Some(segment))
}

/// Opens the last segment to append to it relative to the pinned spool descriptor.
pub(crate) fn reopen_for_append(dir: &Directory, segment: &Segment) -> Result<File, SpoolError> {
    let name = segment_name(segment.first_index);
    let file = rustix::fs::openat(
        &dir.dir_fd,
        &name,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::APPEND
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::empty(),
    )
    .map(File::from)
    .map_err(|source| io_error("opening the last segment")(source.into()))?;
    require_private_file(&file)?;
    Ok(file)
}

/// Removes a segment the ledger holds, and makes the removal durable before
/// the next one, so that a crash leaves the remaining segments contiguous.
pub(crate) fn remove_segment(dir: &Directory, segment: &Segment) -> Result<(), SpoolError> {
    dir.check_fenced()?;
    let name = segment_name(segment.first_index);
    rustix::fs::unlinkat(&dir.dir_fd, &name, rustix::fs::AtFlags::empty())
        .map_err(|source| io_error("removing a delivered segment")(source.into()))?;
    dir.sync()
}

/// Reads entries of one segment in order, from a given place.
#[derive(Debug)]
pub(crate) struct SegmentReader {
    file: File,
    first_index: u64,
    /// The byte where the next frame starts.
    offset: u64,
    /// The index of the next frame.
    next_index: u64,
}

impl SegmentReader {
    /// A reader at the start of `segment` opened relative to the pinned spool descriptor.
    pub(crate) fn open(dir: &Directory, segment: &Segment) -> Result<Self, SpoolError> {
        let name = segment_name(segment.first_index);
        let file = rustix::fs::openat(
            &dir.dir_fd,
            &name,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map(File::from)
        .map_err(|source| io_error("opening a segment to read")(source.into()))?;
        require_private_file(&file)?;
        Ok(Self {
            file,
            first_index: segment.first_index,
            offset: 0,
            next_index: segment.first_index,
        })
    }

    /// The segment this reader reads.
    pub(crate) const fn first_index(&self) -> u64 {
        self.first_index
    }

    /// The next entry, if one is durable within `durable_len` bytes.
    pub(crate) fn next(
        &mut self,
        durable_len: u64,
        stream: &NodeInstanceId,
        key: &SealingKey,
    ) -> Result<Option<(u64, Entry)>, SpoolError> {
        let damaged = SpoolError::Damaged {
            first_index: self.first_index,
            offset: self.offset,
        };
        let Some(header_end) = self.offset.checked_add(LENGTH_PREFIX_BYTES) else {
            return Err(damaged);
        };
        if header_end > durable_len {
            return Ok(None);
        }
        self.file
            .seek(SeekFrom::Start(self.offset))
            .map_err(io_error("seeking in a segment"))?;
        let mut prefix = [0u8; LENGTH_PREFIX];
        self.file
            .read_exact(&mut prefix)
            .map_err(io_error("reading a frame length"))?;
        let length = u32::from_be_bytes(prefix);
        let (Ok(size), Some(frame_end)) = (
            usize::try_from(length),
            header_end.checked_add(u64::from(length)),
        ) else {
            return Err(damaged);
        };
        if size > MAX_SEALED_BYTES || frame_end > durable_len {
            // Durable bytes are whole frames: the writer publishes a length
            // only after the frames in it are synchronised.
            return Err(damaged);
        }
        let mut sealed = vec![0u8; size];
        self.file
            .read_exact(&mut sealed)
            .map_err(io_error("reading a frame"))?;
        let index = self.next_index;
        let entry =
            open_frame(key, stream, self.first_index, index, &sealed).map_err(|_| damaged)?;
        let Some(next_index) = index.checked_add(1) else {
            return Err(SpoolError::Damaged {
                first_index: self.first_index,
                offset: self.offset,
            });
        };
        self.offset = frame_end;
        self.next_index = next_index;
        Ok(Some((index, entry)))
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::{
        Directory, Segment, SegmentReader, reopen_for_append, require_private_file, segment_name,
    };
    use crate::SpoolError;
    use tatarus_core::KeyId;

    fn segment_at(path: &std::path::Path) -> Segment {
        Segment {
            first_index: 1,
            signer: KeyId::parse("audit-key-1").unwrap(),
            path: path.to_path_buf(),
            len: 0,
            last_index: 1,
            end_receipts: 0,
            end_checkpoints: 0,
        }
    }

    fn private_file(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, b"x").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        path
    }

    /// Every open of an existing segment holds the file to what `scan_segment_at`
    /// demands, because the file can change between the scan and the open.
    #[test]
    fn each_open_of_a_segment_checks_the_file_it_got() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let spool_dir = Directory::open(dir.path(), false).unwrap();
        let path = private_file(dir.path(), &segment_name(1));
        let segment = segment_at(&path);
        assert!(reopen_for_append(&spool_dir, &segment).is_ok());
        assert!(SegmentReader::open(&spool_dir, &segment).is_ok());

        // A second name for the same inode is another way in to the file.
        let alias = dir.path().join("alias");
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(matches!(
            reopen_for_append(&spool_dir, &segment),
            Err(SpoolError::NotPlain)
        ));
        assert!(matches!(
            SegmentReader::open(&spool_dir, &segment),
            Err(SpoolError::NotPlain)
        ));
        std::fs::remove_file(&alias).unwrap();
        assert!(reopen_for_append(&spool_dir, &segment).is_ok());

        // Group and other access are refused whatever the owner.
        for mode in [0o640, 0o604, 0o660, 0o666, 0o644] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(
                matches!(
                    reopen_for_append(&spool_dir, &segment),
                    Err(SpoolError::InsecurePermissions)
                ),
                "{mode:o}"
            );
            assert!(
                matches!(
                    SegmentReader::open(&spool_dir, &segment),
                    Err(SpoolError::InsecurePermissions)
                ),
                "{mode:o}"
            );
        }
    }

    #[test]
    fn a_directory_is_not_a_segment() {
        let dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::open(dir.path()).unwrap();
        assert!(matches!(
            require_private_file(&file),
            Err(SpoolError::NotPlain)
        ));
    }

    #[test]
    fn recovery_distinguishes_a_crash_tail_from_a_short_read_and_bounds_allocation() {
        use super::{MAX_SEALED_BYTES, Split, only_zeros, read_frame};
        use std::io::{BufReader, ErrorKind};

        let mut frame = Vec::new();
        let large = u32::try_from(MAX_SEALED_BYTES + 1).unwrap().to_be_bytes();
        assert!(matches!(
            read_frame(&mut &large[..], u64::MAX, &mut frame).unwrap(),
            Split::TooLong
        ));
        assert_eq!(frame.capacity(), 0);
        let prefix = 3u32.to_be_bytes();
        assert!(matches!(
            read_frame(&mut &prefix[..], 4, &mut frame).unwrap(),
            Split::Incomplete
        ));
        // All seven bytes were present when recovery started. Losing the
        // payload mid-scan must never grant permission to truncate.
        assert!(matches!(
            read_frame(&mut &prefix[..], 7, &mut frame),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof
        ));
        assert!(matches!(
            only_zeros(&mut &[0; 3][..], 4),
            Err(error) if error.kind() == ErrorKind::UnexpectedEof
        ));
        let mut tail = BufReader::with_capacity(2, &[0, 0, 0, 0, 1][..]);
        assert!(!only_zeros(&mut tail, 5).unwrap());
        let mut tail = BufReader::with_capacity(2, &[0; 5][..]);
        assert!(only_zeros(&mut tail, 5).unwrap());
    }

    #[test]
    fn scan_segment_rejects_oversized_segment_symlink_and_fifo() {
        use std::os::unix::fs::symlink;
        use tatarus_audit_ledger::NodeInstanceId;
        use tatarus_core::{PodUid, SpiffeId};
        use tatarus_crypto::Secret;
        use tatarus_crypto::aead::SealingKey;

        use super::{LENGTH_PREFIX, MAX_SEALED_BYTES, check_plain_at, scan_segment_at};

        let stream = NodeInstanceId::new(
            SpiffeId::parse("spiffe://trust.example/ns/sys/sa/spool").unwrap(),
            Some(PodUid::parse("pod-00000000-0000-4000-8000-000000000001").unwrap()),
        );
        let key = SealingKey::new(&Secret::new(&[0x42; 32])).unwrap();
        let frame_overhead = u64::try_from(LENGTH_PREFIX.saturating_add(MAX_SEALED_BYTES)).unwrap();
        let max_bytes = crate::MAX_SEGMENT_BYTES.saturating_add(frame_overhead);

        let dir = tempfile::tempdir().unwrap();
        let dir_fd = std::fs::File::open(dir.path()).unwrap();
        let oversized = dir.path().join("oversized.spool");
        {
            let file = std::fs::File::create(&oversized).unwrap();
            file.set_len(max_bytes + 1).unwrap();
        }
        std::fs::set_permissions(&oversized, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            scan_segment_at(
                &dir_fd,
                std::ffi::OsStr::new("oversized.spool"),
                &oversized,
                1,
                &stream,
                &key,
                None,
                true,
            ),
            Err(SpoolError::Damaged {
                first_index: 1,
                offset,
            }) if offset == max_bytes
        ));

        let target = private_file(dir.path(), "real.spool");
        let link = dir.path().join("link.spool");
        symlink(&target, &link).unwrap();
        assert!(matches!(
            check_plain_at(&dir_fd, std::ffi::OsStr::new("link.spool"), false),
            Err(SpoolError::NotPlain)
        ));
        assert!(matches!(
            scan_segment_at(
                &dir_fd,
                std::ffi::OsStr::new("link.spool"),
                &link,
                1,
                &stream,
                &key,
                None,
                true,
            ),
            Err(SpoolError::Io { .. })
        ));

        let fifo = dir.path().join("fifo.spool");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
            0,
        )
        .unwrap();
        assert!(matches!(
            check_plain_at(&dir_fd, std::ffi::OsStr::new("fifo.spool"), false),
            Err(SpoolError::NotPlain)
        ));
        assert!(matches!(
            scan_segment_at(
                &dir_fd,
                std::ffi::OsStr::new("fifo.spool"),
                &fifo,
                1,
                &stream,
                &key,
                None,
                true,
            ),
            Err(SpoolError::NotPlain)
        ));
    }

    #[test]
    fn directory_refuses_traversal_writable_and_symlinked_ancestors_and_fences_replacement() {
        let outer = tempfile::tempdir().unwrap();
        let traversal = outer.path().join("sub").join("..").join("spool");
        assert!(matches!(
            super::Directory::open(&traversal, true),
            Err(SpoolError::NotPlain)
        ));

        let writable_parent = outer.path().join("shared");
        std::fs::create_dir(&writable_parent).unwrap();
        std::fs::set_permissions(&writable_parent, std::fs::Permissions::from_mode(0o770)).unwrap();
        assert!(matches!(
            super::Directory::open(&writable_parent.join("spool"), true),
            Err(SpoolError::InsecurePermissions)
        ));

        let symlink_parent = outer.path().join("sym");
        std::os::unix::fs::symlink(&writable_parent, &symlink_parent).unwrap();
        assert!(matches!(
            super::Directory::open(&symlink_parent.join("spool"), true),
            Err(SpoolError::NotPlain)
        ));

        let real = outer.path().join("real-spool");
        std::fs::create_dir(&real).unwrap();
        std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
        let alias = outer.path().join("alias-spool");
        std::os::unix::fs::symlink(&real, &alias).unwrap();
        let trailing = std::path::PathBuf::from(format!("{}/", alias.display()));
        let dotted = alias.join(".");
        assert!(matches!(
            super::Directory::open(&trailing, true),
            Err(SpoolError::NotPlain)
        ));
        assert!(matches!(
            super::Directory::open(&dotted, true),
            Err(SpoolError::NotPlain)
        ));

        std::fs::set_permissions(&writable_parent, std::fs::Permissions::from_mode(0o700)).unwrap();
        let spool_path = writable_parent.join("spool");
        let dir = super::Directory::open(&spool_path, true).unwrap();
        assert!(dir.sync().is_ok());

        // Renaming the directory away and replacing it with another directory fences the held handle.
        let moved = writable_parent.join("moved");
        std::fs::rename(&spool_path, &moved).unwrap();
        std::fs::create_dir(&spool_path).unwrap();
        std::fs::set_permissions(&spool_path, std::fs::Permissions::from_mode(0o700)).unwrap();
        assert!(matches!(dir.sync(), Err(SpoolError::InsecurePermissions)));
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
