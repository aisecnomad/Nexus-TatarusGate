//! Protection against rolling back to an older signed document.
//!
//! Every signed document that has a version (a policy bundle, a Registry
//! file, the trust roots) goes through a [`VersionGuard`] before a node acts
//! on it. An old document was once correctly signed, and an attacker who can
//! replay it can undo a revocation or restore a policy that was withdrawn, so
//! a valid signature is not enough: the node must also remember the newest
//! version it has accepted, across restarts.
//!
//! # What the guard promises
//!
//! For each `(kind, scope)` pair:
//!
//! * a version lower than the highest accepted is refused;
//! * the same version is accepted again only with the same content digest,
//!   which is a reload, and refused with a different digest, because two
//!   different documents may never share a version;
//! * a higher version is accepted, and it is on stable storage **before**
//!   [`VersionGuard::accept`] returns, so a restart right after the call
//!   cannot be used to go back.
//!
//! # Where the guarantee ends
//!
//! The state file is protected by the permissions of its directory and by
//! nothing else: it has no signature, because a key that could sign it would
//! have to live where the attacker who can write the file could reach it.
//! Whoever can replace the file can reset the guard. It must live on storage
//! that only the node's own user can write, and which survives a restart.
//! A *missing* file is a node's first start and starts with nothing
//! accepted; an unreadable or corrupt file stops the node from accepting
//! anything and is never read as "nothing accepted".
//!
//! # Who may change the state
//!
//! The guard checks what it relies on instead of assuming it. Before it
//! reads or creates anything, [`VersionGuard::open`] and
//! [`VersionGuard::observe`] require the directory to belong to the account
//! the process runs as and not to be writable by its group or by others.
//! They require the same of the state file, and `open` of the lock file
//! beside it. Otherwise they return [`RollbackError::NotPrivate`] and the
//! node does not start. A link to a directory is followed and the directory
//! it leads to is the one checked.
//! A directory that a group may write is refused even when the group is the
//! process's own, because every member of that group could then replace the
//! file: a volume that a platform makes group-writable has to be given to the
//! node's account and made private before the guard will use it.
//!
//! What the checks do not cover: the directories above the state directory
//! (whoever can rename one of them can put another directory in its place, so
//! they are the operator's to protect), access control lists and other
//! mechanisms that grant write access outside the mode bits, and root, who
//! can change the file whatever its mode. A file is checked once, when it is
//! opened.
//!
//! One guard owns a state file at a time. [`VersionGuard::open`] takes an
//! advisory lock on a second file beside it and refuses to open a file that
//! another guard holds, because two guards over one file could each accept a
//! version the other would have refused.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
#[cfg(unix)]
use std::os::unix::{ffi::OsStrExt, fs::OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::Sha256Digest;

/// The value of the `schema` member of the state file.
const STATE_SCHEMA: &str = "tatarusgate/version-guard/v1";

/// The highest version a guard records: 2^53 - 1, the largest integer that
/// canonical JSON, and every parser that reads numbers as doubles, holds
/// exactly.
pub const MAX_VERSION: u64 = 9_007_199_254_740_991;

/// The most `(kind, scope)` pairs a guard tracks. A node tracks a handful.
pub const MAX_ENTRIES: usize = 4096;

/// The longest `kind` or `scope`.
pub const MAX_NAME_LEN: usize = 128;

/// The most bytes a state file may have. An entry is at most about 400 bytes
/// (two names of [`MAX_NAME_LEN`], a digest and a version), and the file holds
/// [`MAX_ENTRIES`] of them. The reader must accept every file the writer can
/// produce: a guard that wrote a file its own `open` refuses would stop the
/// node at its next restart. A test writes the largest state and reads it
/// back.
const MAX_STATE_BYTES: usize = MAX_ENTRIES * 1024 + 1024;
const LIMITS: Limits = Limits::new(MAX_STATE_BYTES, 4, 100_000);

#[cfg(unix)]
const fn o_nofollow() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0100
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    {
        0o100_000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "m68k",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        ))
    ))]
    {
        0o400_000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0x20000
    }
}

#[cfg(unix)]
const fn o_nonblock() -> i32 {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd"
    ))]
    {
        0x0004
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        0x4000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        0x0080
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "sparc",
            target_arch = "sparc64",
            target_arch = "mips",
            target_arch = "mips64"
        ))
    ))]
    {
        0o4000
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "openbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        0o4000
    }
}

#[cfg(unix)]
fn is_symlink_open_error(error: &io::Error) -> bool {
    let Some(raw) = error.raw_os_error() else {
        return false;
    };
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "openbsd"
    ))]
    {
        raw == 62
    }
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly"))]
    {
        matches!(raw, 31 | 62)
    }
    #[cfg(target_os = "netbsd")]
    {
        matches!(raw, 62 | 79)
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "mips", target_arch = "mips64")
    ))]
    {
        raw == 90
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "sparc", target_arch = "sparc64")
    ))]
    {
        raw == 92
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(
            target_arch = "mips",
            target_arch = "mips64",
            target_arch = "sparc",
            target_arch = "sparc64"
        ))
    ))]
    {
        raw == 40
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "tvos",
        target_os = "watchos",
        target_os = "visionos",
        target_os = "openbsd",
        target_os = "freebsd",
        target_os = "dragonfly",
        target_os = "netbsd",
        target_os = "linux",
        target_os = "android"
    )))]
    {
        raw == 40 || raw == 62
    }
}

fn has_trailing_separator(path: &Path) -> bool {
    #[cfg(unix)]
    {
        path.as_os_str().as_bytes().ends_with(b"/")
    }
    #[cfg(not(unix))]
    {
        false
    }
}

/// The result of a successful [`VersionGuard::accept`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// A version higher than any before it, or the first. It has been
    /// recorded on stable storage.
    Advanced {
        /// The highest version accepted before, if there was one.
        previous: Option<u64>,
    },
    /// The version and the digest of the document already accepted: a reload.
    /// Nothing was written.
    Reload,
}

/// Why a version was refused, or why the guard cannot say.
#[derive(Debug, thiserror::Error)]
pub enum RollbackError {
    /// The version is lower than the highest one accepted.
    #[error("version {presented} is lower than the accepted version {highest}")]
    Rollback {
        /// The version that was presented.
        presented: u64,
        /// The highest version accepted for the pair.
        highest: u64,
    },
    /// A different document carries a version that was already accepted.
    #[error("a different document has already been accepted as version {version}")]
    ConflictingDigest {
        /// The version both documents claim.
        version: u64,
    },
    /// The version is above [`MAX_VERSION`].
    #[error("the version is above {MAX_VERSION}")]
    VersionOutOfRange,
    /// A kind or scope is empty, longer than [`MAX_NAME_LEN`], or has a
    /// character outside letters, digits and `. _ : / -`.
    #[error("a kind or scope is not 1 to {MAX_NAME_LEN} characters of [A-Za-z0-9._:/-]")]
    InvalidName,
    /// The guard already tracks [`MAX_ENTRIES`] pairs.
    #[error("the guard tracks the most pairs it can")]
    TooManyEntries,
    /// The state file is not a state file this guard wrote. The guard does
    /// not guess: it refuses to start, and a person decides.
    #[error("the version state file is corrupt: {reason}")]
    StateCorrupt {
        /// What is wrong, as fixed text.
        reason: &'static str,
    },
    /// The state file or the directory could not be read or written.
    #[error("the version state could not be accessed ({what}): {source}")]
    Io {
        /// Which step failed, as fixed text.
        what: &'static str,
        /// The operating system's error.
        #[source]
        source: io::Error,
    },
    /// The state file, the lock file beside it or the directory they are in
    /// belongs to another account or can be written by its group or by
    /// others. The state file has no signature, so whoever can replace it can
    /// reset the guard and have an old document accepted again. Nothing was
    /// read from it or written to it.
    #[error("the version state cannot be trusted: the {what} {problem}")]
    NotPrivate {
        /// Which one it is: `state directory`, `state file` or `lock file`,
        /// as fixed text.
        what: &'static str,
        /// What is wrong with it, as fixed text.
        problem: &'static str,
    },
    /// Another guard holds the state file.
    #[error("another guard holds the version state file")]
    Locked,
    /// The path has no file name.
    #[error("the state file path has no file name")]
    InvalidPath,
    /// An earlier write failed, so the guard no longer knows what is on
    /// stable storage. It refuses everything until the node restarts and
    /// reads the file again.
    #[error("the guard is unusable after a failed write")]
    Unusable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    version: u64,
    digest: Sha256Digest,
}

type Entries = BTreeMap<(String, String), Entry>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateFile {
    schema: String,
    entries: Vec<StateEntry>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StateEntry {
    kind: String,
    scope: String,
    version: u64,
    digest: Sha256Digest,
}

#[derive(Debug)]
struct Inner {
    entries: Entries,
    failed: bool,
}

/// What [`VersionGuard::accept`] decides about a document, given what has been accepted and
/// before anything is written. The one place the rules are, for the guard that records and the
/// observer that does not.
fn decide(
    entries: &Entries,
    kind: &str,
    scope: &str,
    version: u64,
    content_digest: &Sha256Digest,
) -> Result<Accepted, RollbackError> {
    check_name(kind)?;
    check_name(scope)?;
    if version > MAX_VERSION {
        return Err(RollbackError::VersionOutOfRange);
    }
    match entries.get(&(kind.to_owned(), scope.to_owned())) {
        Some(current) if version < current.version => Err(RollbackError::Rollback {
            presented: version,
            highest: current.version,
        }),
        Some(current) if version == current.version => {
            if current.digest == *content_digest {
                Ok(Accepted::Reload)
            } else {
                Err(RollbackError::ConflictingDigest { version })
            }
        }
        Some(current) => Ok(Accepted::Advanced {
            previous: Some(current.version),
        }),
        None if entries.len() >= MAX_ENTRIES => Err(RollbackError::TooManyEntries),
        None => Ok(Accepted::Advanced { previous: None }),
    }
}

/// What a guard's state file said when it was read, for a check that must not change it.
///
/// See [`VersionGuard::observe`].
#[derive(Debug, Clone)]
pub struct ObservedVersions {
    entries: Entries,
}

impl ObservedVersions {
    /// What [`VersionGuard::accept`] would answer for this document, were the guard to see it
    /// now. Nothing is recorded.
    ///
    /// # Errors
    /// The same [`RollbackError`] that `accept` returns for it, which is every one that depends
    /// on the document and on what was accepted before.
    pub fn would_accept(
        &self,
        kind: &str,
        scope: &str,
        version: u64,
        content_digest: &Sha256Digest,
    ) -> Result<Accepted, RollbackError> {
        decide(&self.entries, kind, scope, version, content_digest)
    }

    /// The highest version accepted for `kind` and `scope`, and the digest it was accepted
    /// with, or `None` when nothing was.
    ///
    /// # Errors
    /// [`RollbackError::InvalidName`].
    pub fn highest(
        &self,
        kind: &str,
        scope: &str,
    ) -> Result<Option<(u64, Sha256Digest)>, RollbackError> {
        check_name(kind)?;
        check_name(scope)?;
        Ok(self
            .entries
            .get(&(kind.to_owned(), scope.to_owned()))
            .map(|entry| (entry.version, entry.digest)))
    }
}

/// A durable record of the highest version accepted for each kind of signed
/// document and scope.
///
/// For each `(kind, scope)` pair, [`accept`](Self::accept) refuses a version
/// lower than the highest accepted; accepts the same version only with the
/// same content digest (a reload) and refuses it with another, because two
/// different documents may never share a version; and records a higher
/// version on stable storage before it returns.
///
/// The state file has no signature and is protected by the permissions of its
/// directory alone: whoever can replace it can reset the guard, so it belongs
/// on storage that only the node's own user can write and that survives a
/// restart, and `open` refuses a directory, a state file or a lock file that
/// another account owns or that group or others can write. A missing file is
/// a first start. An unreadable or corrupt file
/// fails [`open`](Self::open) and is never read as "nothing accepted". One
/// guard owns a state file at a time: `open` refuses a file that another
/// guard holds, because two guards could each accept a version the other
/// would refuse.
#[derive(Debug)]
pub struct VersionGuard {
    path: PathBuf,
    temporary: PathBuf,
    directory: PathBuf,
    #[cfg(unix)]
    dir_fd: Option<File>,
    #[cfg(unix)]
    file_name: OsString,
    #[cfg(unix)]
    temporary_name: OsString,
    inner: Mutex<Inner>,
    // Held for the life of the guard. The lock goes when the file closes.
    _lock: File,
}

fn io_error(what: &'static str) -> impl FnOnce(io::Error) -> RollbackError {
    move |source| RollbackError::Io { what, source }
}

fn valid_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME_LEN
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
}

fn check_name(name: &str) -> Result<(), RollbackError> {
    if valid_name(name) {
        Ok(())
    } else {
        Err(RollbackError::InvalidName)
    }
}

/// The file beside `path` with `suffix` added to its name.
fn sibling(path: &Path, suffix: &str) -> Result<PathBuf, RollbackError> {
    if has_trailing_separator(path) {
        return Err(RollbackError::InvalidPath);
    }
    let mut name: OsString = path
        .file_name()
        .ok_or(RollbackError::InvalidPath)?
        .to_owned();
    name.push(suffix);
    Ok(path.with_file_name(name))
}

fn corrupt(reason: &'static str) -> RollbackError {
    RollbackError::StateCorrupt { reason }
}

/// The directory that holds the state file at `path`: its parent, or the current directory for
/// a bare file name.
fn directory_of(path: &Path) -> PathBuf {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_owned(),
        Some(_) | None => PathBuf::from("."),
    }
}

/// Refuses a file or directory that an account other than this process's could change.
///
/// The state file has no signature (see the module docs), so who may write it, or the directory
/// it is replaced in, is all that stands between a node and a reset that lets an old document
/// be accepted again. Both questions are answered from the metadata that is passed in, which for
/// a file is that of the open handle and not of whatever the path names a moment later.
#[cfg(unix)]
fn check_private(metadata: &fs::Metadata, what: &'static str) -> Result<(), RollbackError> {
    use std::os::unix::fs::MetadataExt;

    if metadata.uid() != rustix::process::geteuid().as_raw() {
        return Err(RollbackError::NotPrivate {
            what,
            problem: "belongs to another account",
        });
    }
    if metadata.mode() & 0o022 != 0 {
        return Err(RollbackError::NotPrivate {
            what,
            problem: "can be written by its group or by others",
        });
    }
    Ok(())
}

/// Without Unix owners and modes there is nothing to read the answer from.
#[cfg(not(unix))]
fn check_private(_metadata: &fs::Metadata, _what: &'static str) -> Result<(), RollbackError> {
    Ok(())
}

/// Checks the directory the state is kept in, before anything in it is read or created. A link
/// is followed: a mounted volume is often one, and it is the directory it leads to that others
/// could write.
fn check_directory(directory: &Path) -> Result<(), RollbackError> {
    let metadata = fs::metadata(directory).map_err(io_error("state directory"))?;
    check_private(&metadata, "state directory")
}

/// Reads the state file. A file that is not there is a first start. Anything
/// else that is not a well-formed state file is an error.
fn load(path: &Path) -> Result<Entries, RollbackError> {
    if has_trailing_separator(path) {
        return Err(RollbackError::InvalidPath);
    }
    // Open atomically with `O_NOFOLLOW | O_NONBLOCK` so symlinks at the final
    // component are refused without TOCTOU and FIFOs never block `open()`.
    let mut open_opts = OpenOptions::new();
    open_opts.read(true);
    #[cfg(unix)]
    open_opts.custom_flags(o_nofollow() | o_nonblock());
    let file = match open_opts.open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Entries::new()),
        #[cfg(unix)]
        Err(error) if is_symlink_open_error(&error) => {
            return Err(corrupt("the path is a symbolic link"));
        }
        Err(error) => return Err(io_error("state file")(error)),
    };
    parse_state_file(file)
}

#[cfg(unix)]
fn single_entry_name(name: &str) -> Result<OsString, RollbackError> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(RollbackError::InvalidPath);
    }
    Ok(OsString::from(name))
}

#[cfg(unix)]
fn sibling_name(name: &OsString, suffix: &str) -> OsString {
    let mut out = name.clone();
    out.push(suffix);
    out
}

#[cfg(unix)]
fn load_at(dir_fd: &File, name: &OsString) -> Result<Entries, RollbackError> {
    let flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::NONBLOCK
        | rustix::fs::OFlags::CLOEXEC;
    let file = match rustix::fs::openat(dir_fd, name.as_os_str(), flags, rustix::fs::Mode::empty())
    {
        Ok(fd) => File::from(fd),
        Err(rustix::io::Errno::NOENT) => return Ok(Entries::new()),
        Err(rustix::io::Errno::LOOP) => return Err(corrupt("the path is a symbolic link")),
        Err(error) => return Err(io_error("state file")(error.into())),
    };
    parse_state_file(file)
}

fn parse_state_file(file: File) -> Result<Entries, RollbackError> {
    let metadata = file.metadata().map_err(io_error("state file"))?;
    // A directory, FIFO, socket, or device at this path is not a valid state file.
    if !metadata.is_file() {
        return Err(corrupt("the path is not a regular file"));
    }
    // Before a byte of it is read: a file that others could have written says nothing about
    // what this node accepted.
    check_private(&metadata, "state file")?;
    let mut bytes = Vec::new();
    let read_limit = u64::try_from(MAX_STATE_BYTES)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    file.take(read_limit)
        .read_to_end(&mut bytes)
        .map_err(io_error("state file"))?;
    if bytes.len() > MAX_STATE_BYTES {
        return Err(corrupt("the file is too large"));
    }

    let state: StateFile =
        parse_as(&bytes, &LIMITS).map_err(|_| corrupt("the file is not a version state"))?;
    if state.schema != STATE_SCHEMA {
        return Err(corrupt("the schema is unknown"));
    }
    if state.entries.len() > MAX_ENTRIES {
        return Err(corrupt("too many entries"));
    }
    let mut entries = Entries::new();
    for entry in state.entries {
        if !valid_name(&entry.kind) || !valid_name(&entry.scope) {
            return Err(corrupt("an entry has an invalid name"));
        }
        if entry.version > MAX_VERSION {
            return Err(corrupt("an entry has an impossible version"));
        }
        let previous = entries.insert(
            (entry.kind, entry.scope),
            Entry {
                version: entry.version,
                digest: entry.digest,
            },
        );
        if previous.is_some() {
            return Err(corrupt("an entry appears twice"));
        }
    }
    Ok(entries)
}

impl VersionGuard {
    /// Opens the guard over the state file at `path`.
    ///
    /// The directory must exist. A missing state file is a first start. A
    /// stray temporary file left by a crash is ignored: it is only ever the
    /// half-written next state, and the file at `path` is the last one that
    /// was fully written.
    ///
    /// # Errors
    /// Returns [`RollbackError`] when the file exists and cannot be read or
    /// is not a well-formed state file, when another guard holds it, and
    /// ([`RollbackError::NotPrivate`]) when the directory, the state file or
    /// the lock file belongs to another account or can be written by its
    /// group or by others. The node must not accept anything until this
    /// succeeds.
    pub fn open(path: &Path) -> Result<Self, RollbackError> {
        let lock_path = sibling(path, ".lock")?;
        let temporary = sibling(path, ".tmp")?;
        let directory = directory_of(path);
        // Before anything is created in it or read from it.
        check_directory(&directory)?;

        let mut lock_opts = OpenOptions::new();
        lock_opts.create(true).truncate(false).write(true);
        #[cfg(unix)]
        lock_opts
            .mode(0o600)
            .custom_flags(o_nofollow() | o_nonblock());
        let lock = lock_opts.open(&lock_path).map_err(|error| {
            #[cfg(unix)]
            if is_symlink_open_error(&error) {
                return corrupt("the lock path is a symbolic link");
            }
            io_error("lock file")(error)
        })?;
        let lock_meta = lock.metadata().map_err(io_error("lock file"))?;
        if !lock_meta.is_file() {
            return Err(corrupt("the lock path is not a regular file"));
        }
        // A lock that others can write is one they can hold, and the node then never starts.
        check_private(&lock_meta, "lock file")?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(RollbackError::Locked),
            Err(TryLockError::Error(error)) => return Err(io_error("lock file")(error)),
        }

        let entries = load(path)?;
        #[cfg(unix)]
        let file_name = path
            .file_name()
            .ok_or(RollbackError::InvalidPath)?
            .to_owned();
        #[cfg(unix)]
        let temporary_name = sibling_name(&file_name, ".tmp");
        Ok(Self {
            path: path.to_owned(),
            temporary,
            directory,
            #[cfg(unix)]
            dir_fd: None,
            #[cfg(unix)]
            file_name,
            #[cfg(unix)]
            temporary_name,
            inner: Mutex::new(Inner {
                entries,
                failed: false,
            }),
            _lock: lock,
        })
    }

    /// Opens a guard anchored to an already-verified directory descriptor so
    /// lock, read, temporary-file creation, rename, and directory sync never
    /// re-resolve a pathname.
    ///
    /// # Errors
    /// Returns [`RollbackError`] if `file_name` is not a single path segment,
    /// the directory or files fail private ownership/permission checks, another
    /// guard holds the lock, or the state file is malformed.
    #[cfg(unix)]
    pub fn open_in_dir(dir_fd: File, file_name: &str) -> Result<Self, RollbackError> {
        let name = single_entry_name(file_name)?;
        let lock_name = sibling_name(&name, ".lock");
        let temporary_name = sibling_name(&name, ".tmp");
        let dir_meta = dir_fd.metadata().map_err(io_error("state directory"))?;
        if !dir_meta.is_dir() {
            return Err(corrupt("the state directory descriptor is not a directory"));
        }
        check_private(&dir_meta, "state directory")?;

        let lock = match rustix::fs::openat(
            &dir_fd,
            lock_name.as_os_str(),
            rustix::fs::OFlags::CREATE
                | rustix::fs::OFlags::WRONLY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::NONBLOCK
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::from_raw_mode(0o600),
        ) {
            Ok(fd) => File::from(fd),
            Err(rustix::io::Errno::LOOP) => {
                return Err(corrupt("the lock path is a symbolic link"));
            }
            Err(error) => return Err(io_error("lock file")(error.into())),
        };
        let lock_meta = lock.metadata().map_err(io_error("lock file"))?;
        if !lock_meta.is_file() {
            return Err(corrupt("the lock path is not a regular file"));
        }
        check_private(&lock_meta, "lock file")?;
        match lock.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(RollbackError::Locked),
            Err(TryLockError::Error(error)) => return Err(io_error("lock file")(error)),
        }

        let entries = load_at(&dir_fd, &name)?;
        Ok(Self {
            path: PathBuf::from(&name),
            temporary: PathBuf::from(&temporary_name),
            directory: PathBuf::new(),
            dir_fd: Some(dir_fd),
            file_name: name,
            temporary_name,
            inner: Mutex::new(Inner {
                entries,
                failed: false,
            }),
            _lock: lock,
        })
    }

    /// Reads the state file at `path` as it is, for a check that must not change it.
    ///
    /// It takes no lock and creates and writes nothing, so it can run beside the process that
    /// holds the guard. That process replaces the file whole (see [`VersionGuard::accept`]), so a
    /// reader sees all of the old state or all of the new. The file is read as strictly as
    /// [`VersionGuard::open`] reads it. What it returns can be out of date by the time it is
    /// used: it is for a pre-flight, and the decision is still `accept`'s.
    ///
    /// # Errors
    /// [`RollbackError`] when the file exists and cannot be read or is not a well-formed state
    /// file, and [`RollbackError::NotPrivate`] when the directory or the file belongs to another
    /// account or can be written by its group or by others. A file that is not there is a first
    /// start.
    pub fn observe(path: &Path) -> Result<ObservedVersions, RollbackError> {
        // The same checks on the path as `open` makes, so a path `open` would refuse is refused.
        sibling(path, ".lock")?;
        check_directory(&directory_of(path))?;
        Ok(ObservedVersions {
            entries: load(path)?,
        })
    }

    /// Checks whether a document of `kind` and `scope` with this `version`
    /// and `content_digest` would be accepted, without mutating or persisting
    /// the guard state.
    ///
    /// Use this when additional trust inputs (for example working certificates
    /// or adapter bindings) must verify before advancing the persisted floor;
    /// call [`Self::accept`] once every check passes.
    ///
    /// # Errors
    /// Returns [`RollbackError::Rollback`] for a lower version,
    /// [`RollbackError::ConflictingDigest`] for the same version with another
    /// digest, or [`RollbackError::Unusable`] if the guard has failed.
    pub fn check(
        &self,
        kind: &str,
        scope: &str,
        version: u64,
        content_digest: &Sha256Digest,
    ) -> Result<Accepted, RollbackError> {
        let inner = self.inner.lock().map_err(|_| RollbackError::Unusable)?;
        if inner.failed {
            return Err(RollbackError::Unusable);
        }
        decide(&inner.entries, kind, scope, version, content_digest)
    }

    /// Decides whether a document of `kind` and `scope` with this `version`
    /// and `content_digest` may be acted on, and records the decision.
    ///
    /// `kind` is the sort of document (`policy-bundle`, `registry`,
    /// `trust-roots`) and `scope` is what it applies to (a tenant, the
    /// platform). `content_digest` identifies the exact bytes, for example
    /// [`VerifiedStatement::payload_digest`](crate::VerifiedStatement::payload_digest).
    /// Call it after the signatures have been verified, and act on the
    /// document only when it returns `Ok`.
    ///
    /// # Errors
    /// Returns [`RollbackError::Rollback`] for a lower version and
    /// [`RollbackError::ConflictingDigest`] for the same version with another
    /// digest. When the new version cannot be written to stable storage the
    /// call fails with [`RollbackError::Io`], and the guard refuses
    /// everything afterwards: a version that is not durable must not be acted
    /// on.
    pub fn accept(
        &self,
        kind: &str,
        scope: &str,
        version: u64,
        content_digest: &Sha256Digest,
    ) -> Result<Accepted, RollbackError> {
        let mut inner = self.inner.lock().map_err(|_| RollbackError::Unusable)?;
        if inner.failed {
            return Err(RollbackError::Unusable);
        }

        let decision = decide(&inner.entries, kind, scope, version, content_digest)?;
        if decision == Accepted::Reload {
            return Ok(decision);
        }

        let key = (kind.to_owned(), scope.to_owned());
        // The new state goes to disk first. The in-memory state follows only
        // when the write is durable, so the guard never says "accepted" about
        // a version a restart would forget.
        let mut next = inner.entries.clone();
        next.insert(
            key,
            Entry {
                version,
                digest: *content_digest,
            },
        );
        if let Err(error) = self.persist(&next) {
            inner.failed = true;
            return Err(error);
        }
        inner.entries = next;
        Ok(decision)
    }

    /// The highest version accepted for `kind` and `scope` and the digest it
    /// was accepted with, or `None` when nothing was accepted.
    ///
    /// # Errors
    /// Returns [`RollbackError`] for an invalid name or an unusable guard.
    pub fn highest(
        &self,
        kind: &str,
        scope: &str,
    ) -> Result<Option<(u64, Sha256Digest)>, RollbackError> {
        check_name(kind)?;
        check_name(scope)?;
        let inner = self.inner.lock().map_err(|_| RollbackError::Unusable)?;
        if inner.failed {
            return Err(RollbackError::Unusable);
        }
        Ok(inner
            .entries
            .get(&(kind.to_owned(), scope.to_owned()))
            .map(|entry| (entry.version, entry.digest)))
    }

    /// Reads the highest committed version and digest for `kind` and `scope`
    /// directly from the atomically renamed state file at `path` without
    /// creating or locking `.lock`.
    ///
    /// # Errors
    /// Returns [`RollbackError`] if `kind` or `scope` is invalid, the directory
    /// or state file fails private ownership/permission checks, or the state
    /// file is malformed.
    pub fn read_highest(
        path: &Path,
        kind: &str,
        scope: &str,
    ) -> Result<Option<(u64, Sha256Digest)>, RollbackError> {
        check_name(kind)?;
        check_name(scope)?;
        let _ = sibling(path, ".lock")?;
        check_directory(&directory_of(path))?;
        let entries = load(path)?;
        Ok(entries
            .get(&(kind.to_owned(), scope.to_owned()))
            .map(|entry| (entry.version, entry.digest)))
    }

    /// Reads the highest committed version and digest for `kind` and `scope`
    /// directly relative to an already-verified directory descriptor without
    /// re-resolving any pathname.
    ///
    /// # Errors
    /// Returns [`RollbackError`] if `file_name`, `kind`, or `scope` is invalid,
    /// the directory or state file fails private ownership/permission checks,
    /// or the state file is malformed.
    #[cfg(unix)]
    pub fn read_highest_in_dir(
        dir_fd: &File,
        file_name: &str,
        kind: &str,
        scope: &str,
    ) -> Result<Option<(u64, Sha256Digest)>, RollbackError> {
        check_name(kind)?;
        check_name(scope)?;
        let name = single_entry_name(file_name)?;
        let dir_meta = dir_fd.metadata().map_err(io_error("state directory"))?;
        if !dir_meta.is_dir() {
            return Err(corrupt("the state directory descriptor is not a directory"));
        }
        check_private(&dir_meta, "state directory")?;
        let entries = load_at(dir_fd, &name)?;
        Ok(entries
            .get(&(kind.to_owned(), scope.to_owned()))
            .map(|entry| (entry.version, entry.digest)))
    }

    /// Writes `entries` as the new state: a temporary file, flushed to disk,
    /// renamed over the state file, and the directory flushed.
    ///
    /// A crash before the rename leaves the old file and a stray temporary
    /// file. A crash after the rename leaves the new file. There is no moment
    /// at which the file at `path` is partly written.
    fn persist(&self, entries: &Entries) -> Result<(), RollbackError> {
        let state = StateFile {
            schema: STATE_SCHEMA.to_owned(),
            entries: entries
                .iter()
                .map(|((kind, scope), entry)| StateEntry {
                    kind: kind.clone(),
                    scope: scope.clone(),
                    version: entry.version,
                    digest: entry.digest,
                })
                .collect(),
        };
        let bytes = canonical_bytes_of(&state)
            .map_err(|_| corrupt("the new state cannot be written as canonical JSON"))?;

        #[cfg(unix)]
        if let Some(dir_fd) = &self.dir_fd {
            match rustix::fs::unlinkat(
                dir_fd,
                self.temporary_name.as_os_str(),
                rustix::fs::AtFlags::empty(),
            ) {
                Ok(()) | Err(rustix::io::Errno::NOENT) => {}
                Err(error) => return Err(io_error("temporary file")(error.into())),
            }
            let mut file = File::from(
                rustix::fs::openat(
                    dir_fd,
                    self.temporary_name.as_os_str(),
                    rustix::fs::OFlags::WRONLY
                        | rustix::fs::OFlags::CREATE
                        | rustix::fs::OFlags::EXCL
                        | rustix::fs::OFlags::NOFOLLOW
                        | rustix::fs::OFlags::CLOEXEC,
                    rustix::fs::Mode::from_raw_mode(0o600),
                )
                .map_err(|error| io_error("temporary file")(error.into()))?,
            );
            file.write_all(&bytes).map_err(io_error("temporary file"))?;
            file.sync_all().map_err(io_error("temporary file"))?;
            drop(file);

            rustix::fs::renameat(
                dir_fd,
                self.temporary_name.as_os_str(),
                dir_fd,
                self.file_name.as_os_str(),
            )
            .map_err(|error| io_error("rename")(error.into()))?;
            return dir_fd.sync_all().map_err(io_error("directory"));
        }

        // A leftover from an earlier crash is removed, and the new file is
        // created exclusively, so a link planted at this name is not
        // followed.
        match fs::remove_file(&self.temporary) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(io_error("temporary file")(error)),
        }
        let mut tmp_opts = OpenOptions::new();
        tmp_opts.write(true).create_new(true);
        #[cfg(unix)]
        tmp_opts.mode(0o600).custom_flags(o_nofollow());
        let mut file = tmp_opts
            .open(&self.temporary)
            .map_err(io_error("temporary file"))?;
        file.write_all(&bytes).map_err(io_error("temporary file"))?;
        file.sync_all().map_err(io_error("temporary file"))?;
        drop(file);

        fs::rename(&self.temporary, &self.path).map_err(io_error("rename"))?;
        File::open(&self.directory)
            .and_then(|directory| directory.sync_all())
            .map_err(io_error("directory"))
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::os::unix::fs::{PermissionsExt, symlink};

    use proptest::prelude::*;
    use tatarus_crypto::sha256;
    use tempfile::TempDir;

    use super::*;

    fn digest(text: &str) -> Sha256Digest {
        sha256(text.as_bytes())
    }

    fn state_path(dir: &TempDir) -> PathBuf {
        dir.path().join("versions.json")
    }

    fn open(dir: &TempDir) -> VersionGuard {
        VersionGuard::open(&state_path(dir)).unwrap()
    }

    fn set_mode(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    /// What a refusal because someone else could change the state names, or `None` for any
    /// other outcome.
    fn not_private<T>(result: Result<T, RollbackError>) -> Option<&'static str> {
        if let Err(RollbackError::NotPrivate { what, .. }) = result {
            Some(what)
        } else {
            None
        }
    }

    #[test]
    fn the_first_version_is_accepted() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        assert_eq!(guard.highest("policy-bundle", "platform").unwrap(), None);
        assert_eq!(
            guard
                .accept("policy-bundle", "platform", 5, &digest("a"))
                .unwrap(),
            Accepted::Advanced { previous: None }
        );
        assert_eq!(
            guard.highest("policy-bundle", "platform").unwrap(),
            Some((5, digest("a")))
        );
    }

    fn directory_listing(dir: &TempDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn observing_takes_no_lock_writes_nothing_and_judges_as_accept_does() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("policy-bundle", "platform", 3, &digest("a"))
            .unwrap();
        let before = fs::read(state_path(&dir)).unwrap();
        let listing = directory_listing(&dir);

        // The guard is held, and an observer reads beside it.
        let observed = VersionGuard::observe(&state_path(&dir)).unwrap();
        assert_eq!(
            observed.highest("policy-bundle", "platform").unwrap(),
            Some((3, digest("a")))
        );
        // The same answers `accept` gives, with nothing recorded.
        assert!(matches!(
            observed.would_accept("policy-bundle", "platform", 2, &digest("a")),
            Err(RollbackError::Rollback {
                presented: 2,
                highest: 3
            })
        ));
        assert!(matches!(
            observed.would_accept("policy-bundle", "platform", 3, &digest("b")),
            Err(RollbackError::ConflictingDigest { version: 3 })
        ));
        assert_eq!(
            observed
                .would_accept("policy-bundle", "platform", 3, &digest("a"))
                .unwrap(),
            Accepted::Reload
        );
        assert_eq!(
            observed
                .would_accept("policy-bundle", "platform", 4, &digest("c"))
                .unwrap(),
            Accepted::Advanced { previous: Some(3) }
        );
        assert_eq!(
            guard.highest("policy-bundle", "platform").unwrap(),
            Some((3, digest("a"))),
            "a pre-flight advanced the guard"
        );
        assert_eq!(fs::read(state_path(&dir)).unwrap(), before);
        assert_eq!(directory_listing(&dir), listing);
    }

    #[test]
    fn observing_a_first_start_creates_nothing() {
        let dir = TempDir::new().unwrap();
        let observed = VersionGuard::observe(&state_path(&dir)).unwrap();
        assert_eq!(observed.highest("policy-bundle", "platform").unwrap(), None);
        assert_eq!(
            observed
                .would_accept("policy-bundle", "platform", 1, &digest("a"))
                .unwrap(),
            Accepted::Advanced { previous: None }
        );
        assert!(directory_listing(&dir).is_empty());
    }

    #[test]
    fn observing_reads_as_strictly_as_opening() {
        let dir = TempDir::new().unwrap();
        write_state(&dir, b"{\"not\": \"a state\"}");
        assert!(matches!(
            VersionGuard::observe(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
        // A link planted at the path is not followed.
        let target = dir.path().join("elsewhere.json");
        fs::write(&target, b"{}").unwrap();
        fs::remove_file(state_path(&dir)).unwrap();
        symlink(&target, state_path(&dir)).unwrap();
        assert!(matches!(
            VersionGuard::observe(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
    }

    #[test]
    fn a_lower_version_is_refused() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("policy-bundle", "platform", 5, &digest("a"))
            .unwrap();
        for lower in [4, 1, 0] {
            let error = guard
                .accept("policy-bundle", "platform", lower, &digest("a"))
                .unwrap_err();
            assert!(
                matches!(
                    error,
                    RollbackError::Rollback { presented, highest: 5 } if presented == lower
                ),
                "{error:?}"
            );
            // Not even the digest of the version that was accepted helps.
            assert!(
                guard
                    .accept("policy-bundle", "platform", lower, &digest("b"))
                    .is_err()
            );
        }
        assert_eq!(
            guard.highest("policy-bundle", "platform").unwrap(),
            Some((5, digest("a")))
        );
    }

    #[test]
    fn the_same_version_with_the_same_digest_is_a_reload() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("registry", "tenant-a", 3, &digest("a"))
            .unwrap();
        for _ in 0..3 {
            assert_eq!(
                guard
                    .accept("registry", "tenant-a", 3, &digest("a"))
                    .unwrap(),
                Accepted::Reload
            );
        }
    }

    #[test]
    fn the_same_version_with_another_digest_is_refused() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("registry", "tenant-a", 3, &digest("a"))
            .unwrap();
        let error = guard
            .accept("registry", "tenant-a", 3, &digest("b"))
            .unwrap_err();
        assert!(matches!(
            error,
            RollbackError::ConflictingDigest { version: 3 }
        ));
        // The first document is still the one on record.
        assert_eq!(
            guard.highest("registry", "tenant-a").unwrap(),
            Some((3, digest("a")))
        );
        assert_eq!(
            guard
                .accept("registry", "tenant-a", 3, &digest("a"))
                .unwrap(),
            Accepted::Reload
        );
    }

    #[test]
    fn a_higher_version_is_accepted_and_reports_the_one_it_replaced() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("registry", "tenant-a", 3, &digest("a"))
            .unwrap();
        assert_eq!(
            guard
                .accept("registry", "tenant-a", 4, &digest("b"))
                .unwrap(),
            Accepted::Advanced { previous: Some(3) }
        );
        assert_eq!(
            guard
                .accept("registry", "tenant-a", 1000, &digest("c"))
                .unwrap(),
            Accepted::Advanced { previous: Some(4) }
        );
        // The older digest is no longer a reload, it is a rollback.
        assert!(matches!(
            guard.accept("registry", "tenant-a", 3, &digest("a")),
            Err(RollbackError::Rollback { .. })
        ));
    }

    #[test]
    fn kinds_and_scopes_are_independent() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("policy-bundle", "tenant-a", 9, &digest("a"))
            .unwrap();
        // Another scope, and another kind, start from nothing.
        assert!(
            guard
                .accept("policy-bundle", "tenant-b", 1, &digest("b"))
                .is_ok()
        );
        assert!(
            guard
                .accept("registry", "tenant-a", 1, &digest("c"))
                .is_ok()
        );
        assert!(matches!(
            guard.accept("policy-bundle", "tenant-a", 8, &digest("a")),
            Err(RollbackError::Rollback { .. })
        ));
    }

    #[test]
    fn a_higher_version_is_still_enforced_after_the_file_is_opened_again() {
        let dir = TempDir::new().unwrap();
        {
            let guard = open(&dir);
            guard
                .accept("trust-roots", "platform", 2, &digest("a"))
                .unwrap();
            guard
                .accept("trust-roots", "platform", 6, &digest("b"))
                .unwrap();
            guard
                .accept("registry", "tenant-a", 1, &digest("c"))
                .unwrap();
        }
        let guard = open(&dir);
        assert_eq!(
            guard.highest("trust-roots", "platform").unwrap(),
            Some((6, digest("b")))
        );
        assert!(matches!(
            guard.accept("trust-roots", "platform", 5, &digest("b")),
            Err(RollbackError::Rollback {
                presented: 5,
                highest: 6
            })
        ));
        assert!(matches!(
            guard.accept("trust-roots", "platform", 6, &digest("other")),
            Err(RollbackError::ConflictingDigest { version: 6 })
        ));
        assert_eq!(
            guard
                .accept("trust-roots", "platform", 6, &digest("b"))
                .unwrap(),
            Accepted::Reload
        );
        assert_eq!(
            guard
                .accept("trust-roots", "platform", 7, &digest("d"))
                .unwrap(),
            Accepted::Advanced { previous: Some(6) }
        );
        assert!(matches!(
            guard.accept("registry", "tenant-a", 0, &digest("c")),
            Err(RollbackError::Rollback { .. })
        ));
    }

    #[test]
    fn the_new_version_is_on_disk_before_accept_returns() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("policy-bundle", "platform", 4, &digest("a"))
            .unwrap();
        // Read by a second, independent reader while the first guard is
        // still alive and has not been dropped or flushed.
        let on_disk = load(&state_path(&dir)).unwrap();
        let entry = on_disk
            .get(&("policy-bundle".to_owned(), "platform".to_owned()))
            .unwrap();
        assert_eq!(entry.version, 4);
        assert_eq!(entry.digest, digest("a"));
        // No temporary file is left behind.
        assert!(!dir.path().join("versions.json.tmp").exists());
    }

    #[test]
    fn a_reload_writes_nothing() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard
            .accept("registry", "tenant-a", 3, &digest("a"))
            .unwrap();
        let before = fs::read(state_path(&dir)).unwrap();
        fs::remove_file(state_path(&dir)).unwrap();
        assert_eq!(
            guard
                .accept("registry", "tenant-a", 3, &digest("a"))
                .unwrap(),
            Accepted::Reload
        );
        assert!(
            !state_path(&dir).exists(),
            "a reload must not rewrite the file"
        );
        assert!(!before.is_empty());
    }

    // -- A broken state file stops the guard ----------------------------

    fn write_state(dir: &TempDir, text: &[u8]) {
        fs::write(state_path(dir), text).unwrap();
        // Whatever the process's umask made of it: a file that others can write is refused
        // before it is read, and these tests are about what is in it.
        set_mode(&state_path(dir), 0o600);
    }

    #[test]
    fn a_corrupt_state_file_is_an_error_and_never_a_reset() {
        let good_entry = format!(
            r#"{{"digest":"{}","kind":"registry","scope":"tenant-a","version":9}}"#,
            digest("a")
        );
        let duplicated = format!(
            r#"{{"entries":[{good_entry},{good_entry}],"schema":"tatarusgate/version-guard/v1"}}"#
        );
        let bad_digest = r#"{"entries":[{"digest":"XYZ","kind":"registry","scope":"a","version":1}],"schema":"tatarusgate/version-guard/v1"}"#;
        let bad_name = format!(
            r#"{{"entries":[{{"digest":"{}","kind":"has space","scope":"a","version":1}}],"schema":"tatarusgate/version-guard/v1"}}"#,
            digest("a")
        );
        let too_big = format!(
            r#"{{"entries":[{{"digest":"{}","kind":"registry","scope":"a","version":9007199254740993}}],"schema":"tatarusgate/version-guard/v1"}}"#,
            digest("a")
        );
        let cases: Vec<(&str, Vec<u8>)> = vec![
            ("empty file", Vec::new()),
            ("garbage", b"\x00\xff not json".to_vec()),
            ("truncated", br#"{"entries":[{"digest":"#.to_vec()),
            ("not an object", b"[]".to_vec()),
            (
                "wrong schema",
                br#"{"entries":[],"schema":"other/v1"}"#.to_vec(),
            ),
            ("no schema", br#"{"entries":[]}"#.to_vec()),
            (
                "unknown member",
                br#"{"entries":[],"extra":1,"schema":"tatarusgate/version-guard/v1"}"#.to_vec(),
            ),
            ("duplicate entry", duplicated.into_bytes()),
            ("bad digest", bad_digest.as_bytes().to_vec()),
            ("bad name", bad_name.into_bytes()),
            ("version beyond 2^53", too_big.into_bytes()),
            ("too large", vec![b' '; MAX_STATE_BYTES + 1]),
        ];
        for (label, bytes) in cases {
            let dir = TempDir::new().unwrap();
            write_state(&dir, &bytes);
            let error = VersionGuard::open(&state_path(&dir)).unwrap_err();
            assert!(
                matches!(error, RollbackError::StateCorrupt { .. }),
                "{label}: {error:?}"
            );
            // It stays an error, and the file is left for a person to look at.
            assert!(VersionGuard::open(&state_path(&dir)).is_err(), "{label}");
            assert_eq!(fs::read(state_path(&dir)).unwrap(), bytes, "{label}");
        }
    }

    #[test]
    fn a_state_file_that_is_a_directory_or_a_link_is_refused() {
        let dir = TempDir::new().unwrap();
        fs::create_dir(state_path(&dir)).unwrap();
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));

        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real.json");
        {
            let guard = VersionGuard::open(&real).unwrap();
            guard.accept("registry", "a", 1, &digest("a")).unwrap();
        }
        symlink(&real, state_path(&dir)).unwrap();
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
    }

    #[test]
    fn a_state_file_that_cannot_be_inspected_is_an_error_and_not_a_first_start() {
        let dir = TempDir::new().unwrap();
        let file = dir.path().join("a-file");
        fs::write(&file, b"x").unwrap();
        // The path runs through a regular file, so the file system answers
        // with something other than "not found".
        let error = load(&file.join("versions.json")).unwrap_err();
        assert!(matches!(error, RollbackError::Io { .. }), "{error:?}");
        // And a path that is simply not there is a first start.
        assert!(load(&dir.path().join("none.json")).unwrap().is_empty());
    }

    #[test]
    fn a_missing_directory_is_an_error() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("no-such-directory").join("versions.json");
        assert!(matches!(
            VersionGuard::open(&path),
            Err(RollbackError::Io { .. })
        ));
        assert!(matches!(
            VersionGuard::open(Path::new("/")),
            Err(RollbackError::InvalidPath)
        ));
    }

    // -- Crashes and failed writes --------------------------------------

    #[test]
    fn a_stray_temporary_file_from_a_crash_leaves_the_old_state() {
        let dir = TempDir::new().unwrap();
        {
            let guard = open(&dir);
            guard
                .accept("policy-bundle", "platform", 5, &digest("a"))
                .unwrap();
        }
        // A crash after the temporary file was written and before it was
        // renamed leaves a file like this one. This one even holds a valid,
        // higher state, and that must not be believed: only the file at the
        // real path is a state that was completely written.
        let newer = format!(
            r#"{{"entries":[{{"digest":"{}","kind":"policy-bundle","scope":"platform","version":99}}],"schema":"tatarusgate/version-guard/v1"}}"#,
            digest("b")
        );
        fs::write(dir.path().join("versions.json.tmp"), newer).unwrap();

        let guard = open(&dir);
        assert_eq!(
            guard.highest("policy-bundle", "platform").unwrap(),
            Some((5, digest("a")))
        );
        // The version the crashed write was going to record is not on record,
        // so it is accepted now, as a fresh higher version.
        assert_eq!(
            guard
                .accept("policy-bundle", "platform", 6, &digest("c"))
                .unwrap(),
            Accepted::Advanced { previous: Some(5) }
        );
        assert!(!dir.path().join("versions.json.tmp").exists());
        drop(guard);
        let guard = open(&dir);
        assert_eq!(
            guard.highest("policy-bundle", "platform").unwrap(),
            Some((6, digest("c")))
        );
    }

    #[test]
    fn a_half_written_temporary_file_does_not_stop_the_guard() {
        let dir = TempDir::new().unwrap();
        fs::write(
            dir.path().join("versions.json.tmp"),
            b"{\"entries\":[{\"dig",
        )
        .unwrap();
        let guard = open(&dir);
        assert!(guard.accept("registry", "a", 1, &digest("a")).is_ok());
        drop(guard);
        assert!(open(&dir).highest("registry", "a").unwrap().is_some());
    }

    #[test]
    fn a_temporary_file_that_is_a_link_is_not_followed() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target.txt");
        fs::write(&target, b"precious").unwrap();
        symlink(&target, dir.path().join("versions.json.tmp")).unwrap();
        let guard = open(&dir);
        guard.accept("registry", "a", 1, &digest("a")).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"precious");
    }

    #[test]
    fn a_write_that_fails_is_never_reported_as_accepted() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard.accept("registry", "a", 1, &digest("a")).unwrap();
        // A directory where the temporary file must go makes the write fail.
        let blocker = dir.path().join("versions.json.tmp");
        fs::create_dir(&blocker).unwrap();
        fs::write(blocker.join("occupied"), b"x").unwrap();

        assert!(matches!(
            guard.accept("registry", "a", 2, &digest("b")),
            Err(RollbackError::Io { .. })
        ));
        // The guard no longer knows what is on disk, so it says nothing more.
        assert!(matches!(
            guard.accept("registry", "a", 2, &digest("b")),
            Err(RollbackError::Unusable)
        ));
        assert!(matches!(
            guard.accept("registry", "a", 1, &digest("a")),
            Err(RollbackError::Unusable)
        ));
        assert!(matches!(
            guard.highest("registry", "a"),
            Err(RollbackError::Unusable)
        ));
        drop(guard);

        // After a restart the file says what was durable: version 1.
        fs::remove_dir_all(&blocker).unwrap();
        let guard = open(&dir);
        assert_eq!(
            guard.highest("registry", "a").unwrap(),
            Some((1, digest("a")))
        );
    }

    #[test]
    fn only_one_guard_holds_a_state_file() {
        let dir = TempDir::new().unwrap();
        let first = open(&dir);
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::Locked)
        ));
        // Another file in the same directory is another guard.
        assert!(VersionGuard::open(&dir.path().join("other.json")).is_ok());
        drop(first);
        assert!(VersionGuard::open(&state_path(&dir)).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_guard_keeps_the_same_state_and_lock_after_directory_rename() {
        let parent = TempDir::new().unwrap();
        let original = parent.path().join("state");
        let moved = parent.path().join("moved");
        fs::create_dir(&original).unwrap();
        set_mode(&original, 0o700);
        let directory = File::open(&original).unwrap();
        let name = "versions.json";
        let guard = VersionGuard::open_in_dir(directory.try_clone().unwrap(), name).unwrap();
        guard.accept("registry", "a", 1, &digest("a")).unwrap();
        fs::rename(&original, &moved).unwrap();
        fs::create_dir(&original).unwrap();

        guard.accept("registry", "a", 2, &digest("b")).unwrap();
        assert!(matches!(
            VersionGuard::open(&moved.join(name)),
            Err(RollbackError::Locked)
        ));
        let expected = Some((2, digest("b")));
        assert_eq!(
            VersionGuard::read_highest_in_dir(&directory, name, "registry", "a").unwrap(),
            expected
        );
        assert_eq!(fs::read_dir(&original).unwrap().count(), 0);
        drop(guard);
        let reopened = VersionGuard::open_in_dir(directory, name).unwrap();
        assert_eq!(reopened.highest("registry", "a").unwrap(), expected);
    }

    #[cfg(unix)]
    #[test]
    fn descriptor_guards_require_a_single_entry_name_before_access() {
        let dir = TempDir::new().unwrap();
        let directory = File::open(dir.path()).unwrap();
        for name in ["", ".", "..", "sub/state", "state/", "/state", "a\0b"] {
            assert!(matches!(
                VersionGuard::open_in_dir(directory.try_clone().unwrap(), name),
                Err(RollbackError::InvalidPath)
            ));
            assert!(matches!(
                VersionGuard::read_highest_in_dir(&directory, name, "registry", "a"),
                Err(RollbackError::InvalidPath)
            ));
        }
        assert!(directory_listing(&dir).is_empty());
    }

    #[test]
    fn the_state_file_is_private_to_its_owner() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        guard.accept("registry", "a", 1, &digest("a")).unwrap();
        let mode = fs::metadata(state_path(&dir)).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "mode {mode:o}");
    }

    // -- Who may change the state ---------------------------------------

    #[test]
    fn a_directory_that_group_or_others_can_write_is_refused_before_anything_is_made() {
        for bad in [0o770, 0o707, 0o777, 0o720, 0o702, 0o722, 0o1777] {
            let dir = TempDir::new().unwrap();
            set_mode(dir.path(), bad);
            assert_eq!(
                not_private(VersionGuard::open(&state_path(&dir))),
                Some("state directory"),
                "{bad:o}"
            );
            // The pre-flight reads the same state under the same rule.
            assert_eq!(
                not_private(VersionGuard::observe(&state_path(&dir))),
                Some("state directory"),
                "{bad:o}"
            );
            // Not even a lock file is made in a directory that others can write to.
            assert!(directory_listing(&dir).is_empty(), "{bad:o}");
        }
        // That others can read or search it does not let them change anything.
        for ok in [0o700, 0o750, 0o755, 0o711] {
            let dir = TempDir::new().unwrap();
            set_mode(dir.path(), ok);
            let guard = open(&dir);
            guard.accept("registry", "a", 1, &digest("a")).unwrap();
            drop(guard);
            assert!(VersionGuard::observe(&state_path(&dir)).is_ok(), "{ok:o}");
        }
    }

    #[test]
    fn a_link_to_a_directory_is_followed_and_the_directory_it_leads_to_is_checked() {
        // A mounted volume is often a link. It has no mode of its own to speak of; the directory
        // that is written is the one that matters.
        let dir = TempDir::new().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        set_mode(&real, 0o700);
        let link = dir.path().join("link");
        symlink(&real, &link).unwrap();
        let through_link = link.join("versions.json");
        {
            let guard = VersionGuard::open(&through_link).unwrap();
            guard.accept("registry", "a", 1, &digest("a")).unwrap();
        }
        assert!(VersionGuard::observe(&through_link).is_ok());

        set_mode(&real, 0o770);
        assert_eq!(
            not_private(VersionGuard::open(&through_link)),
            Some("state directory")
        );
        assert_eq!(
            not_private(VersionGuard::observe(&through_link)),
            Some("state directory")
        );
    }

    #[test]
    fn a_state_file_or_lock_file_that_group_or_others_can_write_is_refused() {
        // (the suffix of the file, what it is called in the refusal, whether `observe` reads it,
        // the modes it may have)
        let cases: [(&str, &str, bool, &[u32]); 2] = [
            ("", "state file", true, &[0o600, 0o644, 0o640, 0o400, 0o444]),
            (".lock", "lock file", false, &[0o600, 0o644, 0o640]),
        ];
        for (suffix, what, observed, readable) in cases {
            for bad in [0o620, 0o602, 0o660, 0o606, 0o666, 0o622] {
                let dir = TempDir::new().unwrap();
                {
                    let guard = open(&dir);
                    guard.accept("registry", "a", 1, &digest("a")).unwrap();
                }
                let file = dir.path().join(format!("versions.json{suffix}"));
                set_mode(&file, bad);
                assert_eq!(
                    not_private(VersionGuard::open(&state_path(&dir))),
                    Some(what),
                    "{what} {bad:o}"
                );
                if observed {
                    assert_eq!(
                        not_private(VersionGuard::observe(&state_path(&dir))),
                        Some(what),
                        "{what} {bad:o}"
                    );
                }
            }
            // Whoever may read it, it is theirs to read and nothing more.
            for ok in readable {
                let dir = TempDir::new().unwrap();
                {
                    let guard = open(&dir);
                    guard.accept("registry", "a", 1, &digest("a")).unwrap();
                }
                set_mode(&dir.path().join(format!("versions.json{suffix}")), *ok);
                let guard = open(&dir);
                assert_eq!(
                    guard.highest("registry", "a").unwrap(),
                    Some((1, digest("a"))),
                    "{what} {ok:o}"
                );
            }
        }
    }

    #[test]
    fn a_state_that_belongs_to_another_account_is_refused() {
        for (what, name) in [
            ("state directory", None),
            ("state file", Some("versions.json")),
            ("lock file", Some("versions.json.lock")),
        ] {
            let dir = TempDir::new().unwrap();
            {
                let guard = open(&dir);
                guard.accept("registry", "a", 1, &digest("a")).unwrap();
            }
            let target = name.map_or_else(|| dir.path().to_owned(), |name| dir.path().join(name));
            // Giving a file away takes the privilege to: where the tests do not run as root
            // there is nothing of another account to try.
            if std::os::unix::fs::chown(&target, Some(12_345), None).is_err() {
                eprintln!("skipped: giving a file to another account needs root");
                return;
            }
            assert_eq!(
                not_private(VersionGuard::open(&state_path(&dir))),
                Some(what),
                "{what}"
            );
            if what != "lock file" {
                assert_eq!(
                    not_private(VersionGuard::observe(&state_path(&dir))),
                    Some(what),
                    "{what}"
                );
            }
        }
    }

    // -- Inputs ---------------------------------------------------------

    #[test]
    fn names_and_versions_are_checked() {
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        let long = "a".repeat(MAX_NAME_LEN + 1);
        let longest = "a".repeat(MAX_NAME_LEN);
        for bad in [
            "",
            "has space",
            "new\nline",
            "caf\u{e9}",
            long.as_str(),
            "a\\b",
            "a\"b",
        ] {
            assert!(
                matches!(
                    guard.accept(bad, "scope", 1, &digest("a")),
                    Err(RollbackError::InvalidName)
                ),
                "{bad:?}"
            );
            assert!(matches!(
                guard.accept("kind", bad, 1, &digest("a")),
                Err(RollbackError::InvalidName)
            ));
            assert!(matches!(
                guard.highest(bad, "scope"),
                Err(RollbackError::InvalidName)
            ));
        }
        for good in [
            "policy-bundle",
            "tenant-a/route.1",
            "a:b_c",
            longest.as_str(),
        ] {
            assert!(
                guard.accept(good, good, 1, &digest("a")).is_ok(),
                "{good:?}"
            );
        }
        assert!(guard.accept("v", "max", MAX_VERSION, &digest("a")).is_ok());
        assert!(matches!(
            guard.accept("v", "over", MAX_VERSION + 1, &digest("a")),
            Err(RollbackError::VersionOutOfRange)
        ));
        assert!(matches!(
            guard.accept("v", "over", u64::MAX, &digest("a")),
            Err(RollbackError::VersionOutOfRange)
        ));
        // The highest version that can be written is read back after a restart.
        drop(guard);
        assert_eq!(
            open(&dir).highest("v", "max").unwrap(),
            Some((MAX_VERSION, digest("a")))
        );
    }

    #[test]
    fn the_guard_tracks_a_bounded_number_of_pairs() {
        let dir = TempDir::new().unwrap();
        // Build the state of a full guard without MAX_ENTRIES fsyncs.
        let entries: Vec<String> = (0..MAX_ENTRIES)
            .map(|i| {
                format!(
                    r#"{{"digest":"{}","kind":"k","scope":"s{i}","version":1}}"#,
                    digest("a")
                )
            })
            .collect();
        write_state(
            &dir,
            format!(
                r#"{{"entries":[{}],"schema":"tatarusgate/version-guard/v1"}}"#,
                entries.join(",")
            )
            .as_bytes(),
        );
        let guard = open(&dir);
        assert!(matches!(
            guard.accept("k", "one-more", 1, &digest("a")),
            Err(RollbackError::TooManyEntries)
        ));
        // Existing pairs still advance.
        assert!(guard.accept("k", "s0", 2, &digest("b")).is_ok());
    }

    #[test]
    fn a_state_file_the_guard_wrote_can_always_be_read_back() {
        // The writer and the reader must agree on the largest state. A guard
        // that could write a file its own `open` refuses would stop the node
        // at the next restart, and a node that cannot start has no guard.
        let dir = TempDir::new().unwrap();
        let guard = open(&dir);
        let mut entries = Entries::new();
        for index in 0..MAX_ENTRIES {
            entries.insert(
                (format!("{index:0>MAX_NAME_LEN$}"), "s".repeat(MAX_NAME_LEN)),
                Entry {
                    version: MAX_VERSION,
                    digest: digest("a"),
                },
            );
        }
        assert_eq!(entries.len(), MAX_ENTRIES);
        guard.persist(&entries).unwrap();
        drop(guard);
        let reopened = VersionGuard::open(&state_path(&dir)).unwrap();
        assert_eq!(
            reopened
                .highest(&format!("{:0>MAX_NAME_LEN$}", 7), &"s".repeat(MAX_NAME_LEN))
                .unwrap(),
            Some((MAX_VERSION, digest("a")))
        );
    }

    #[test]
    fn the_largest_version_a_double_cannot_hold_is_refused_in_the_state_file() {
        // 2^53 parses (it is exactly representable), but it is not a version
        // this guard could have written.
        let text = format!(
            r#"{{"entries":[{{"digest":"{}","kind":"registry","scope":"a","version":9007199254740992}}],"schema":"tatarusgate/version-guard/v1"}}"#,
            digest("a")
        );
        let dir = TempDir::new().unwrap();
        write_state(&dir, text.as_bytes());
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
    }

    #[test]
    fn a_guard_is_usable_from_several_threads() {
        let dir = TempDir::new().unwrap();
        let guard = std::sync::Arc::new(open(&dir));
        let mut handles = Vec::new();
        for _ in 0..4 {
            let guard = std::sync::Arc::clone(&guard);
            handles.push(std::thread::spawn(move || {
                (1u64..=5)
                    .filter(|version| {
                        guard
                            .accept("registry", "a", *version, &digest(&format!("{version}")))
                            .is_ok()
                    })
                    .count()
            }));
        }
        let accepted: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();
        // Whatever the interleaving, every version was recorded at most once
        // as an advance, and the highest ended up on record.
        assert!(accepted >= 5);
        assert_eq!(
            guard.highest("registry", "a").unwrap().map(|h| h.0),
            Some(5)
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(24))]

        /// The guard agrees with a plain model of the rule, including across
        /// restarts: every outcome, and every highest version afterwards.
        #[test]
        fn the_guard_follows_the_rule_across_restarts(
            steps in prop::collection::vec((0usize..2, 0u64..6, 0usize..3, any::<bool>()), 1..14)
        ) {
            let dir = TempDir::new().unwrap();
            let mut guard = open(&dir);
            let mut model: HashMap<usize, (u64, usize)> = HashMap::new();
            for (scope, version, content, restart) in steps {
                if restart {
                    drop(guard);
                    guard = open(&dir);
                }
                let scope_name = format!("scope-{scope}");
                let content_digest = digest(&format!("content-{content}"));
                let result = guard.accept("registry", &scope_name, version, &content_digest);
                match model.get(&scope).copied() {
                    Some((highest, _)) if version < highest => {
                        let rolled_back = matches!(result, Err(RollbackError::Rollback { .. }));
                        prop_assert!(rolled_back);
                    }
                    Some((highest, held)) if version == highest => {
                        if held == content {
                            prop_assert!(matches!(result, Ok(Accepted::Reload)));
                        } else {
                            let conflicted =
                                matches!(result, Err(RollbackError::ConflictingDigest { .. }));
                            prop_assert!(conflicted);
                        }
                    }
                    _ => {
                        let advanced = matches!(result, Ok(Accepted::Advanced { .. }));
                        prop_assert!(advanced);
                        model.insert(scope, (version, content));
                    }
                }
                let on_record = guard.highest("registry", &scope_name).unwrap();
                prop_assert_eq!(
                    on_record.map(|(v, _)| v),
                    model.get(&scope).map(|(v, _)| *v)
                );
            }
        }
    }

    #[test]
    fn lock_file_and_dangling_symlinks_are_rejected_without_following() {
        // 1. Symlink at `.lock` pointing to an existing file must not follow or lock it.
        let dir = TempDir::new().unwrap();
        let victim = dir.path().join("victim.txt");
        fs::write(&victim, b"untouched").unwrap();
        symlink(&victim, dir.path().join("versions.json.lock")).unwrap();
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
        assert_eq!(fs::read(&victim).unwrap(), b"untouched");

        // 2. Dangling symlink at `.lock` must not create the symlink target.
        let dir = TempDir::new().unwrap();
        let dangling_target = dir.path().join("never-created.txt");
        symlink(&dangling_target, dir.path().join("versions.json.lock")).unwrap();
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));
        assert!(!dangling_target.exists());

        // 3. Dangling symlink at state file path is refused cleanly.
        let dir = TempDir::new().unwrap();
        symlink(dir.path().join("missing.json"), state_path(&dir)).unwrap();
        assert!(matches!(
            VersionGuard::open(&state_path(&dir)),
            Err(RollbackError::StateCorrupt { .. })
        ));

        // 4. Trailing separator on a symlinked filename cannot bypass O_NOFOLLOW.
        let dir = TempDir::new().unwrap();
        let subdir = dir.path().join("sub");
        fs::create_dir(&subdir).unwrap();
        symlink(&subdir, state_path(&dir)).unwrap();
        let trailing = PathBuf::from(format!("{}/", state_path(&dir).display()));
        assert!(matches!(
            VersionGuard::open(&trailing),
            Err(RollbackError::InvalidPath)
        ));
    }
}
