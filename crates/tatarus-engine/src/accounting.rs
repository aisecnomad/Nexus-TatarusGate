//! Single-instance accounting recovery. A stable lock file fences local writers;
//! a decision never leaves the engine until its accounting snapshot is fsynced.
//! This is not a shared transactional backend and does not enable replicas.
//! Storage calls run synchronously under the engine lock: a stalled filesystem
//! can stop admission. Size the volume for the workload and alert on IO errors.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use tatarus_core::Sha256Digest;
use tatarus_crypto::sha256;

use crate::DecisionEngine;
use crate::engine::AccountingSnapshot;

/// A local accounting journal could not be safely initialized, recovered or written.
#[derive(Debug, thiserror::Error)]
pub enum AccountingError {
    /// Filesystem access or durability failed.
    #[error("accounting journal IO failed: {0}")]
    Io(#[from] std::io::Error),
    /// The persisted state is malformed, corrupt, missing or internally inconsistent.
    #[error("accounting journal is invalid; recovery required")]
    Invalid,
    /// The current limits differ from the persisted limits, or use an unsupported tracker.
    #[error("accounting journal configuration differs from the current engine")]
    Configuration,
    /// The journal's bounded size has been reached.
    #[error("accounting journal exceeds its 64 MiB bound")]
    Size,
    /// Files or the directory are not private, regular, single-link, owned files.
    #[error("accounting journal requires a private owned directory and single-link files")]
    Permissions,
    /// Initialization was repeated or another writer holds the journal.
    #[error("accounting journal is already initialized or in use")]
    InUse,
}

const MAX_BYTES: usize = 64 * 1024 * 1024;
const STATE: &str = "accounting.json";
const LOCK: &str = "accounting.lock";
const TEMP: &str = "accounting.next";

pub(crate) fn unique_map<K: Ord, V>(rows: Vec<(K, V)>) -> Result<BTreeMap<K, V>, AccountingError> {
    let expected = rows.len();
    let map: BTreeMap<K, V> = rows.into_iter().collect();
    if map.len() != expected {
        return Err(AccountingError::Invalid);
    }
    Ok(map)
}

/// The lock is deliberately distinct from the file replaced at commit.
pub(crate) struct LocalAccounting {
    directory: PathBuf,
    directory_file: File,
    lock: File,
    committed: Option<File>,
    digest: Option<Sha256Digest>,
}

impl LocalAccounting {
    pub(crate) fn open(
        directory: &Path,
        initialize: bool,
        engine: &mut DecisionEngine,
    ) -> Result<Self, AccountingError> {
        let directory_file = open_directory(directory)?;
        let lock = open_file(&directory.join(LOCK), initialize, false)?;
        check_file(&lock)?;
        lock.try_lock().map_err(|_| AccountingError::InUse)?;
        let mut journal = Self {
            directory: directory.to_owned(),
            directory_file,
            lock,
            committed: None,
            digest: None,
        };
        if initialize {
            // Establish the marker before the first snapshot. A crash here
            // requires recovery and cannot silently create fresh allowances.
            journal.lock.sync_all()?;
            journal.directory_file.sync_all()?;
            if directory.join(STATE).try_exists()? || directory.join(TEMP).try_exists()? {
                return Err(AccountingError::InUse);
            }
            journal.persist(engine)?;
        } else {
            let mut file = open_file(&directory.join(STATE), false, true)?;
            check_file(&file)?;
            let limit = u64::try_from(MAX_BYTES).map_err(|_| AccountingError::Size)?;
            if file.metadata()?.len() > limit {
                return Err(AccountingError::Size);
            }
            let mut bytes = Vec::new();
            Read::by_ref(&mut file)
                .take(limit.saturating_add(1))
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_BYTES {
                return Err(AccountingError::Size);
            }
            let (line, payload) = bytes.split_at_checked(65).ok_or(AccountingError::Invalid)?;
            let digest_text = std::str::from_utf8(line).map_err(|_| AccountingError::Invalid)?;
            let digest = Sha256Digest::from_hex(
                digest_text
                    .strip_suffix('\n')
                    .ok_or(AccountingError::Invalid)?,
            )
            .map_err(|_| AccountingError::Invalid)?;
            if sha256(payload) != digest {
                return Err(AccountingError::Invalid);
            }
            let state: AccountingSnapshot =
                serde_json::from_slice(payload).map_err(|_| AccountingError::Invalid)?;
            engine.restore_accounting(state)?;
            journal.digest = Some(digest);
            journal.committed = Some(file);
        }
        Ok(journal)
    }

    pub(crate) fn persist(&mut self, engine: &DecisionEngine) -> Result<(), AccountingError> {
        // A removed or replaced marker fences even the process that still
        // holds the old inode's lock. The private directory is trusted.
        check_same_file(&self.directory.join(LOCK), &self.lock)?;
        check_same_file(&self.directory, &self.directory_file)?;
        check_file(&self.lock)?;
        if let Some(committed) = &self.committed {
            check_same_file(&self.directory.join(STATE), committed)?;
            check_file(committed)?;
        }
        let state = engine.accounting_snapshot()?;
        let mut output = BoundedBytes(Vec::new());
        serde_json::to_writer(&mut output, &state).map_err(|_| AccountingError::Size)?;
        let digest = sha256(&output.0);
        if self.digest == Some(digest) {
            return Ok(());
        }
        let path = self.directory.join(TEMP);
        // The previous process may have died before rename. Its incomplete
        // temporary file grants no authority and the committed file wins.
        if path.try_exists()? {
            let old = open_file(&path, false, true)?;
            check_file(&old)?;
            std::fs::remove_file(&path)?;
        }
        let mut next = open_file(&path, true, false)?;
        check_file(&next)?;
        writeln!(next, "{}", digest.to_hex())?;
        next.write_all(&output.0)?;
        next.sync_all()?;
        std::fs::rename(path, self.directory.join(STATE))?;
        self.directory_file.sync_all()?;
        self.digest = Some(digest);
        self.committed = Some(next);
        Ok(())
    }
}

struct BoundedBytes(Vec<u8>);

impl Write for BoundedBytes {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self.0.len().saturating_add(bytes.len()).saturating_add(65) > MAX_BYTES {
            return Err(std::io::Error::other("accounting snapshot size bound"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
fn open_file(path: &Path, create: bool, read_only: bool) -> Result<File, AccountingError> {
    use rustix::fs::{Mode, OFlags};
    let mut flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    flags |= if read_only {
        OFlags::RDONLY
    } else {
        OFlags::RDWR
    };
    if create {
        flags |= OFlags::CREATE | OFlags::EXCL;
    }
    rustix::fs::open(path, flags, Mode::from_raw_mode(0o600))
        .map(File::from)
        .map_err(|error| {
            if create && error == rustix::io::Errno::EXIST {
                AccountingError::InUse
            } else {
                AccountingError::Io(error.into())
            }
        })
}

#[cfg(unix)]
fn open_directory(path: &Path) -> Result<File, AccountingError> {
    use rustix::fs::{Mode, OFlags};
    use std::os::unix::fs::MetadataExt;
    let file = File::from(
        rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    let meta = file.metadata()?;
    if meta.mode() & 0o077 != 0 || meta.uid() != rustix::process::geteuid().as_raw() {
        return Err(AccountingError::Permissions);
    }
    Ok(file)
}

#[cfg(unix)]
fn check_file(file: &File) -> Result<(), AccountingError> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
        || meta.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(AccountingError::Permissions);
    }
    Ok(())
}

#[cfg(unix)]
fn check_same_file(path: &Path, file: &File) -> Result<(), AccountingError> {
    use std::os::unix::fs::MetadataExt;
    let current = std::fs::symlink_metadata(path)?;
    let held = file.metadata()?;
    if current.dev() != held.dev()
        || current.ino() != held.ino()
        || current.file_type().is_symlink()
        || current.mode() & 0o077 != 0
        || current.uid() != rustix::process::geteuid().as_raw()
    {
        return Err(AccountingError::Permissions);
    }
    Ok(())
}

#[cfg(not(unix))]
fn open_file(_: &Path, _: bool, _: bool) -> Result<File, AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn open_directory(_: &Path) -> Result<File, AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn check_file(_: &File) -> Result<(), AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn check_same_file(_: &Path, _: &File) -> Result<(), AccountingError> {
    Err(AccountingError::Permissions)
}
