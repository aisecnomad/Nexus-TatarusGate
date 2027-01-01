//! Single-instance accounting recovery. A stable lock file fences local writers;
//! a decision never leaves the engine until its accounting snapshot is fsynced.
//! This is not a shared transactional backend and does not enable replicas.
//! Storage calls run synchronously under the engine lock: a stalled filesystem
//! can stop admission. Size the volume for the workload and alert on IO errors.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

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
    /// Files are unsafe, or the directory and its ancestors are not protected.
    #[error(
        "accounting journal requires a private owned directory, protected ancestors and single-link files"
    )]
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
    id: Arc<()>,
    directory: PathBuf,
    directory_file: File,
    lock: File,
    committed: Option<File>,
    digest: Option<Sha256Digest>,
    stamp: Option<u64>,
}

impl LocalAccounting {
    pub(crate) fn open(
        directory: &Path,
        initialize: bool,
        engine: &mut DecisionEngine,
    ) -> Result<Self, AccountingError> {
        let directory = absolute_directory(directory)?;
        let directory_file = open_directory(&directory)?;
        let lock = open_file(&directory_file, LOCK, initialize, false)?;
        check_file(&lock)?;
        lock.try_lock().map_err(|_| AccountingError::InUse)?;
        let mut journal = Self {
            id: Arc::new(()),
            directory,
            directory_file,
            lock,
            committed: None,
            digest: None,
            stamp: None,
        };
        engine.accounting_id = Some(Arc::clone(&journal.id));
        if initialize {
            // Establish the marker before the first snapshot. A crash here
            // requires recovery and cannot silently create fresh allowances.
            journal.lock.sync_all()?;
            journal.directory_file.sync_all()?;
            if file_exists(&journal.directory_file, STATE)?
                || file_exists(&journal.directory_file, TEMP)?
            {
                return Err(AccountingError::InUse);
            }
            journal.persist(engine)?;
        } else {
            let mut file = open_file(&journal.directory_file, STATE, false, true)?;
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
            let stamp = engine.accounting_stamp();
            journal.digest = Some(digest);
            journal.stamp = (stamp != 0).then_some(stamp);
            journal.committed = Some(file);
        }
        journal.check_current()?;
        Ok(journal)
    }

    fn check_directory_and_lock(&self) -> Result<(), AccountingError> {
        let current = open_directory(&self.directory)?;
        check_identity(&current, &self.directory_file)?;
        check_same_file(&self.directory_file, LOCK, &self.lock)?;
        check_file(&self.lock)
    }

    fn check_current(&self) -> Result<(), AccountingError> {
        self.check_directory_and_lock()?;
        if let Some(committed) = &self.committed {
            check_same_file(&self.directory_file, STATE, committed)?;
            check_file(committed)?;
        }
        Ok(())
    }

    pub(crate) fn check_fenced(&self, engine: &DecisionEngine) -> Result<(), AccountingError> {
        // A raw engine swap inside SharedEngine::with must never overwrite or
        // serve under committed counters belonging to another engine instance.
        if !engine
            .accounting_id
            .as_ref()
            .is_some_and(|id| Arc::ptr_eq(id, &self.id))
        {
            return Err(AccountingError::Configuration);
        }
        // A removed or replaced marker fences even the process that still
        // holds the old inode's lock. Recheck the full directory chain too.
        self.check_current()?;
        engine.check_accounting_supported()
    }

    pub(crate) fn persist(&mut self, engine: &DecisionEngine) -> Result<(), AccountingError> {
        self.check_fenced(engine)?;
        let stamp = engine.accounting_stamp();
        if stamp != 0 && self.stamp == Some(stamp) {
            return Ok(());
        }
        let state = engine.accounting_snapshot()?;
        let mut output = BoundedBytes(Vec::new());
        serde_json::to_writer(&mut output, &state).map_err(|_| AccountingError::Size)?;
        let digest = sha256(&output.0);
        if self.digest == Some(digest) {
            self.stamp = (stamp != 0).then_some(stamp);
            return Ok(());
        }
        // The previous process may have died before rename. Its incomplete
        // temporary file grants no authority and the committed file wins.
        if file_exists(&self.directory_file, TEMP)? {
            let old = open_file(&self.directory_file, TEMP, false, true)?;
            check_file(&old)?;
            remove_file(&self.directory_file, TEMP)?;
        }
        let mut next = open_file(&self.directory_file, TEMP, true, false)?;
        check_file(&next)?;
        writeln!(next, "{}", digest.to_hex())?;
        next.write_all(&output.0)?;
        next.sync_all()?;
        self.check_current()?;
        check_same_file(&self.directory_file, TEMP, &next)?;
        replace_file(&self.directory_file, TEMP, STATE)?;
        self.directory_file.sync_all()?;
        self.check_directory_and_lock()?;
        check_same_file(&self.directory_file, STATE, &next)?;
        self.digest = Some(digest);
        self.stamp = (stamp != 0).then_some(stamp);
        self.committed = Some(next);
        Ok(())
    }
}

fn absolute_directory(path: &Path) -> Result<PathBuf, AccountingError> {
    // Resolve relative input once without following symlinks or accepting
    // traversal. Later changes to the process's cwd cannot redirect commits.
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(AccountingError::Permissions);
    }
    let absolute = if path.is_absolute() {
        path.to_owned()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut normalized = PathBuf::new();
    for part in absolute.components() {
        match part {
            Component::RootDir | Component::Normal(_) => normalized.push(part.as_os_str()),
            Component::CurDir => {}
            Component::Prefix(_) | Component::ParentDir => {
                return Err(AccountingError::Permissions);
            }
        }
    }
    Ok(normalized)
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
fn open_file(
    directory: &File,
    name: &str,
    create: bool,
    read_only: bool,
) -> Result<File, AccountingError> {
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
    rustix::fs::openat(directory, name, flags, Mode::from_raw_mode(0o600))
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
    if !path.is_absolute() {
        return Err(AccountingError::Permissions);
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file =
        File::from(rustix::fs::open("/", flags, Mode::empty()).map_err(std::io::Error::from)?);
    let owner = rustix::process::geteuid().as_raw();
    for part in path.components() {
        match part {
            Component::RootDir => {}
            Component::Normal(name) => {
                let meta = file.metadata()?;
                // A root-owned sticky directory (such as /tmp) protects
                // the following root/euid-owned entry against replacement
                // by other accounts. Every child is checked in turn.
                let sticky_root = meta.uid() == 0 && meta.mode() & 0o1000 != 0;
                if (meta.uid() != 0 && meta.uid() != owner)
                    || (meta.mode() & 0o022 != 0 && !sticky_root)
                {
                    return Err(AccountingError::Permissions);
                }
                file = File::from(
                    rustix::fs::openat(&file, name, flags, Mode::empty())
                        .map_err(std::io::Error::from)?,
                );
            }
            Component::Prefix(_) | Component::CurDir | Component::ParentDir => {
                return Err(AccountingError::Permissions);
            }
        }
    }
    let meta = file.metadata()?;
    if meta.mode() & 0o077 != 0 || meta.uid() != owner {
        return Err(AccountingError::Permissions);
    }
    Ok(file)
}

#[cfg(unix)]
fn file_exists(directory: &File, name: &str) -> Result<bool, AccountingError> {
    match rustix::fs::statat(directory, name, rustix::fs::AtFlags::SYMLINK_NOFOLLOW) {
        Ok(_) => Ok(true),
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(AccountingError::Io(error.into())),
    }
}

#[cfg(unix)]
fn remove_file(directory: &File, name: &str) -> Result<(), AccountingError> {
    rustix::fs::unlinkat(directory, name, rustix::fs::AtFlags::empty())
        .map_err(|error| AccountingError::Io(error.into()))
}

#[cfg(unix)]
fn replace_file(directory: &File, from: &str, to: &str) -> Result<(), AccountingError> {
    rustix::fs::renameat(directory, from, directory, to)
        .map_err(|error| AccountingError::Io(error.into()))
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
fn check_identity(current: &File, held: &File) -> Result<(), AccountingError> {
    use std::os::unix::fs::MetadataExt;
    let current = current.metadata()?;
    let held = held.metadata()?;
    if current.dev() != held.dev() || current.ino() != held.ino() {
        return Err(AccountingError::Permissions);
    }
    Ok(())
}

#[cfg(unix)]
fn check_same_file(directory: &File, name: &str, file: &File) -> Result<(), AccountingError> {
    let current = open_file(directory, name, false, true)?;
    check_file(&current)?;
    check_identity(&current, file)
}

#[cfg(not(unix))]
fn open_file(_: &File, _: &str, _: bool, _: bool) -> Result<File, AccountingError> {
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
fn check_identity(_: &File, _: &File) -> Result<(), AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn check_same_file(_: &File, _: &str, _: &File) -> Result<(), AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn file_exists(_: &File, _: &str) -> Result<bool, AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn remove_file(_: &File, _: &str) -> Result<(), AccountingError> {
    Err(AccountingError::Permissions)
}
#[cfg(not(unix))]
fn replace_file(_: &File, _: &str, _: &str) -> Result<(), AccountingError> {
    Err(AccountingError::Permissions)
}
