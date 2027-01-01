//! Durable monotonic Receipt WAL cursor store for [`crate::feed::IntentPump`] (`TD3`).
//!
//! Tracks the highest Receipt WAL position per replica that is guaranteed safe to
//! skip on restart: strictly before the earliest live (unexpired, unresolved)
//! dispatch intent observed on that replica. Persisted as canonical JSON in an
//! owner-private (`0600`) file via atomic temp-write + `fdatasync` + rename +
//! parent directory `fsync`.

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::{Component, Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, bail, ensure};
use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use rustix::io::Errno;
use rustix::process::geteuid;
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::SpiffeId;

/// Current on-disk schema version for persisted intent cursors.
const CURSOR_SCHEMA_VERSION: u32 = 1;
/// Hard ceiling on cursor document size (supports hundreds of replicas).
const MAX_CURSOR_FILE_BYTES: usize = 64 * 1024;
/// Hard ceiling on distinct replica entries tracked in one cursor file.
const MAX_TRACKED_REPLICAS: usize = 256;
const CURSOR_LIMITS: Limits = Limits::new(MAX_CURSOR_FILE_BYTES, 4, 1024);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct CursorDocument {
    version: u32,
    cursors: BTreeMap<String, u64>,
}

/// Durable, strictly monotonic per-replica WAL cursor checkpoint file.
pub struct IntentCursorStore {
    path: PathBuf,
    dir_path: PathBuf,
    file_name: String,
    dir_fd: File,
    dir_dev: u64,
    dir_ino: u64,
    cursors: Mutex<BTreeMap<String, u64>>,
}

impl std::fmt::Debug for IntentCursorStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let count = self
            .cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len();
        f.debug_struct("IntentCursorStore")
            .field("path", &self.path)
            .field("replicas", &count)
            .finish()
    }
}

impl IntentCursorStore {
    /// Opens an existing cursor file or prepares a new one at `path`.
    ///
    /// Fails closed if any ancestor directory is a symlink, untrusted, or
    /// non-sticky group/world-writable; if the parent directory is not a real
    /// directory owned by the effective user and protected against group/other
    /// writes; or if an existing cursor file is a symlink, hard-linked,
    /// readable/writable by group or others, oversized, or malformed.
    ///
    /// All file reads, temp-file creation, atomic replacement and directory
    /// `fsync` run through the pinned parent directory descriptor.
    ///
    /// # Errors
    /// Returns an error on insecure permissions, symlinked paths or ancestors,
    /// I/O failure, or corrupt/unsupported cursor documents.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let raw_path = path.into();
        ensure!(
            path_spelling_is_plain(&raw_path)
                && !raw_path
                    .components()
                    .any(|part| matches!(part, Component::CurDir | Component::ParentDir)),
            "intent cursor path must be plain without trailing slashes or dot segments"
        );
        let file_name = raw_path
            .file_name()
            .and_then(|name| name.to_str())
            .context("intent cursor path must have a valid UTF-8 file name")?
            .to_owned();
        ensure!(
            !file_name.is_empty()
                && file_name != "."
                && file_name != ".."
                && !file_name.contains('/'),
            "intent cursor path must name a regular file"
        );

        let absolute = resolve_absolute(&raw_path)?;
        let dir_path = absolute
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .context("intent cursor path must have a parent directory")?
            .to_path_buf();

        let (dir_fd, dir_dev, dir_ino) = open_fenced_parent_dir(&dir_path)?;
        let cursors = load_existing(&dir_fd, &file_name)?;

        Ok(Self {
            path: absolute,
            dir_path,
            file_name,
            dir_fd,
            dir_dev,
            dir_ino,
            cursors: Mutex::new(cursors),
        })
    }

    /// Last durable safe WAL position for `replica`, or `0` if none recorded.
    #[must_use]
    pub fn cursor_for(&self, replica: &SpiffeId) -> u64 {
        self.cursors
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(replica.as_str())
            .copied()
            .unwrap_or(0)
    }

    /// Advances the persisted cursor for `replica` to `position` if strictly
    /// greater than the stored value.
    ///
    /// Never regresses a stored cursor. Re-verifies ancestor and pinned parent
    /// directory invariants, then persists atomically through the pinned parent
    /// descriptor (`openat` with `O_CREAT | O_EXCL | O_NOFOLLOW` mode `0600` ->
    /// `write_all` -> `sync_data` -> `renameat` -> parent descriptor `sync_all`)
    /// before updating in-memory state.
    ///
    /// # Errors
    /// Returns an error if the replica cap is exceeded, directory fencing
    /// fails, or durable persistence fails.
    pub fn advance(&self, replica: &SpiffeId, position: u64) -> Result<u64> {
        let mut guard = self.cursors.lock().unwrap_or_else(PoisonError::into_inner);
        let current = guard.get(replica.as_str()).copied().unwrap_or(0);
        if position <= current {
            return Ok(current);
        }
        ensure!(
            guard.contains_key(replica.as_str()) || guard.len() < MAX_TRACKED_REPLICAS,
            "intent cursor store reached its maximum tracked replica count"
        );
        let mut next = guard.clone();
        next.insert(replica.as_str().to_owned(), position);
        self.check_fenced()?;
        persist_atomic(&self.dir_fd, &self.file_name, &next)?;
        *guard = next;
        Ok(position)
    }

    fn check_fenced(&self) -> Result<()> {
        let euid = geteuid().as_raw();
        let fd_meta = self
            .dir_fd
            .metadata()
            .context("stat pinned intent cursor parent directory")?;
        ensure!(
            fd_meta.is_dir() && fd_meta.uid() == euid && fd_meta.mode() & 0o022 == 0,
            "intent cursor parent directory must be owned by the current account and not writable by group or others"
        );
        let (_, path_dev, path_ino) = open_fenced_parent_dir(&self.dir_path)?;
        ensure!(
            path_dev == self.dir_dev && path_ino == self.dir_ino,
            "intent cursor parent directory was replaced"
        );
        Ok(())
    }
}

/// `Path` drops a trailing slash and a trailing `.` from its components, but
/// `lstat` and `open` follow a symlink when the spelling ends in `/` or `/.`.
/// Refuse those spellings so every component is inspected as itself.
fn path_spelling_is_plain(path: &Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || bytes.ends_with(b"/") {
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

fn resolve_absolute(path: &Path) -> Result<PathBuf> {
    if path.is_absolute() {
        Ok(path.to_path_buf())
    } else {
        Ok(std::env::current_dir()
            .context("resolve current directory for intent cursor path")?
            .join(path))
    }
}

fn ensure_trusted_ancestor(meta: &fs::Metadata, euid: u32) -> Result<()> {
    ensure!(
        meta.is_dir(),
        "intent cursor ancestor directory must be a real directory, not a symlink"
    );
    let trusted_owner = meta.uid() == 0 || meta.uid() == euid;
    let sticky_trusted = trusted_owner && (meta.mode() & 0o1000 != 0);
    ensure!(
        trusted_owner && (meta.mode() & 0o022 == 0 || sticky_trusted),
        "intent cursor ancestor directory must be owned by root or the current account and protected from untrusted writes"
    );
    Ok(())
}

/// Walks every directory component from `/` using `openat(..., O_DIRECTORY |
/// O_NOFOLLOW | O_CLOEXEC)` and validates each opened descriptor before
/// descending, eliminating path-swap TOCTOU races across ancestor directories.
fn open_fenced_parent_dir(dir_path: &Path) -> Result<(File, u64, u64)> {
    ensure!(
        dir_path.is_absolute(),
        "intent cursor parent directory must be absolute"
    );
    let euid = geteuid().as_raw();
    let mut current = File::from(
        open(
            "/",
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)
        .context("open root directory for intent cursor fencing")?,
    );
    let root_meta = current
        .metadata()
        .context("stat root directory for intent cursor fencing")?;
    ensure_trusted_ancestor(&root_meta, euid)?;

    let components: Vec<&std::ffi::OsStr> = dir_path
        .components()
        .filter_map(|part| match part {
            Component::Normal(name) => Some(name),
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => None,
        })
        .collect();
    let Some((parent_segment, ancestor_segments)) = components.split_last() else {
        bail!("intent cursor cannot be stored directly in the root directory");
    };

    for segment in ancestor_segments {
        let next = File::from(
            openat(
                &current,
                *segment,
                OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                Mode::empty(),
            )
            .map_err(std::io::Error::from)
            .context("traverse intent cursor ancestor directory component")?,
        );
        let meta = next
            .metadata()
            .context("stat intent cursor ancestor directory component")?;
        ensure_trusted_ancestor(&meta, euid)?;
        current = next;
    }

    let parent = File::from(
        openat(
            &current,
            *parent_segment,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(std::io::Error::from)
        .context("open intent cursor parent directory")?,
    );
    let meta = parent
        .metadata()
        .context("stat intent cursor parent directory")?;
    ensure!(
        meta.is_dir() && meta.uid() == euid && meta.mode() & 0o022 == 0,
        "intent cursor parent directory must be owned by the current account and not writable by group or others"
    );
    Ok((parent, meta.dev(), meta.ino()))
}

fn load_existing(dir_fd: &File, file_name: &str) -> Result<BTreeMap<String, u64>> {
    let file = match openat(
        dir_fd,
        file_name,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(BTreeMap::new()),
        Err(Errno::LOOP) => {
            bail!("intent cursor path must be a regular file, not a symlink");
        }
        Err(error) => {
            return Err(std::io::Error::from(error)).context("open intent cursor file");
        }
    };
    let meta = file.metadata().context("stat intent cursor file")?;
    let euid = geteuid().as_raw();
    ensure!(
        meta.is_file(),
        "intent cursor path must be a regular file, not a symlink or special file"
    );
    ensure!(
        meta.uid() == euid && meta.mode() & 0o077 == 0,
        "intent cursor file must be owned by the current account and private (0600)"
    );
    ensure!(
        meta.nlink() == 1,
        "intent cursor file must not be hard-linked"
    );
    let cap = u64::try_from(MAX_CURSOR_FILE_BYTES).unwrap_or(65_536);
    ensure!(meta.len() <= cap, "intent cursor file exceeds maximum size");
    let mut bytes = Vec::new();
    file.take(cap.saturating_add(1))
        .read_to_end(&mut bytes)
        .context("read intent cursor file")?;
    ensure!(
        bytes.len() <= MAX_CURSOR_FILE_BYTES,
        "intent cursor file exceeds maximum size"
    );
    let doc: CursorDocument =
        parse_as(&bytes, &CURSOR_LIMITS).context("decode intent cursor document")?;
    ensure!(
        doc.version == CURSOR_SCHEMA_VERSION,
        "unsupported intent cursor schema version"
    );
    ensure!(
        doc.cursors.len() <= MAX_TRACKED_REPLICAS,
        "intent cursor file names too many replicas"
    );
    for replica in doc.cursors.keys() {
        SpiffeId::parse(replica).context("intent cursor key is not a valid SPIFFE ID")?;
    }
    Ok(doc.cursors)
}

fn persist_atomic(dir_fd: &File, file_name: &str, cursors: &BTreeMap<String, u64>) -> Result<()> {
    let doc = CursorDocument {
        version: CURSOR_SCHEMA_VERSION,
        cursors: cursors.clone(),
    };
    let encoded = canonical_bytes_of(&doc).context("encode canonical intent cursor document")?;
    ensure!(
        encoded.len() <= MAX_CURSOR_FILE_BYTES,
        "encoded intent cursor document exceeds maximum size"
    );

    let temp_name = format!(".{file_name}.tmp.{}", std::process::id());

    // Clean any leftover temp file from an earlier crash of the same PID.
    if let Err(error) = unlinkat(dir_fd, &temp_name, AtFlags::empty())
        && error != Errno::NOENT
    {
        return Err(std::io::Error::from(error)).context("remove stale intent cursor temp file");
    }

    // `O_CREAT | O_EXCL | O_NOFOLLOW` through the pinned directory descriptor
    // atomically refuses symlinks and pre-existing entries.
    let mut temp_file = File::from(
        openat(
            dir_fd,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        )
        .map_err(std::io::Error::from)
        .context("create intent cursor temp file")?,
    );

    if let Err(error) = temp_file
        .write_all(&encoded)
        .and_then(|()| temp_file.sync_data())
    {
        drop(temp_file);
        if let Err(cleanup) = unlinkat(dir_fd, &temp_name, AtFlags::empty()) {
            tracing::debug!(error = %cleanup, "failed to clean up intent cursor temp file");
        }
        return Err(error).context("write and sync intent cursor temp file");
    }
    drop(temp_file);

    if let Err(error) = renameat(dir_fd, &temp_name, dir_fd, file_name) {
        if let Err(cleanup) = unlinkat(dir_fd, &temp_name, AtFlags::empty()) {
            tracing::debug!(error = %cleanup, "failed to clean up intent cursor temp file");
        }
        return Err(std::io::Error::from(error)).context("atomically replace intent cursor file");
    }
    dir_fd
        .sync_all()
        .context("sync intent cursor parent directory")?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::os::unix::fs::{PermissionsExt, symlink};

    use tempfile::TempDir;

    use super::*;

    fn private_dir() -> TempDir {
        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    #[test]
    fn cursor_persists_monotonically_across_reopen() {
        let dir = private_dir();
        let path = dir.path().join("intent-cursors.json");
        let r1 = SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/wal-1").unwrap();
        let r2 = SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/wal-2").unwrap();

        let store = IntentCursorStore::open(&path).unwrap();
        assert_eq!(store.cursor_for(&r1), 0);
        assert_eq!(store.advance(&r1, 42).unwrap(), 42);
        // Regressing update is ignored and never moves cursor backward.
        assert_eq!(store.advance(&r1, 17).unwrap(), 42);
        assert_eq!(store.advance(&r2, 99).unwrap(), 99);
        drop(store);

        let meta = fs::symlink_metadata(&path).unwrap();
        assert_eq!(meta.mode() & 0o777, 0o600);

        let reopened = IntentCursorStore::open(&path).unwrap();
        assert_eq!(reopened.cursor_for(&r1), 42);
        assert_eq!(reopened.cursor_for(&r2), 99);
    }

    #[test]
    fn refuses_symlink_world_readable_hardlinked_or_tampered_cursor_file() {
        let dir = private_dir();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        let hard = dir.path().join("hard.json");
        fs::write(&real, br#"{"cursors":{},"version":1}"#).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, &link).unwrap();
        assert!(IntentCursorStore::open(&link).is_err());

        // Hard-linked file is refused.
        fs::hard_link(&real, &hard).unwrap();
        assert!(IntentCursorStore::open(&real).is_err());
        fs::remove_file(&hard).unwrap();

        // Group-readable file is refused.
        fs::set_permissions(&real, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(IntentCursorStore::open(&real).is_err());

        // Tampered schema version or unknown field is refused.
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&real, br#"{"cursors":{},"extra":true,"version":1}"#).unwrap();
        assert!(IntentCursorStore::open(&real).is_err());

        fs::write(&real, br#"{"cursors":{},"version":99}"#).unwrap();
        assert!(IntentCursorStore::open(&real).is_err());
    }

    #[test]
    fn refuses_symlinked_or_writable_ancestor_and_non_plain_path_spellings() {
        let root = private_dir();
        let target_parent = root.path().join("real_ancestor");
        let private_sub = target_parent.join("private");
        fs::create_dir_all(&private_sub).unwrap();
        fs::set_permissions(&target_parent, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&private_sub, fs::Permissions::from_mode(0o700)).unwrap();

        // 1. Symlinked ancestor (`/root/alias/private/cursors.json`) is refused
        // even when the immediate parent `private/` is 0700.
        let alias = root.path().join("alias");
        symlink(&target_parent, &alias).unwrap();
        assert!(IntentCursorStore::open(alias.join("private").join("cursors.json")).is_err());

        // 2. Non-sticky group/world-writable ancestor is refused even when the
        // immediate parent `private/` is 0700.
        fs::set_permissions(&target_parent, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(IntentCursorStore::open(private_sub.join("cursors.json")).is_err());
        fs::set_permissions(&target_parent, fs::Permissions::from_mode(0o700)).unwrap();

        // 3. Non-plain path spellings (dot segments or trailing slash) are refused.
        let with_dot = format!("{}/./cursors.json", private_sub.display());
        assert!(IntentCursorStore::open(PathBuf::from(with_dot)).is_err());
        let with_parent = format!("{}/../private/cursors.json", private_sub.display());
        assert!(IntentCursorStore::open(PathBuf::from(with_parent)).is_err());
        let with_slash = format!("{}/cursors.json/", private_sub.display());
        assert!(IntentCursorStore::open(PathBuf::from(with_slash)).is_err());

        // 4. Opening the clean path succeeds, and relaxing parent permissions
        // afterward fails closed on advance().
        let clean = private_sub.join("cursors.json");
        let store = IntentCursorStore::open(&clean).unwrap();
        let replica = SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/wal-1").unwrap();
        fs::set_permissions(&private_sub, fs::Permissions::from_mode(0o770)).unwrap();
        assert!(store.advance(&replica, 10).is_err());
        fs::set_permissions(&private_sub, fs::Permissions::from_mode(0o700)).unwrap();
    }
}
