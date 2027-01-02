//! Durable monotonic Receipt WAL cursor store for [`crate::feed::IntentPump`] (`TD3`).
//!
//! Tracks the highest Receipt WAL position per replica that is guaranteed safe to
//! skip on restart: strictly before the earliest live (unexpired, unresolved)
//! dispatch intent observed on that replica. Persisted as canonical JSON in an
//! owner-private (`0600`) file via atomic temp-write + `fdatasync` + rename +
//! parent directory `fsync`.

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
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
///
/// Pins an open descriptor to the verified parent directory so reads, temp-file
/// writes, renames, and directory syncs never traverse symlinked or untrusted
/// ancestors after opening.
pub struct IntentCursorStore {
    path: PathBuf,
    dir_path: PathBuf,
    dir_fd: File,
    dir_dev: u64,
    dir_ino: u64,
    file_name: OsString,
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
    /// Fails closed if `path` contains trailing slashes, `.`/`..` segments, or
    /// any symlinked, foreign-owned, or group/other-writable ancestor directory,
    /// if the immediate parent directory is not owned by the current effective
    /// user with no group/other write bits, or if an existing cursor file is a
    /// symlink, hard-linked, readable/writable by group or others, oversized,
    /// or malformed.
    ///
    /// # Errors
    /// Returns an error on insecure permissions, symlinked paths or ancestors,
    /// I/O failure, or corrupt/unsupported cursor documents.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let (dir_path, dir_fd, dir_dev, dir_ino, file_name) = open_verified_cursor_parent(&path)?;
        let cursors = load_existing_at(&dir_fd, &file_name)?;

        Ok(Self {
            path,
            dir_path,
            dir_fd,
            dir_dev,
            dir_ino,
            file_name,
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
    /// directory invariants (`check_fenced`), then persists atomically (temp file
    /// `0600` with `O_CREAT | O_EXCL` on the pinned directory descriptor ->
    /// `write_all` -> `sync_data` -> `renameat` -> pinned directory `sync_all`)
    /// before updating in-memory state.
    ///
    /// # Errors
    /// Returns an error if the replica cap is exceeded, directory fencing or
    /// permissions regressed, or durable persistence fails.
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
        persist_atomic_at(&self.dir_fd, &self.file_name, &next)?;
        *guard = next;
        Ok(position)
    }

    fn check_fenced(&self) -> Result<()> {
        verify_immediate_parent_meta(&self.dir_fd, geteuid().as_raw())?;
        let (_, path_dev, path_ino) = open_verified_dir_parts(
            self.dir_path
                .components()
                .filter_map(|c| match c {
                    Component::Normal(seg) => Some(seg.to_os_string()),
                    Component::Prefix(_)
                    | Component::RootDir
                    | Component::CurDir
                    | Component::ParentDir => None,
                })
                .collect::<Vec<_>>()
                .as_slice(),
        )?;
        ensure!(
            path_dev == self.dir_dev && path_ino == self.dir_ino,
            "intent cursor parent directory was replaced"
        );
        Ok(())
    }
}

fn is_trusted_ancestor(uid: u32, mode: u32, euid: u32) -> bool {
    let trusted_owner = uid == 0 || uid == euid;
    trusted_owner && (mode & 0o022 == 0 || mode & 0o1000 != 0)
}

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

fn split_cursor_components(path: &Path) -> Result<(Vec<OsString>, OsString)> {
    ensure!(
        path_spelling_is_plain(path)
            && !path
                .components()
                .any(|part| matches!(part, Component::ParentDir | Component::CurDir)),
        "intent cursor path must be a plain path without trailing slashes, '.', or '..'"
    );
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .context("resolve current directory for intent cursor store")?
            .join(path)
    };
    let mut parts = Vec::new();
    for component in absolute.components() {
        match component {
            Component::RootDir | Component::CurDir => {}
            Component::Normal(seg) => parts.push(seg.to_os_string()),
            Component::ParentDir | Component::Prefix(_) => {
                bail!("intent cursor path contains unsupported components");
            }
        }
    }
    let Some((file_name, dir_parts)) = parts.split_last() else {
        bail!("intent cursor path must name a regular file");
    };
    ensure!(
        !dir_parts.is_empty() && file_name.to_str().is_some(),
        "intent cursor path must have a valid UTF-8 file name inside a directory"
    );
    Ok((dir_parts.to_vec(), file_name.clone()))
}

fn verify_immediate_parent_meta(dir_fd: &File, euid: u32) -> Result<(u64, u64)> {
    let meta = dir_fd
        .metadata()
        .context("stat intent cursor parent directory")?;
    ensure!(
        meta.is_dir(),
        "intent cursor parent directory must be a real directory"
    );
    ensure!(
        meta.uid() == euid && meta.mode() & 0o022 == 0,
        "intent cursor parent directory must be owned by current user and not writable by group or others"
    );
    Ok((meta.dev(), meta.ino()))
}

fn open_verified_dir_parts(dir_parts: &[OsString]) -> Result<(File, u64, u64)> {
    let Some((leaf_dir, ancestors)) = dir_parts.split_last() else {
        bail!("intent cursor path must name a parent directory");
    };
    let euid = geteuid().as_raw();
    let dir_flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;

    let mut cur = File::from(
        open("/", dir_flags, Mode::empty())
            .map_err(|err| anyhow::Error::from(std::io::Error::from(err)))
            .context("open root directory for intent cursor verification")?,
    );
    let root_meta = cur
        .metadata()
        .context("stat root directory for intent cursor verification")?;
    ensure!(
        root_meta.is_dir() && is_trusted_ancestor(root_meta.uid(), root_meta.mode(), euid),
        "root directory has untrusted ownership or write permissions"
    );

    for seg in ancestors {
        let next = match openat(&cur, seg.as_os_str(), dir_flags, Mode::empty()) {
            Ok(fd) => File::from(fd),
            Err(Errno::LOOP | Errno::NOTDIR) => {
                bail!("intent cursor ancestor path contains a symlink or non-directory");
            }
            Err(err) => {
                return Err(std::io::Error::from(err))
                    .context("open intent cursor ancestor directory");
            }
        };
        let meta = next
            .metadata()
            .context("stat intent cursor ancestor directory")?;
        ensure!(
            meta.is_dir() && is_trusted_ancestor(meta.uid(), meta.mode(), euid),
            "intent cursor ancestor directory must not be writable by untrusted accounts"
        );
        cur = next;
    }

    let parent_fd = match openat(&cur, leaf_dir.as_os_str(), dir_flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::LOOP | Errno::NOTDIR) => {
            bail!("intent cursor parent directory must be a real directory, not a symlink");
        }
        Err(err) => {
            return Err(std::io::Error::from(err)).context("open intent cursor parent directory");
        }
    };
    let (dev, ino) = verify_immediate_parent_meta(&parent_fd, euid)?;
    Ok((parent_fd, dev, ino))
}

fn open_verified_cursor_parent(path: &Path) -> Result<(PathBuf, File, u64, u64, OsString)> {
    let (dir_parts, file_name) = split_cursor_components(path)?;
    let (parent_fd, dev, ino) = open_verified_dir_parts(&dir_parts)?;
    let mut dir_path = PathBuf::from("/");
    for part in &dir_parts {
        dir_path.push(part);
    }
    Ok((dir_path, parent_fd, dev, ino, file_name))
}

fn load_existing_at(dir_fd: &File, file_name: &OsStr) -> Result<BTreeMap<String, u64>> {
    let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
    let file = match openat(dir_fd, file_name, flags, Mode::empty()) {
        Ok(fd) => File::from(fd),
        Err(Errno::NOENT) => return Ok(BTreeMap::new()),
        Err(Errno::LOOP) => {
            bail!("intent cursor path must be a regular file, not a symlink");
        }
        Err(err) => {
            return Err(std::io::Error::from(err)).context("open intent cursor file");
        }
    };
    let meta = file.metadata().context("stat intent cursor file")?;
    ensure!(
        meta.is_file(),
        "intent cursor path must be a regular file, not a special file"
    );
    ensure!(
        meta.uid() == geteuid().as_raw() && meta.mode() & 0o077 == 0,
        "intent cursor file must be owner-only (mode 0600)"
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

fn persist_atomic_at(
    dir_fd: &File,
    file_name: &OsStr,
    cursors: &BTreeMap<String, u64>,
) -> Result<()> {
    verify_immediate_parent_meta(dir_fd, geteuid().as_raw())?;
    let doc = CursorDocument {
        version: CURSOR_SCHEMA_VERSION,
        cursors: cursors.clone(),
    };
    let encoded = canonical_bytes_of(&doc).context("encode canonical intent cursor document")?;
    ensure!(
        encoded.len() <= MAX_CURSOR_FILE_BYTES,
        "encoded intent cursor document exceeds maximum size"
    );

    let file_str = file_name
        .to_str()
        .context("intent cursor path must have a valid UTF-8 file name")?;
    let temp_name = format!(".{file_str}.tmp.{}", std::process::id());

    // Clean any leftover temp file from an earlier crash of the same PID.
    if let Err(err) = unlinkat(dir_fd, &temp_name, AtFlags::empty())
        && err != Errno::NOENT
    {
        return Err(std::io::Error::from(err)).context("remove stale intent cursor temp file");
    }

    // `O_CREAT | O_EXCL | O_NOFOLLOW` atomically refuses to follow symlinks or
    // overwrite an existing entry.
    let mut temp_file = File::from(
        openat(
            dir_fd,
            &temp_name,
            OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::from_raw_mode(0o600),
        )
        .map_err(|err| anyhow::Error::from(std::io::Error::from(err)))
        .context("create intent cursor temp file")?,
    );

    if let Err(error) = temp_file
        .write_all(&encoded)
        .and_then(|()| temp_file.sync_data())
    {
        drop(temp_file);
        if let Err(cleanup_err) = unlinkat(dir_fd, &temp_name, AtFlags::empty()) {
            tracing::debug!(error = %cleanup_err, "failed to remove temporary intent cursor file");
        }
        return Err(error).context("write and sync intent cursor temp file");
    }
    drop(temp_file);

    if let Err(err) = renameat(dir_fd, &temp_name, dir_fd, file_name) {
        if let Err(cleanup_err) = unlinkat(dir_fd, &temp_name, AtFlags::empty()) {
            tracing::debug!(error = %cleanup_err, "failed to remove temporary intent cursor file");
        }
        return Err(std::io::Error::from(err)).context("atomically replace intent cursor file");
    }
    dir_fd
        .sync_all()
        .context("sync intent cursor parent directory")?;
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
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
    fn refuses_symlink_hard_link_world_readable_or_tampered_cursor_file() {
        let dir = private_dir();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        fs::write(&real, br#"{"cursors":{},"version":1}"#).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, &link).unwrap();
        assert!(IntentCursorStore::open(&link).is_err());

        let hard = dir.path().join("hard.json");
        fs::hard_link(&real, &hard).unwrap();
        assert!(IntentCursorStore::open(&real).is_err());
        fs::remove_file(&hard).unwrap();
        assert!(IntentCursorStore::open(&real).is_ok());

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
    fn refuses_symlinked_or_writable_ancestors_and_non_plain_spellings() {
        let dir = private_dir();
        let real_sub = dir.path().join("real_sub");
        let priv_dir = real_sub.join("private");
        fs::create_dir_all(&priv_dir).unwrap();
        fs::set_permissions(&real_sub, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&priv_dir, fs::Permissions::from_mode(0o700)).unwrap();

        // Symlinked ancestor directory is refused even when final parent is 0700.
        let alias = dir.path().join("alias");
        symlink(&real_sub, &alias).unwrap();
        assert!(IntentCursorStore::open(alias.join("private/cursors.json")).is_err());

        // Unsticky group/world-writable ancestor directory is refused.
        let shared = dir.path().join("shared");
        let shared_priv = shared.join("private");
        fs::create_dir_all(&shared_priv).unwrap();
        fs::set_permissions(&shared_priv, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o777)).unwrap();
        let open_res = IntentCursorStore::open(shared_priv.join("cursors.json"));
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(open_res.is_err());

        // Trailing slash and parent/current-directory spellings are refused.
        assert!(IntentCursorStore::open(format!("{}/", priv_dir.display())).is_err());
        assert!(IntentCursorStore::open(priv_dir.join("sub/../cursors.json")).is_err());
        assert!(IntentCursorStore::open(priv_dir.join("./cursors.json")).is_err());
    }

    #[test]
    fn post_open_parent_replacement_or_mode_regression_fails_closed() {
        let dir = private_dir();
        let parent = dir.path().join("state");
        let moved_parent = dir.path().join("state-moved");
        let replacement = dir.path().join("state-replacement");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();

        let store = IntentCursorStore::open(parent.join("intent-cursors.json")).unwrap();
        let r1 = SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/wal-1").unwrap();
        assert_eq!(store.advance(&r1, 5).unwrap(), 5);

        // Regressing the pinned directory permissions fails subsequent writes closed.
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        let err = store.advance(&r1, 9);
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(err.is_err());

        // Swapping the parent directory out from under the store fails closed
        // instead of splitting cursor history between two directories.
        fs::rename(&parent, &moved_parent).unwrap();
        fs::create_dir(&replacement).unwrap();
        fs::set_permissions(&replacement, fs::Permissions::from_mode(0o700)).unwrap();
        fs::rename(&replacement, &parent).unwrap();
        assert!(store.advance(&r1, 12).is_err());
        assert_eq!(store.cursor_for(&r1), 5);
        assert!(!parent.join("intent-cursors.json").exists());
    }
}
