//! Durable monotonic Receipt WAL cursor store for [`crate::feed::IntentPump`] (`TD3`).
//!
//! Tracks the highest Receipt WAL position per replica that is guaranteed safe to
//! skip on restart: strictly before the earliest live (unexpired, unresolved)
//! dispatch intent observed on that replica. Persisted as canonical JSON in an
//! owner-private (`0600`) file via atomic temp-write + `fdatasync` + rename +
//! parent directory `fsync`.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use tatarus_canon::{Limits, canonical_bytes_of, parse_as};
use tatarus_core::SpiffeId;
use tatarus_revocation_state::local_file;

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
    /// Fails closed if the parent directory is not a real directory protected
    /// against group/other writes, or if an existing cursor file is a symlink,
    /// hard-linked, readable/writable by group or others, oversized, or
    /// malformed.
    ///
    /// # Errors
    /// Returns an error on insecure permissions, symlinked paths, I/O failure,
    /// or corrupt/unsupported cursor documents.
    pub fn open(path: impl Into<PathBuf>) -> Result<Self> {
        let path = path.into();
        let file_name = path
            .file_name()
            .and_then(|name| name.to_str())
            .context("intent cursor path must have a valid UTF-8 file name")?;
        ensure!(
            !file_name.is_empty() && file_name != "." && file_name != "..",
            "intent cursor path must name a regular file"
        );
        validate_parent_dir(&path)?;

        let cursors = match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(error) => {
                return Err(error).context("inspect intent cursor file");
            }
            Ok(meta) => {
                ensure!(
                    meta.file_type().is_file(),
                    "intent cursor path must be a regular file, not a symlink or special file"
                );
                load_existing(&path)?
            }
        };

        Ok(Self {
            path,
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
    /// Never regresses a stored cursor. Persists atomically (temp file `0600`
    /// with `O_CREAT | O_EXCL` -> `write_all` -> `sync_data` -> `rename` ->
    /// parent directory `sync_all`) before updating in-memory state.
    ///
    /// # Errors
    /// Returns an error if the replica cap is exceeded or durable persistence
    /// fails.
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
        persist_atomic(&self.path, &next)?;
        *guard = next;
        Ok(position)
    }
}

fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|dir| !dir.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

fn validate_parent_dir(path: &Path) -> Result<()> {
    let dir = parent_dir(path);
    let sym = fs::symlink_metadata(dir).context("inspect intent cursor parent directory")?;
    ensure!(
        sym.file_type().is_dir(),
        "intent cursor parent directory must be a real directory, not a symlink"
    );
    let opened = File::open(dir).context("open intent cursor parent directory")?;
    let meta = opened
        .metadata()
        .context("stat intent cursor parent directory")?;
    ensure!(
        meta.is_dir() && meta.mode() & 0o022 == 0,
        "intent cursor parent directory must not be writable by group or others"
    );
    Ok(())
}

fn load_existing(path: &Path) -> Result<BTreeMap<String, u64>> {
    let file = local_file::open_private_read(path).context("open intent cursor file")?;
    let meta = file.metadata().context("stat intent cursor file")?;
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

fn persist_atomic(path: &Path, cursors: &BTreeMap<String, u64>) -> Result<()> {
    validate_parent_dir(path)?;
    let doc = CursorDocument {
        version: CURSOR_SCHEMA_VERSION,
        cursors: cursors.clone(),
    };
    let encoded = canonical_bytes_of(&doc).context("encode canonical intent cursor document")?;
    ensure!(
        encoded.len() <= MAX_CURSOR_FILE_BYTES,
        "encoded intent cursor document exceeds maximum size"
    );

    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .context("intent cursor path must have a valid UTF-8 file name")?;
    let dir = parent_dir(path);
    let temp_path = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));

    // Clean any leftover temp file from an earlier crash of the same PID.
    if let Err(error) = fs::remove_file(&temp_path)
        && error.kind() != std::io::ErrorKind::NotFound
    {
        return Err(error).context("remove stale intent cursor temp file");
    }

    // `create_new(true)` uses O_CREAT | O_EXCL, which atomically refuses to
    // follow symlinks or overwrite an existing entry.
    let mut temp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temp_path)
        .context("create intent cursor temp file")?;

    if let Err(error) = temp_file
        .write_all(&encoded)
        .and_then(|()| temp_file.sync_data())
    {
        drop(temp_file);
        drop(fs::remove_file(&temp_path));
        return Err(error).context("write and sync intent cursor temp file");
    }
    drop(temp_file);

    if let Err(error) = fs::rename(&temp_path, path) {
        drop(fs::remove_file(&temp_path));
        return Err(error).context("atomically replace intent cursor file");
    }
    File::open(dir)
        .and_then(|d| d.sync_all())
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
    fn refuses_symlink_world_readable_or_tampered_cursor_file() {
        let dir = private_dir();
        let real = dir.path().join("real.json");
        let link = dir.path().join("link.json");
        fs::write(&real, br#"{"cursors":{},"version":1}"#).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&real, &link).unwrap();
        assert!(IntentCursorStore::open(&link).is_err());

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
}
