//! One private, exclusively owned pilot store. The snapshot includes both
//! the records and every consumed operation and approval. Renaming the file
//! publishes the complete transaction. Only a synchronized directory can
//! acknowledge it. A second process must open the same store after failover.

use std::fs::{self, DirBuilder, File, Metadata, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

use tatarus_core::{Clock, UnixMillis};
use tatarus_crypto::sha256;

use super::arrivals::{libc_o_directory, libc_o_nofollow, libc_o_nonblock};
use super::{BackendError, State};

const COMMITTED: &str = "records.v1";
const PENDING: &str = "records.pending";
// Small single-owner pilot. Refuse an update before exceeding the exact
// recovery bound, including the checksum. Do not evict old approvals.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Snapshot {
    path: PathBuf,
    // The lock is on the directory because each commit replaces the file.
    directory: File,
    owner: u32,
    uncertain: AtomicBool,
}

fn private(metadata: &Metadata, owner: u32) -> io::Result<()> {
    if metadata.mode() & 0o077 != 0 || metadata.uid() != owner {
        Err(io::Error::other("store must be private to its owner"))
    } else {
        Ok(())
    }
}

fn open_dir_nofollow(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .custom_flags(libc_o_directory() | libc_o_nofollow() | libc_o_nonblock())
        .open(path)
}

impl Snapshot {
    pub(super) fn open(path: &Path, create: bool, owner: u32) -> io::Result<Self> {
        if create {
            DirBuilder::new().mode(0o700).create(path)?;
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            open_dir_nofollow(parent)?.sync_all()?;
        }
        let metadata = fs::symlink_metadata(path)?;
        private(&metadata, owner)?;
        if !metadata.is_dir() {
            return Err(io::Error::other("expected a private store directory"));
        }
        let directory = open_dir_nofollow(path)?;
        let opened = directory.metadata()?;
        private(&opened, owner)?;
        if !opened.is_dir() || opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
            return Err(io::Error::other("store changed while opening"));
        }
        directory.try_lock().map_err(io::Error::other)?;
        Ok(Self {
            path: path.to_owned(),
            directory,
            owner,
            uncertain: AtomicBool::new(false),
        })
    }

    pub(super) fn uncertain(&self) -> bool {
        self.uncertain.load(Ordering::Acquire)
    }

    pub(super) fn load(&self) -> io::Result<State> {
        let path = self.path.join(COMMITTED);
        let metadata = fs::symlink_metadata(&path)?;
        private(&metadata, self.owner)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > MAX_BYTES {
            return Err(io::Error::other("invalid store file or size"));
        }
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc_o_nofollow() | libc_o_nonblock())
            .open(&path)?;
        let opened = file.metadata()?;
        private(&opened, self.owner)?;
        if !opened.is_file()
            || opened.nlink() != 1
            || opened.len() > MAX_BYTES
            || opened.dev() != metadata.dev()
            || opened.ino() != metadata.ino()
        {
            return Err(io::Error::other("store file changed while opening"));
        }
        let mut bytes = Vec::new();
        file.take(MAX_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let Some((checksum, payload)) = bytes.split_at_checked(32) else {
            return Err(io::Error::other("truncated record store"));
        };
        // This detects storage corruption. Directory ownership and the
        // operator's storage controls are the integrity boundary.
        if u64::try_from(bytes.len()).ok() != Some(opened.len())
            || sha256(payload).as_bytes() != checksum
        {
            return Err(io::Error::other("corrupt record store"));
        }
        let state: State = serde_json::from_slice(payload)?;
        for (id, record) in &state.records {
            if *id != record.id || record.check_bounds().is_err() {
                return Err(io::Error::other("invalid stored record"));
            }
        }
        if state.pending_arrivals.len() > super::MAX_PENDING_ARRIVALS {
            return Err(io::Error::other("too many pending arrivals in store"));
        }
        for (index, pending) in state.pending_arrivals.iter().enumerate() {
            if pending.arrived_at_subsec_ns >= 1_000_000_000
                || state
                    .pending_arrivals
                    .iter()
                    .take(index)
                    .any(|prev| prev.attribution.operation == pending.attribution.operation)
                || !state.journal.iter().any(|entry| {
                    entry.evidence.operation == pending.attribution.operation
                        && entry.evidence.request_digest == pending.attribution.request_digest
                        && entry.record == pending.record
                })
            {
                return Err(io::Error::other("invalid pending arrival in store"));
            }
        }
        // A leftover staging file was never committed. It must never
        // replace the published snapshot on recovery.
        match fs::remove_file(self.path.join(PENDING)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        self.directory.sync_all()?;
        Ok(state)
    }

    pub(super) fn save(
        &self,
        state: &State,
        expiry: Option<(&dyn Clock, UnixMillis)>,
    ) -> Result<(), BackendError> {
        let payload = serde_json::to_vec(state).map_err(|_| BackendError::Unavailable)?;
        if u64::try_from(payload.len())
            .unwrap_or(u64::MAX)
            .saturating_add(32)
            > MAX_BYTES
        {
            return Err(BackendError::Unavailable);
        }
        let temporary = self.path.join(PENDING);
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc_o_nofollow())
            .open(&temporary)
            .map_err(|_| BackendError::Unavailable)?;
        let publish = || {
            file.write_all(sha256(&payload).as_bytes())
                .and_then(|()| file.write_all(&payload))
                .and_then(|()| file.sync_all())
                .map_err(|_| BackendError::Unavailable)?;
            drop(file);
            // The token can expire during synchronization. Recheck at the
            // publication point while still holding the write lock.
            if expiry.is_some_and(|(clock, at)| clock.now() >= at) {
                return Err(BackendError::Expired);
            }
            fs::rename(&temporary, self.path.join(COMMITTED)).map_err(|_| BackendError::Unavailable)
        };
        if let Err(error) = publish() {
            drop(fs::remove_file(&temporary));
            return Err(error);
        }
        if self.directory.sync_all().is_err() {
            // The old and new states are both possible after a crash.
            // Require a reopen before answering from memory or writing again.
            self.uncertain.store(true, Ordering::Release);
            return Err(BackendError::OutcomeUnknown);
        }
        Ok(())
    }
}
