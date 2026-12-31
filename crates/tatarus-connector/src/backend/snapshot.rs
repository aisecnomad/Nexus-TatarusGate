//! One private, exclusively owned pilot store. The snapshot includes both
//! the records and every consumed operation and approval. Renaming the file
//! publishes the complete transaction. Only a synchronized directory can
//! acknowledge it. A second process must open the same store after failover.

use std::io::{self, Read, Write};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use rustix::fs::{AtFlags, OFlags, renameat, unlinkat};
use tatarus_core::{Clock, UnixMillis};
use tatarus_crypto::sha256;

use super::directory::StoreDir;
use super::{BackendError, State};

const COMMITTED: &str = "records.v1";
const PENDING: &str = "records.pending";
// Small single-owner pilot. Refuse an update before exceeding the exact
// recovery bound, including the checksum. Do not evict old approvals.
const MAX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug)]
pub(super) struct Snapshot {
    // The lock is on the directory because each commit replaces the file.
    pub(super) directory: Arc<StoreDir>,
    uncertain: AtomicBool,
}

impl Snapshot {
    pub(super) fn open(path: &Path, create: bool, owner: u32) -> io::Result<Self> {
        let directory = Arc::new(StoreDir::open(path, owner, create)?);
        directory.file.try_lock().map_err(io::Error::other)?;
        Ok(Self {
            directory,
            uncertain: AtomicBool::new(false),
        })
    }

    pub(super) fn uncertain(&self) -> bool {
        self.uncertain.load(Ordering::Acquire)
    }

    pub(super) fn load(&self) -> io::Result<State> {
        let (file, len) = self
            .directory
            .read_file(COMMITTED, MAX_BYTES)?
            .ok_or_else(|| io::Error::other("missing record store"))?;
        let mut bytes = Vec::new();
        (&file)
            .take(MAX_BYTES.saturating_add(1))
            .read_to_end(&mut bytes)?;
        let Some((checksum, payload)) = bytes.split_at_checked(32) else {
            return Err(io::Error::other("truncated record store"));
        };
        // This detects storage corruption. Directory ownership and the
        // operator's storage controls are the integrity boundary.
        if u64::try_from(bytes.len()).ok() != Some(len)
            || self.directory.check_file(COMMITTED, &file)? != len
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
        self.directory.check()?;
        match unlinkat(&self.directory.file, PENDING, AtFlags::empty()) {
            Ok(()) | Err(rustix::io::Errno::NOENT) => {}
            Err(e) => return Err(e.into()),
        }
        self.directory.file.sync_all()?;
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
        let mut file = self
            .directory
            .open_file(PENDING, OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL)
            .map_err(|_| BackendError::Unavailable)?;
        let mut publish = || {
            file.write_all(sha256(&payload).as_bytes())
                .and_then(|()| file.write_all(&payload))
                .and_then(|()| file.sync_all())
                .map_err(|_| BackendError::Unavailable)?;
            self.directory
                .check()
                .map_err(|_| BackendError::Unavailable)?;
            self.directory
                .check_file(PENDING, &file)
                .map_err(|_| BackendError::Unavailable)?;
            // The token can expire during synchronization. Recheck at the
            // publication point while still holding the write lock.
            if expiry.is_some_and(|(clock, at)| clock.now() >= at) {
                return Err(BackendError::Expired);
            }
            renameat(
                &self.directory.file,
                PENDING,
                &self.directory.file,
                COMMITTED,
            )
            .map_err(|_| BackendError::Unavailable)
        };
        if let Err(error) = publish() {
            if self.directory.check_file(PENDING, &file).is_ok() {
                let _removed = unlinkat(&self.directory.file, PENDING, AtFlags::empty());
            }
            return Err(error);
        }
        if self.directory.file.sync_all().is_err()
            || self.directory.check().is_err()
            || self.directory.check_file(COMMITTED, &file).is_err()
        {
            // The old and new states are both possible after a crash.
            // Require a reopen before answering from memory or writing again.
            self.uncertain.store(true, Ordering::Release);
            return Err(BackendError::OutcomeUnknown);
        }
        Ok(())
    }
}
