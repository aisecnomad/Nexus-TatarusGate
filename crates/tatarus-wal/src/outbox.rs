//! Durable retry of signed dispatch outcomes. No payload, credential or
//! connector is available here. Losing an acknowledgement can at worst
//! resend the same envelope. Replicas deduplicate it by digest.
//!
//! # Outcomes that can no longer be delivered
//!
//! A replica stores an outcome that is at most
//! [`OUTCOME_RECOVERY_HORIZON`] old. An outcome that waited longer than
//! that, through an outage of the log, will be refused however often it is
//! sent. It is never signed again with a newer time: the time is part of
//! what the node attested. Left in the journal it would hold its slot for
//! good, and enough of them would stop every dispatch.
//!
//! [`OutcomeJournal::recover`] therefore moves such a record out of the
//! journal into the `undeliverable` directory beside the segments, one file
//! per record, named by the record's digest, and only then frees the slot.
//! The file holds the signed envelope and the certificate chain as the
//! journal stored them, so the evidence of what the backend did is kept.
//! The intent stays open on the replicas, reconciliation reports it as
//! unknown, and a person resolves it with the file in hand. The directory
//! is bounded too: when it is full the records stay in the journal, and the
//! journal fills and stops dispatch, until an operator archives the files.

use std::collections::BTreeMap;
use std::fs::{self, DirBuilder, File};
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, MetadataExt as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, PoisonError, RwLock as StdRwLock};
use std::time::Duration;

use rustix::fs::{AtFlags, Mode, OFlags, open, openat, renameat, unlinkat};
use rustix::process::geteuid;
use tatarus_core::limits::audit::OUTCOME_RECOVERY_HORIZON;
use tatarus_core::{Sha256Digest, UnixMillis};
use tatarus_trust::TrustRoots;
use tokio::sync::{Mutex, OwnedSemaphorePermit, RwLock, Semaphore};

use crate::store::{decode_entry, default_log_options, encode_entry};
use crate::{Durable, FramedLog, LogError, Statement, StoreError, WalClient, WalRecord, Writer};

/// Limit both disk use and the number of records reconstructed at startup.
/// One permit belongs to each open call or uncompacted frame.
const CAPACITY: usize = 4096;

/// Stop a single recovery pass after this many consecutive WAL append failures
/// so a prolonged WAL outage cannot stall compaction or backlog reporting.
const MAX_CONSECUTIVE_WAL_FAILURES: usize = 4;

/// The directory, inside the journal's, that holds records no replica will
/// store any more.
pub const UNDELIVERABLE_DIR: &str = "undeliverable";

/// The suffix of a file in [`UNDELIVERABLE_DIR`]. The stem is the digest of
/// the record in hexadecimal.
pub const UNDELIVERABLE_SUFFIX: &str = ".entry";

/// How many records [`UNDELIVERABLE_DIR`] may hold. Each one is an operation
/// whose result the log does not know, so the bound is reached only when
/// alerts on [`OutcomeJournal::undeliverable`] have gone unanswered.
pub const MAX_UNDELIVERABLE: usize = CAPACITY;

/// How long past the horizon a record is still retried. A replica judges the
/// age of a statement by its own clock, which may run behind this node's by
/// as much as a replica tolerates, so a record is given that long again
/// before it is set aside.
const HORIZON_MARGIN: Duration = Duration::from_secs(60);

struct PendingEntry {
    record: WalRecord,
    encoded: Vec<u8>,
    // The time the node signed into the outcome, which a replica compares
    // with its clock.
    time: UnixMillis,
}

impl PendingEntry {
    fn is_undeliverable(&self, now: UnixMillis) -> bool {
        now.since(self.time) > OUTCOME_RECOVERY_HORIZON.saturating_add(HORIZON_MARGIN)
    }
}

type Pending = BTreeMap<Sha256Digest, PendingEntry>;

/// A node-local journal. The service must run [`Self::recover`] periodically.
/// One process holds the directory lock for the lifetime of this value.
pub struct OutcomeJournal {
    log: FramedLog,
    writer: Writer,
    roots: StdRwLock<TrustRoots>,
    capacity: Arc<Semaphore>,
    pending: Mutex<Pending>,
    undeliverable_dir: PathBuf,
    // Files in `undeliverable_dir`, as last counted: at open and on each pass
    // that has a record to set aside. Changed only under `recovery_cursor`.
    undeliverable: AtomicUsize,
    // Serialize recovery passes without holding the pending index during I/O.
    // Resume after the last attempted digest even when that entry was removed.
    recovery_cursor: Mutex<Option<Sha256Digest>>,
    // Concurrent appends share a group commit. Compaction excludes every
    // append until both the disk and the in-memory index agree.
    generation: RwLock<()>,
}

/// A slot reserved before the corresponding intent is dispatched.
pub struct OutcomeSlot {
    journal: Arc<OutcomeJournal>,
    permit: OwnedSemaphorePermit,
}

impl std::fmt::Debug for OutcomeSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutcomeSlot").finish_non_exhaustive()
    }
}

/// Why an outcome journal cannot be trusted or updated.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// Disk, locking, or frame failure.
    #[error(transparent)]
    Log(#[from] LogError),
    /// Encoding or decoding failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The outcome does not belong to this writer or did not verify.
    #[error("invalid signed outcome or wrong writer in outcome journal")]
    Invalid,
    /// Disk contents exceed the bound for this service.
    #[error("outcome journal exceeds capacity")]
    Capacity,
}

/// Verifies `record` as an outcome this writer signed and returns the time it
/// signed.
fn verify(
    record: &WalRecord,
    roots: &TrustRoots,
    writer: &Writer,
) -> Result<UnixMillis, JournalError> {
    let chain = record.chain().ok_or(JournalError::Invalid)?;
    let Statement::Outcome(outcome) = Statement::parse(record.kind(), &record.envelope().payload)
        .map_err(|_| JournalError::Invalid)?
    else {
        return Err(JournalError::Invalid);
    };
    // Check attribution at signing time. Replicas still apply their own
    // current-time checks. Never re-sign expired records to force acceptance.
    let verified = record
        .verify_with_chain(chain, roots, outcome.time)
        .map_err(|_| JournalError::Invalid)?;
    if outcome.resolved_by.is_some() || verified.writer() != writer {
        return Err(JournalError::Invalid);
    }
    Ok(outcome.time)
}

fn undeliverable_name(digest: &Sha256Digest) -> String {
    format!("{}{UNDELIVERABLE_SUFFIX}", digest.to_hex())
}

/// Opens the directory of records already set aside, creating it for the
/// owner alone when it is not there, and counts them.
///
/// An existing directory must be a real directory (not a link), owned by
/// this process, with no group or other permission. The returned handle was
/// opened with `O_DIRECTORY | O_NOFOLLOW` and is what later writes are
/// relative to.
fn open_undeliverable(dir: &Path) -> io::Result<(File, usize)> {
    match DirBuilder::new().mode(0o700).create(dir) {
        Ok(()) => {}
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
        Err(error) => return Err(error),
    }
    let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let directory = File::from(open(dir, flags, Mode::empty())?);
    let metadata = directory.metadata()?;
    if !metadata.is_dir() || metadata.uid() != geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the undeliverable directory is not a private directory of this process",
        ));
    }
    let mut count = 0usize;
    for entry in fs::read_dir(dir)? {
        let name = entry?.file_name();
        if name
            .to_str()
            .is_some_and(|name| name.ends_with(UNDELIVERABLE_SUFFIX))
        {
            count = count.saturating_add(1);
        }
    }
    Ok((directory, count))
}

/// Writes one record into `dir` so that it is there whole or not at all.
/// Returns whether the file is new: a crash between this write and the
/// compaction that follows it sets the same record aside again.
///
/// The temporary file is created with `O_EXCL | O_NOFOLLOW` relative to the
/// directory handle, so a planted link is not followed and an existing name
/// is not truncated. A final name that is already a regular file owned by
/// this process, mode `0600`, must contain the same signed bytes.
fn write_undeliverable(dir: &File, digest: &Sha256Digest, encoded: &[u8]) -> io::Result<bool> {
    archive_record(dir, digest, encoded, File::sync_all)
}

fn archive_record(
    dir: &File,
    digest: &Sha256Digest,
    encoded: &[u8],
    sync_directory: impl FnOnce(&File) -> io::Result<()>,
) -> io::Result<bool> {
    let name = undeliverable_name(digest);
    if final_record_exists(dir, &name, encoded)? {
        // The earlier rename may be visible despite a failed directory sync.
        sync_directory(dir)?;
        return Ok(false);
    }
    let temporary = format!("{name}.tmp");
    // A crash can leave the temporary name behind. Unlink the name itself;
    // `unlinkat` does not follow a final symlink.
    match unlinkat(dir, &temporary, AtFlags::empty()) {
        Ok(()) => {}
        Err(rustix::io::Errno::NOENT) => {}
        Err(error) => return Err(error.into()),
    }
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let mut file = File::from(openat(dir, &temporary, flags, Mode::RUSR | Mode::WUSR)?);
    file.write_all(encoded)?;
    file.sync_all()?;
    drop(file);
    renameat(dir, &temporary, dir, &name)?;
    sync_directory(dir)?;
    Ok(true)
}

/// Whether `name` is already a private regular file in `dir`.
///
/// A symlink, a file owned by someone else, or a mode other processes can
/// read is an error: treating it as the record would drop the signed
/// evidence and free the journal slot.
fn final_record_exists(dir: &File, name: &str, encoded: &[u8]) -> io::Result<bool> {
    let flags = OFlags::RDONLY | OFlags::NONBLOCK | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    match openat(dir, name, flags, Mode::empty()) {
        Err(rustix::io::Errno::NOENT) => Ok(false),
        Err(error) => Err(error.into()),
        Ok(fd) => {
            let file = File::from(fd);
            let meta = file.metadata()?;
            if meta.is_file()
                && meta.uid() == geteuid().as_raw()
                && meta.mode() & 0o777 == 0o600
                && meta.nlink() == 1
            {
                let mut bytes = Vec::with_capacity(encoded.len());
                file.take((encoded.len() as u64).saturating_add(1))
                    .read_to_end(&mut bytes)?;
                if bytes != encoded {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "existing outcome archive does not match the journal",
                    ));
                }
                Ok(true)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "an undeliverable record is not a private file",
                ))
            }
        }
    }
}

fn encode(record: &WalRecord) -> Result<Vec<u8>, JournalError> {
    let chain = record.chain().ok_or(JournalError::Invalid)?;
    Ok(encode_entry(record.envelope(), chain)?)
}

impl OutcomeJournal {
    /// Open before serving. Verify every retained envelope and certificate
    /// chain against this instance and the pinned roots before modifying any
    /// segment on disk.
    ///
    /// # Errors
    /// Refuses an invalid record, a second opener or a storage error.
    pub fn open(dir: &Path, writer: Writer, roots: TrustRoots) -> Result<Arc<Self>, JournalError> {
        let mut pending = Pending::new();
        let (log, report) = FramedLog::open_checked(dir, default_log_options(), |seq, bytes| {
            if usize::try_from(seq).unwrap_or(usize::MAX) > CAPACITY {
                return Err(JournalError::Capacity);
            }
            let (record, _) = decode_entry(seq, bytes)?;
            let time = verify(&record, &roots, &writer)?;
            pending.insert(
                record.digest(),
                PendingEntry {
                    record,
                    encoded: bytes.to_vec(),
                    time,
                },
            );
            Ok(())
        })?;
        if report.dropped_bytes != 0 {
            tracing::error!(
                bytes = report.dropped_bytes,
                "outcome journal tail repaired; reconcile outstanding intents"
            );
        }
        let used = usize::try_from(report.records).map_err(|_| JournalError::Capacity)?;
        let undeliverable_dir = dir.join(UNDELIVERABLE_DIR);
        let (_directory, undeliverable) =
            open_undeliverable(&undeliverable_dir).map_err(|source| {
                JournalError::Log(LogError::Io {
                    during: "opening the undeliverable directory",
                    source,
                })
            })?;
        if undeliverable != 0 {
            tracing::error!(
                records = undeliverable,
                "signed outcomes were set aside undelivered; resolve their operations"
            );
        }
        Ok(Arc::new(Self {
            log,
            writer,
            roots: StdRwLock::new(roots),
            capacity: Arc::new(Semaphore::new(CAPACITY.saturating_sub(used))),
            pending: Mutex::new(pending),
            undeliverable_dir,
            undeliverable: AtomicUsize::new(undeliverable),
            recovery_cursor: Mutex::new(None),
            generation: RwLock::new(()),
        }))
    }

    /// Replace the trust roots used to verify newly staged outcomes after a CA
    /// bundle reload. Already-staged outcomes stay verified against the roots
    /// that were active when they were staged.
    pub fn replace_roots(&self, roots: TrustRoots) {
        let mut guard = self.roots.write().unwrap_or_else(PoisonError::into_inner);
        *guard = roots;
    }

    /// Refuse new dispatch when the journal is full, unavailable or for a
    /// different writer. Dropping an unused slot releases it.
    #[must_use]
    pub fn reserve(self: &Arc<Self>, writer: &Writer) -> Option<OutcomeSlot> {
        if self.log.is_poisoned() || writer != &self.writer {
            return None;
        }
        Some(OutcomeSlot {
            journal: self.clone(),
            permit: self.capacity.clone().try_acquire_owned().ok()?,
        })
    }

    /// How many records are set aside in [`UNDELIVERABLE_DIR`]. Each is an
    /// operation whose outcome never reached the log. Alert when this is not
    /// zero. The directory is counted when the journal opens and whenever a
    /// record is about to be set aside, so files an operator archived are
    /// still counted until the next such pass.
    #[must_use]
    pub fn undeliverable(&self) -> usize {
        self.undeliverable.load(Ordering::Relaxed)
    }

    /// Set aside what no replica will store at `now`, retry one snapshot of
    /// the rest, then atomically discard only acknowledged and set-aside
    /// records. Returns the remaining backlog, including new arrivals.
    /// A cancelled pass may leave acknowledged records for the next pass.
    ///
    /// # Errors
    /// On compaction failure keep all remaining records and stop admission.
    pub async fn recover(
        self: &Arc<Self>,
        wal: &WalClient,
        now: UnixMillis,
    ) -> Result<usize, JournalError> {
        let mut cursor = self.recovery_cursor.lock().await;
        self.set_aside_undeliverable(now).await;
        // Reclaim acknowledged frames first. A disk failure closes admission,
        // but the WAL can still accept the signed records held in memory.
        let reclaim = self.compact_detached().await;
        let mut records: Vec<_> = self
            .pending
            .lock()
            .await
            .values()
            .map(|entry| entry.record.clone())
            .collect();
        // The snapshot is in digest order. A permanently refused prefix
        // must not consume every pass's consecutive failure budget.
        if let Some(last) = *cursor {
            let start = records.partition_point(|record| record.digest() <= last);
            records.rotate_left(start);
        }
        let mut consecutive_failures = 0usize;
        for record in records {
            *cursor = Some(record.digest());
            if let Ok(ack) = wal.append(&record).await {
                consecutive_failures = 0;
                self.acknowledge(&ack).await;
            } else {
                consecutive_failures = consecutive_failures.saturating_add(1);
                if consecutive_failures >= MAX_CONSECUTIVE_WAL_FAILURES {
                    break;
                }
            }
        }
        reclaim?;
        self.compact_detached().await
    }

    /// Moves every record a replica is certain to refuse at `now` into
    /// [`UNDELIVERABLE_DIR`]. A record leaves the pending index only after
    /// its file is durable, so a failure here loses nothing: the record
    /// stays in the journal and keeps its slot.
    ///
    /// The caller holds `recovery_cursor`, which makes this the only writer
    /// of the directory and of its count.
    async fn set_aside_undeliverable(self: &Arc<Self>, now: UnixMillis) {
        let expired: Vec<(Sha256Digest, Vec<u8>)> = self
            .pending
            .lock()
            .await
            .iter()
            .filter(|(_, entry)| entry.is_undeliverable(now))
            .map(|(digest, entry)| (*digest, entry.encoded.clone()))
            .collect();
        if expired.is_empty() {
            return;
        }
        let journal = self.clone();
        // File I/O runs off the reactor, and detached so that cancelling the
        // caller cannot stop between a durable file and its count.
        let written = tokio::task::spawn_blocking(move || {
            let mut moved = Vec::with_capacity(expired.len());
            // An operator archives the files as each operation is resolved, and
            // nothing tells this process. The directory is counted again on
            // every pass, so that archiving gives the room back without a
            // restart. A directory that cannot be read keeps the last count.
            let directory = match open_undeliverable(&journal.undeliverable_dir) {
                Ok((directory, held)) => {
                    journal.undeliverable.store(held, Ordering::Relaxed);
                    directory
                }
                Err(error) => {
                    tracing::error!(
                        %error,
                        "could not count the undeliverable directory; the last count stands"
                    );
                    return Vec::new();
                }
            };
            for (digest, encoded) in expired {
                if journal.undeliverable.load(Ordering::Relaxed) >= MAX_UNDELIVERABLE {
                    tracing::error!(
                        limit = MAX_UNDELIVERABLE,
                        "the undeliverable directory is full; archive it, the journal is filling"
                    );
                    break;
                }
                match write_undeliverable(&directory, &digest, &encoded) {
                    Ok(new) => {
                        if new {
                            journal.undeliverable.fetch_add(1, Ordering::Relaxed);
                        }
                        // The digest is a hash and safe to log; it names the
                        // file an operator resolves the operation with.
                        tracing::error!(
                            digest = %digest.to_hex(),
                            "a signed outcome is too old for the log and was set aside; \
                             resolve its operation"
                        );
                        moved.push(digest);
                    }
                    Err(error) => {
                        tracing::error!(
                            %error,
                            digest = %digest.to_hex(),
                            "could not set an undeliverable outcome aside; it stays journaled"
                        );
                        break;
                    }
                }
            }
            moved
        })
        .await;
        let Ok(moved) = written else {
            tracing::error!("the task that sets undeliverable outcomes aside failed");
            return;
        };
        let mut pending = self.pending.lock().await;
        for digest in moved {
            pending.remove(&digest);
        }
    }

    async fn compact_detached(self: &Arc<Self>) -> Result<usize, JournalError> {
        let journal = self.clone();
        // Cancellation must not return permits before the new generation
        // commits, nor leave a queued replace racing the next append.
        tokio::spawn(async move {
            let result = journal.compact().await;
            if result.is_err() {
                journal.capacity.close();
            }
            result
        })
        .await
        .map_err(|_| {
            self.capacity.close();
            JournalError::Log(LogError::Closed)
        })?
    }

    async fn acknowledge(&self, ack: &Durable) {
        self.pending.lock().await.remove(&ack.digest());
    }

    async fn compact(&self) -> Result<usize, JournalError> {
        let _exclusive = self.generation.write().await;
        let pending = self.pending.lock().await;
        let used = usize::try_from(self.log.last_seq()).map_err(|_| JournalError::Capacity)?;
        let freed = used.saturating_sub(pending.len());
        if freed != 0 {
            let keep = pending
                .values()
                .map(|entry| entry.encoded.clone())
                .collect();
            self.log.replace_with(keep).await?;
            self.capacity.add_permits(freed);
        }
        Ok(pending.len())
    }

    async fn stage(
        &self,
        permit: OwnedSemaphorePermit,
        record: WalRecord,
    ) -> Result<(), JournalError> {
        let time = {
            let roots = self.roots.read().map_err(|_| JournalError::Invalid)?;
            verify(&record, &roots, &self.writer)?
        };
        let encoded = encode(&record)?;
        let _generation = self.generation.read().await;
        self.log.append(encoded.clone()).await?;
        // The frame now owns the permit, including across a restart.
        permit.forget();
        self.pending.lock().await.insert(
            record.digest(),
            PendingEntry {
                record,
                encoded,
                time,
            },
        );
        Ok(())
    }
}

impl OutcomeSlot {
    /// Stage a signed outcome for recovery without waiting for a WAL quorum.
    /// This lets the recorder retain a `not_sent` close for a minority intent
    /// without waiting through a second WAL deadline on the refusal path.
    /// A local failure is logged and stops subsequent admission. Staging
    /// alone never proves that the outcome reached a quorum.
    pub async fn defer(self, record: &WalRecord) {
        let Self { journal, permit } = self;
        let staging = journal.clone();
        let copy = record.clone();
        let staged = tokio::spawn(async move {
            if let Err(error) = staging.stage(permit, copy).await {
                staging.capacity.close();
                tracing::error!(
                    %error,
                    "local outcome staging failed; admission stopped, reconcile with backend"
                );
            }
        })
        .await;
        if let Err(error) = staged {
            journal.capacity.close();
            tracing::error!(%error, "outcome staging task failed; reconcile with backend");
        }
    }

    /// Persist a signed outcome before the first remote attempt. If storage
    /// fails after the backend has acted, still attempt the remote quorum and
    /// stop subsequent admissions. Only a remote quorum yields [`Durable`].
    ///
    /// # Errors
    /// Returns the quorum failure, whether or not local staging succeeded.
    pub async fn append(
        self,
        wal: &WalClient,
        record: &WalRecord,
    ) -> Result<Durable, crate::WalError> {
        let journal = self.journal.clone();
        self.defer(record).await;
        let ack = wal.append(record).await?;
        journal.acknowledge(&ack).await;
        Ok(ack)
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    use super::*;

    fn digest(byte: u8) -> Sha256Digest {
        Sha256Digest::from_bytes([byte; 32])
    }

    #[test]
    fn an_existing_directory_must_be_private_and_not_a_link() {
        let root = tempfile::tempdir().expect("temp dir");
        let loose = root.path().join("loose");
        fs::create_dir(&loose).expect("dir");
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).expect("mode");
        let error = open_undeliverable(&loose).expect_err("group-readable directory");
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);

        let linked = root.path().join("linked");
        let real = root.path().join("real");
        fs::create_dir(&real).expect("dir");
        symlink(&real, &linked).expect("symlink");
        assert!(open_undeliverable(&linked).is_err());

        let private = root.path().join(UNDELIVERABLE_DIR);
        let (directory, count) = open_undeliverable(&private).expect("private directory");
        assert_eq!(count, 0);
        let mode = directory.metadata().expect("metadata").mode() & 0o777;
        assert_eq!(mode, 0o700);
    }

    #[test]
    fn a_temp_name_that_is_a_symlink_is_not_followed() {
        let root = tempfile::tempdir().expect("temp dir");
        let dir = root.path().join(UNDELIVERABLE_DIR);
        let (directory, _) = open_undeliverable(&dir).expect("directory");
        let outside = root.path().join("outside");
        fs::write(&outside, b"keep").expect("outside");
        let digest = digest(0xAB);
        let temporary = dir.join(format!("{}{UNDELIVERABLE_SUFFIX}.tmp", digest.to_hex()));
        symlink(&outside, &temporary).expect("temp symlink");

        let created = write_undeliverable(&directory, &digest, b"signed-envelope")
            .expect("the link is unlinked, not followed");
        assert!(created);
        assert_eq!(fs::read(&outside).expect("outside"), b"keep");
        let stored = dir.join(undeliverable_name(&digest));
        assert_eq!(fs::read(&stored).expect("record"), b"signed-envelope");
        let mode = fs::symlink_metadata(&stored).expect("metadata").mode() & 0o777;
        assert_eq!(mode, 0o600);
        // The same digest on the next pass is the file just written, not a second copy.
        assert!(!write_undeliverable(&directory, &digest, b"signed-envelope").expect("exists"));
        assert!(write_undeliverable(&directory, &digest, b"other").is_err());
        assert_eq!(fs::read(&stored).expect("record"), b"signed-envelope");
    }
    #[test]
    fn a_visible_archive_still_needs_a_successful_directory_sync() {
        let dir = tempfile::tempdir().unwrap();
        let directory = File::open(dir.path()).unwrap();
        let digest = Sha256Digest::from_bytes([7; 32]);
        for _ in 0..2 {
            let error = archive_record(&directory, &digest, b"signed", |_| {
                Err(io::Error::other("directory sync failed"))
            })
            .unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::Other);
            assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        }
        assert!(!write_undeliverable(&directory, &digest, b"signed").unwrap());
    }

    #[test]
    fn a_mismatched_archive_cannot_replace_the_journal_evidence() {
        let dir = tempfile::tempdir().unwrap();
        let directory = File::open(dir.path()).unwrap();
        let digest = Sha256Digest::from_bytes([8; 32]);
        assert!(write_undeliverable(&directory, &digest, b"first").unwrap());
        let error = write_undeliverable(&directory, &digest, b"other").unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            fs::read(dir.path().join(undeliverable_name(&digest))).unwrap(),
            b"first"
        );
    }
}
