//! The pod binding journal: which pod of which agent is held for which tree or user, on disk
//! before any token that rests on the binding leaves the process.
//!
//! The Token Service refuses a mint that would have a pod under `PerTxnPod` or `SingleUser`
//! isolation serve a second tree or a second user, because the pod may still hold the first
//! one's state (`tatarus_token_service::PodBindingRecord`). The service keeps the bindings in
//! memory. Kept there alone, a restart would forget them, and the next root mint could bind a
//! pod that still holds one person's state to another person. Forgetting a live tree refuses
//! its next exchange; forgetting a binding admits a mint that must be refused. So this one
//! piece of state is made durable here, in the framed log of `tatarus-wal` (ADR 0017): a
//! checksummed, append-only directory that acknowledges a record only after `fdatasync`.
//!
//! # Order
//!
//! The mint applies the binding in memory, drops the service lock, and only then waits for
//! the disk. A separate gate serialises binding changes, including withdrawals. On the
//! multi-thread Tokio runtime, [`tokio::task::block_in_place`] lets other workers handle
//! health checks while the writer waits. No mint is admitted against a
//! binding whose write has not finished, because the gate is held until that write returns
//! or is handed to recovery, and a journal that is still uncertain refuses mints.
//!
//! # Failure
//!
//! A failed sync poisons the framed log, and from then on this process refuses every mint
//! until it is restarted over the disk. A sync that exceeds the configured write limit
//! does not: the mint is withheld, the journal is marked uncertain, and a recovery thread
//! waits for that sync without the service lock. When the sync lands, recovery writes the
//! release of the withheld mint and minting resumes. A journal that cannot be read at start,
//! or whose records contradict each other, stops the process from starting.
//!
//! # Bound
//!
//! The log is append-only until it holds [`COMPACT_AFTER_RECORDS`] more records than the
//! live bindings. It is then replaced with one record per live binding (`FramedLog::replace_with`).
//! After that, the directory holds the live set and not the history of releases.

use std::cell::Cell;
use std::future::Future;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use tatarus_token_service::{PodBindingChange, PodBindingRecord, TokenService};
use tatarus_wal::framed::{OsSegments, SegmentOpener};
use tatarus_wal::{FramedLog, FramedLogOptions, LogError};

/// The directory of the journal under the service's state directory.
pub const POD_BINDINGS_DIR: &str = "pod-bindings";

/// The largest record. A change names two SPIFFE IDs at most, a pod and a transaction.
const MAX_RECORD_BYTES: usize = 8 * 1024;
const MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;
const FORMAT: u8 = 1;
/// How long one change may wait for the disk on the mint that made it.
///
/// Past this the mint is withheld and recovery keeps waiting. The service lock is not held,
/// so the limit is not how long every other request is stuck.
const WRITE_LIMIT: Duration = Duration::from_secs(5);
/// How long one wait in the recovery thread parks before it looks again.
///
/// The thread keeps waiting until the sync returns or the log is poisoned. This is only
/// how often that wait is sliced, so a stuck disk does not need a restart to become a
/// refusal, and a disk that answers does not leave minting refused.
const RECOVERY_SLICE: Duration = Duration::from_secs(60);
/// Compact once the log has this many records more than the live bindings.
///
/// The compacted log is one `Bound` record per binding still held. Releases, and binds
/// that were withdrawn, are not kept.
pub const COMPACT_AFTER_RECORDS: u64 = 64;

/// One record of the journal.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    /// The format of the record. A record of another format is refused, not guessed at.
    v: u8,
    change: PodBindingChange,
}

/// Why the journal could not be opened. Each one stops the process from starting.
#[derive(Debug, thiserror::Error)]
pub enum PodBindingJournalError {
    /// The log could not be opened or is damaged.
    #[error("the pod binding journal cannot be opened: {0}")]
    Log(#[from] LogError),
    /// A record is not a pod binding change in a format this version reads.
    #[error("record {seq} of the pod binding journal cannot be read")]
    Unreadable {
        /// The sequence number of the record.
        seq: u64,
    },
    /// A record contradicts the ones before it.
    #[error("record {seq} of the pod binding journal conflicts with an earlier binding")]
    Conflict {
        /// The sequence number of the record.
        seq: u64,
    },
}

/// A change could not be made durable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a pod binding could not be made durable")]
pub struct PodBindingUnwritable;

/// Why a write stopped. A poison lasts until restart. A timeout is recovered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteStop {
    /// The framed log failed a sync and will not take another record.
    Poisoned,
    /// The sync did not finish within the write limit. Recovery owns it.
    TimedOut,
}

type AppendFuture = Pin<Box<dyn Future<Output = Result<u64, LogError>> + Send>>;

struct State {
    log: FramedLog,
    failed: AtomicBool,
    /// A sync is still in flight, or its release has not been written. Mints are refused.
    uncertain: AtomicBool,
    recovering: AtomicBool,
    inflight: Mutex<Option<AppendFuture>>,
    /// Records to append after the in-flight sync, oldest first. The release of a withheld
    /// mint is one of them.
    deferred: Mutex<Vec<Vec<u8>>>,
    write_limit: Mutex<Duration>,
    compact_after: AtomicU64,
    /// Serialises binding writes. Not the service mutex.
    gate: Mutex<()>,
}

/// The journal of one Token Service process.
pub struct PodBindingJournal {
    state: Arc<State>,
}

impl std::fmt::Debug for PodBindingJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PodBindingJournal")
            .field("records", &self.state.log.last_seq())
            .field("failed", &self.has_failed())
            .finish()
    }
}

impl PodBindingJournal {
    /// Opens the journal in `dir`, creating it if it does not exist, applies every stored
    /// change to `service` in order, and enables tracking of later changes for the
    /// endpoint to commit. Returns the journal and how many records it held.
    ///
    /// Call it once, before the service serves anything. It reads the disk and blocks.
    ///
    /// # Errors
    /// Returns [`PodBindingJournalError`] when the directory is open elsewhere, is accessible
    /// to others than its owner or is damaged, or when a record cannot be read or contradicts
    /// an earlier one. The service may then hold some of the bindings and must not serve.
    pub fn open(
        dir: &Path,
        service: &mut TokenService,
    ) -> Result<(Self, u64), PodBindingJournalError> {
        Self::open_with(dir, Arc::new(OsSegments), service)
    }

    /// As [`PodBindingJournal::open`], with files made by `opener`: a test supplies one whose
    /// writes fail on demand.
    ///
    /// # Errors
    /// As [`PodBindingJournal::open`].
    pub fn open_with(
        dir: &Path,
        opener: Arc<dyn SegmentOpener>,
        service: &mut TokenService,
    ) -> Result<(Self, u64), PodBindingJournalError> {
        let options = FramedLogOptions {
            max_segment_bytes: MAX_SEGMENT_BYTES,
            max_record_bytes: MAX_RECORD_BYTES,
        };
        let mut first_error = None;
        let (log, report) = FramedLog::open_with(dir, options, opener, &mut |seq, bytes| {
            if first_error.is_some() {
                return;
            }
            let stored = match serde_json::from_slice::<Stored>(bytes) {
                Ok(stored) if stored.v == FORMAT => stored,
                _ => {
                    first_error = Some(PodBindingJournalError::Unreadable { seq });
                    return;
                }
            };
            if service.restore_pod_binding(stored.change).is_err() {
                first_error = Some(PodBindingJournalError::Conflict { seq });
            }
        })?;
        if let Some(error) = first_error {
            return Err(error);
        }
        service.keep_pod_binding_changes();
        Ok((
            Self {
                state: Arc::new(State {
                    log,
                    failed: AtomicBool::new(false),
                    uncertain: AtomicBool::new(false),
                    recovering: AtomicBool::new(false),
                    inflight: Mutex::new(None),
                    deferred: Mutex::new(Vec::new()),
                    write_limit: Mutex::new(WRITE_LIMIT),
                    compact_after: AtomicU64::new(COMPACT_AFTER_RECORDS),
                    gate: Mutex::new(()),
                }),
            },
            report.records,
        ))
    }

    /// Sets how long one change may wait for the disk on the mint that made it, in place of
    /// five seconds. A test of a disk that stops answering sets it short.
    #[must_use]
    pub fn with_write_limit(self, limit: Duration) -> Self {
        *self
            .state
            .write_limit
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = limit;
        self
    }

    /// Compacts after this many records beyond the live bindings, in place of
    /// [`COMPACT_AFTER_RECORDS`]. A test of compaction sets it to zero.
    #[must_use]
    pub fn with_compact_after(self, extra: u64) -> Self {
        self.state.compact_after.store(extra, Ordering::Release);
        self
    }

    /// Whether a mint must be refused: the log is poisoned, or a sync has not been reconciled.
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.state.failed.load(Ordering::Acquire)
            || self.state.log.is_poisoned()
            || self.state.uncertain.load(Ordering::Acquire)
    }

    /// Acquire before the service mutex for every binding mutation. Drop the
    /// service mutex before I/O and hold this gate through append and compaction.
    pub(crate) fn lock_gate(&self) -> MutexGuard<'_, ()> {
        self.state
            .gate
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Appends `changes` and waits up to the write limit for each sync.
    ///
    /// Call it while holding [`Self::lock_gate`], and not while holding the service mutex.
    /// The calling thread blocks. On a tokio runtime, call it from [`block_off_worker`].
    ///
    /// # Errors
    /// [`WriteStop::Poisoned`] when the log failed. [`WriteStop::TimedOut`] when a sync did
    /// not finish in time: the journal is uncertain, the unfinished sync is kept, and any
    /// change not yet submitted is deferred. Call [`Self::defer`] with the release, drop the
    /// gate, then [`Self::spawn_recovery`].
    pub(crate) fn commit(&self, changes: Vec<PodBindingChange>) -> Result<(), WriteStop> {
        if changes.is_empty() {
            return Ok(());
        }
        if self.hard_failed() {
            return Err(WriteStop::Poisoned);
        }
        if self.state.uncertain.load(Ordering::Acquire) {
            self.defer(changes);
            return Err(WriteStop::TimedOut);
        }
        for (index, change) in changes.iter().enumerate() {
            let record = match encode(change) {
                Ok(record) => record,
                Err(()) => return Err(WriteStop::Poisoned),
            };
            if let Some(pending) = self.wait_append(record) {
                self.store_inflight(pending);
                self.defer_slice(changes.split_at(index.saturating_add(1)).1);
                return Err(WriteStop::TimedOut);
            }
            if self.hard_failed() {
                self.defer_slice(changes.split_at(index.saturating_add(1)).1);
                return Err(WriteStop::Poisoned);
            }
        }
        Ok(())
    }

    /// Keeps `changes` to be appended after the in-flight sync. Call it while holding the gate.
    pub(crate) fn defer(&self, changes: Vec<PodBindingChange>) {
        self.defer_slice(&changes);
    }

    /// Replaces the log with one record per live binding when the history is past the bound.
    ///
    /// Call it while holding the gate, after a commit that succeeded. A sync that does not
    /// finish in the write limit is left with the writer; the bind already committed stands.
    /// A failed replacement poisons the log, as every failed sync does.
    ///
    /// # Errors
    /// [`WriteStop::Poisoned`] when the replacement failed.
    pub(crate) fn maybe_compact(&self, live: &[PodBindingRecord]) -> Result<(), WriteStop> {
        let live_count = u64::try_from(live.len()).unwrap_or(u64::MAX);
        let extra = self.state.compact_after.load(Ordering::Acquire);
        if self.state.log.last_seq() <= live_count.saturating_add(extra) {
            return Ok(());
        }
        let mut records = Vec::with_capacity(live.len());
        for record in live {
            let encoded = encode(&PodBindingChange::Bound(record.clone()))
                .map_err(|()| WriteStop::Poisoned)?;
            records.push(encoded);
        }
        let mut fut: Pin<Box<dyn Future<Output = Result<(), LogError>> + Send>> =
            Box::pin(self.state.log.replace_with(records));
        match wait(fut.as_mut(), self.write_limit()) {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) => {
                self.state.failed.store(true, Ordering::Release);
                Err(WriteStop::Poisoned)
            }
            None => Ok(()),
        }
    }

    /// Starts the thread that finishes an uncertain sync. It does not hold the service lock.
    /// One thread runs at a time; a second call while it runs does nothing. A poisoned log
    /// is not recovered: the process has to restart.
    pub(crate) fn spawn_recovery(&self) {
        if self.hard_failed() {
            return;
        }
        if self
            .state
            .recovering
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            return;
        }
        let state = Arc::clone(&self.state);
        let spawned = thread::Builder::new()
            .name("pod-binding-recover".to_owned())
            .spawn(move || recover(state));
        if spawned.is_err() {
            self.state.recovering.store(false, Ordering::Release);
            tracing::error!("could not start pod binding recovery; the next mint will try again");
        }
    }

    fn hard_failed(&self) -> bool {
        self.state.failed.load(Ordering::Acquire) || self.state.log.is_poisoned()
    }

    fn write_limit(&self) -> Duration {
        *self
            .state
            .write_limit
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Waits for one append. `Some` is a sync that did not finish; the future must be kept.
    /// `None` is a finished append, successful or poisoned (`hard_failed` says which).
    fn wait_append(&self, record: Vec<u8>) -> Option<AppendFuture> {
        // Own a log handle so the future can move to the recovery thread.
        let log = self.state.log.clone();
        let mut fut: AppendFuture = Box::pin(async move { log.append(record).await });
        match wait(fut.as_mut(), self.write_limit()) {
            Some(Ok(_)) => None,
            Some(Err(_)) => {
                self.state.failed.store(true, Ordering::Release);
                None
            }
            None => Some(fut),
        }
    }

    fn store_inflight(&self, fut: AppendFuture) {
        let mut slot = self
            .state
            .inflight
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        *slot = Some(fut);
        self.state.uncertain.store(true, Ordering::Release);
    }

    fn defer_slice(&self, changes: &[PodBindingChange]) {
        if changes.is_empty() {
            return;
        }
        let mut deferred = self
            .state
            .deferred
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        for change in changes {
            if let Ok(record) = encode(change) {
                deferred.push(record);
            }
        }
    }
}

thread_local! {
    static OFF_WORKER: Cell<bool> = const { Cell::new(false) };
}

struct ClearOffWorker;

impl Drop for ClearOffWorker {
    fn drop(&mut self) {
        OFF_WORKER.with(|flag| flag.set(false));
    }
}

/// Runs `work` where a blocking wait is allowed.
///
/// On a multi-thread tokio runtime the call is [`tokio::task::block_in_place`], so the
/// runtime replaces the worker for the duration and the wait does not park one. A
/// current-thread runtime refuses `block_in_place`; the wait needs no runtime, so it
/// runs on a thread of its own. Off a runtime, and when already inside this call,
/// `work` runs on this thread.
pub(crate) fn block_off_worker<R: Send>(work: impl FnOnce() -> R + Send) -> R {
    if tokio::runtime::Handle::try_current().is_err() || OFF_WORKER.with(Cell::get) {
        return work();
    }
    if tokio::runtime::Handle::current().runtime_flavor()
        == tokio::runtime::RuntimeFlavor::CurrentThread
    {
        return std::thread::scope(|scope| {
            let handle = scope.spawn(work);
            match handle.join() {
                Ok(value) => value,
                Err(payload) => std::panic::resume_unwind(payload),
            }
        });
    }
    tokio::task::block_in_place(|| {
        OFF_WORKER.with(|flag| flag.set(true));
        let _clear = ClearOffWorker;
        work()
    })
}

fn encode(change: &PodBindingChange) -> Result<Vec<u8>, ()> {
    serde_json::to_vec(&Stored {
        v: FORMAT,
        change: change.clone(),
    })
    .map_err(|_| ())
}

fn recover(state: Arc<State>) {
    loop {
        if state.failed.load(Ordering::Acquire) || state.log.is_poisoned() {
            state.failed.store(true, Ordering::Release);
            state.uncertain.store(false, Ordering::Release);
            state.recovering.store(false, Ordering::Release);
            return;
        }
        let pending = {
            let _gate = state.gate.lock().unwrap_or_else(PoisonError::into_inner);
            state
                .inflight
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .take()
        };
        if let Some(mut fut) = pending {
            let limit = *state
                .write_limit
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            // The slice is the recovery wait, at least the mint's limit, so a test that
            // shortens the mint limit still observes the sync once the disk answers.
            let limit = limit.max(RECOVERY_SLICE);
            match wait(fut.as_mut(), limit) {
                Some(Ok(_)) => {}
                Some(Err(_)) => {
                    state.failed.store(true, Ordering::Release);
                    state.uncertain.store(false, Ordering::Release);
                    state.recovering.store(false, Ordering::Release);
                    return;
                }
                None => {
                    let _gate = state.gate.lock().unwrap_or_else(PoisonError::into_inner);
                    let mut slot = state
                        .inflight
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner);
                    if slot.is_none() {
                        *slot = Some(fut);
                    }
                    continue;
                }
            }
            continue;
        }
        let next = {
            let _gate = state.gate.lock().unwrap_or_else(PoisonError::into_inner);
            let mut deferred = state
                .deferred
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if deferred.is_empty() {
                state.uncertain.store(false, Ordering::Release);
                state.recovering.store(false, Ordering::Release);
                return;
            }
            deferred.remove(0)
        };
        let log = state.log.clone();
        let mut fut: AppendFuture = Box::pin(async move { log.append(next).await });
        let limit = *state
            .write_limit
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match wait(fut.as_mut(), limit) {
            Some(Ok(_)) => {}
            Some(Err(_)) => {
                state.failed.store(true, Ordering::Release);
                state.uncertain.store(false, Ordering::Release);
                state.recovering.store(false, Ordering::Release);
                return;
            }
            None => {
                let _gate = state.gate.lock().unwrap_or_else(PoisonError::into_inner);
                *state
                    .inflight
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner) = Some(fut);
                state.uncertain.store(true, Ordering::Release);
            }
        }
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Polls `future` until it is ready or `limit` has passed.
///
/// The log's writer is a thread of its own and answers through a channel, so the future
/// needs no runtime. Call it from [`block_off_worker`] or from the recovery thread, never
/// from a tokio worker that holds the service mutex.
fn wait<T>(future: Pin<&mut (dyn Future<Output = T> + Send)>, limit: Duration) -> Option<T> {
    // This local poll loop cannot yield its enclosing task to replenish Tokio's
    // cooperative budget. Only the writer's acknowledgement may suspend it.
    let mut future = std::pin::pin!(tokio::task::unconstrained(future));
    let deadline = Instant::now().checked_add(limit);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        if let Poll::Ready(output) = future.as_mut().poll(&mut context) {
            return Some(output);
        }
        match deadline.and_then(|deadline| deadline.checked_duration_since(Instant::now())) {
            Some(left) if !left.is_zero() => thread::park_timeout(left),
            _ => return None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_ready_sync_is_observed_even_after_the_task_exhausts_its_budget() {
        // Run as a spawned task, since the outer runtime driver has no budget.
        let result = tokio::spawn(async {
            let (reply, answer) = tokio::sync::oneshot::channel();
            assert!(reply.send(42_u64).is_ok());
            while tokio::task::coop::has_budget_remaining() {
                tokio::task::consume_budget().await;
            }
            let mut answer = std::pin::pin!(answer);
            wait(answer.as_mut(), Duration::ZERO)
        })
        .await;
        assert!(matches!(result, Ok(Some(Ok(42)))));
    }
}
