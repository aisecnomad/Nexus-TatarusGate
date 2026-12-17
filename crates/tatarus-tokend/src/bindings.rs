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
//! A change is appended while the service's lock is still held by the mint that made it, and
//! the mint is withdrawn if the append fails. No other request can therefore be admitted by a
//! binding that is not on disk. The wait is one disk synchronisation, for the first mint of a
//! pod and for no later one.
//!
//! # Failure
//!
//! A failed write poisons the log (see `tatarus_wal::framed`), and from then on this process
//! refuses every mint, the same as for a revocation checkpoint it cannot write: memory may
//! hold a binding the disk does not, and a token must not rest on it. A restart reads what is
//! really on disk. A journal that cannot be read, or whose records contradict each other,
//! stops the process from starting; the operator must not delete it to get past that, since
//! an empty journal is every pod unbound.

use std::future::Future;
use std::path::Path;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, Wake, Waker};
use std::thread::{self, Thread};

use serde::{Deserialize, Serialize};
use tatarus_token_service::{PodBindingChange, TokenService};
use tatarus_wal::framed::{OsSegments, SegmentOpener};
use tatarus_wal::{FramedLog, FramedLogOptions, LogError};

/// The directory of the journal under the service's state directory.
pub const POD_BINDINGS_DIR: &str = "pod-bindings";

/// The largest record. A change names two SPIFFE IDs at most, a pod and a transaction.
const MAX_RECORD_BYTES: usize = 8 * 1024;
const MAX_SEGMENT_BYTES: u64 = 16 * 1024 * 1024;
const FORMAT: u8 = 1;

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

/// A change could not be made durable. The journal accepts nothing more until the process
/// restarts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a pod binding could not be made durable")]
pub struct PodBindingUnwritable;

/// The journal of one Token Service process.
pub struct PodBindingJournal {
    log: FramedLog,
    failed: AtomicBool,
}

impl std::fmt::Debug for PodBindingJournal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PodBindingJournal")
            .field("records", &self.log.last_seq())
            .field("failed", &self.has_failed())
            .finish()
    }
}

impl PodBindingJournal {
    /// Opens the journal in `dir`, creating it if it does not exist, applies every stored
    /// change to `service` in order, and has the service keep its later changes for
    /// [`PodBindingJournal::persist`]. Returns the journal and how many records it held.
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
                log,
                failed: AtomicBool::new(false),
            },
            report.records,
        ))
    }

    /// Whether a change could not be made durable since the journal was opened. While it is
    /// so, nothing may be minted.
    #[must_use]
    pub fn has_failed(&self) -> bool {
        self.failed.load(Ordering::Acquire) || self.log.is_poisoned()
    }

    /// Makes durable every change `service` made to its pod bindings since the last call.
    /// Call it with the service's lock held, before the lock is given up and before anything
    /// the change admitted is released. It waits for the disk when there is a change, and
    /// returns `Ok` at once when there is none, whatever happened before: a caller that mints
    /// asks [`PodBindingJournal::has_failed`] first.
    ///
    /// # Errors
    /// Returns [`PodBindingUnwritable`] when a change is not known to be on disk, because this
    /// write failed or an earlier one did. The changes are dropped: the caller withdraws what
    /// it minted, and the journal stays failed.
    pub fn persist(&self, service: &mut TokenService) -> Result<(), PodBindingUnwritable> {
        let changes = service.take_pod_binding_changes();
        if changes.is_empty() {
            return Ok(());
        }
        if self.has_failed() {
            return Err(PodBindingUnwritable);
        }
        for change in changes {
            let written = serde_json::to_vec(&Stored { v: FORMAT, change })
                .map_err(|_| LogError::Closed)
                .and_then(|record| wait(self.log.append(record)));
            if written.is_err() {
                self.failed.store(true, Ordering::Release);
                return Err(PodBindingUnwritable);
            }
        }
        Ok(())
    }
}

struct Unpark(Thread);

impl Wake for Unpark {
    fn wake(self: Arc<Self>) {
        self.0.unpark();
    }
}

/// Runs `future` to its end on this thread.
///
/// The log's writer is a thread of its own and answers through a channel, so the future needs
/// no runtime to make progress, and this may be called from inside one: the service's lock is
/// a blocking lock already, and the wait is one `fdatasync`.
fn wait<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    let waker = Waker::from(Arc::new(Unpark(thread::current())));
    let mut context = Context::from_waker(&waker);
    loop {
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => return output,
            // A spurious wake polls again; an `unpark` before this `park` is not lost.
            Poll::Pending => thread::park(),
        }
    }
}
