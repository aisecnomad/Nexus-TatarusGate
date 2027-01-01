//! The spool handle, the request path's recorder, the state the threads
//! share, and the monitor.

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tatarus_audit_ledger::{MAX_RECEIPT_CLOCK_SKEW, NodeInstanceId, ReceiptBody};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Clock, UnixMillis};
use tatarus_crypto::aead::SealingKey;
use tatarus_crypto::{SignatureAlgorithm, Signer};

use crate::format::{ChainState, Entry};
use crate::shipper::Shipper;
use crate::store::{
    Directory, Mode, Recovered, Segment, SegmentReader, compact, create_segment, recover,
    remove_segment, reopen_for_append,
};
use crate::writer::{Command, Writer};
use crate::{
    Admission, FillLevel, LedgerLink, LedgerState, MAX_SEGMENT_BYTES, MIN_SEGMENT_BYTES, Position,
    RecordError, ShutdownReport, SpoolAlert, SpoolConfig, SpoolError, SpoolObserver, SpoolStatus,
    Spooled,
};

/// The largest receipt body, as canonical JSON, the spool takes. Its signed
/// envelope then stays within what the ledger accepts.
const MAX_RECEIPT_BYTES: usize = 16 * 1024;
/// How often the monitor looks at the fill.
const MONITOR_WAIT: Duration = Duration::from_millis(20);
/// The most entries the shipper reads in one batch.
const SHIP_BATCH: usize = 512;

/// How the spool is being stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StopRequest {
    /// Deliver everything, then close the stream, by the deadline.
    Flush {
        /// When the shipper gives up.
        deadline: Instant,
    },
    /// Stop now. The ledger sees the stream end without a flush.
    Abandon,
}

/// What the threads publish to each other, under one lock.
#[derive(Debug)]
pub(crate) struct Published {
    /// The segments, oldest first; the writer appends to the last.
    pub(crate) segments: VecDeque<Segment>,
    /// Receipts written and synchronised: the chain's length.
    pub(crate) receipts: u64,
    /// Checkpoints written and synchronised.
    pub(crate) checkpoints: u64,
    /// The writer has written its last entry.
    pub(crate) writer_done: bool,
    /// Receipts accepted that will never be written.
    pub(crate) lost: u64,
    /// Where the ledger's copy ended when the shipper last knew.
    pub(crate) delivered: Position,
    /// Every entry up to this index is held by the ledger or is a header.
    pub(crate) acked_index: u64,
    /// Where the shipper stands.
    pub(crate) ledger: LedgerState,
    /// The chain after the writer's last entry, once it has stopped.
    pub(crate) end: Option<ChainState>,
    /// The stream was closed as flushed.
    pub(crate) closed: bool,
    /// The shipper has stopped.
    pub(crate) shipper_done: bool,
    /// How the spool is being stopped, once it is.
    pub(crate) stop: Option<StopRequest>,
}

impl Published {
    /// The index of the last durable entry.
    pub(crate) fn last_index(&self) -> u64 {
        self.segments.back().map_or(0, |segment| segment.last_index)
    }

    /// Adds a segment the writer started.
    pub(crate) fn push(&mut self, segment: Segment) {
        self.segments.push_back(segment);
    }
}

/// The state the request path, the writer, the shipper and the monitor
/// share.
#[derive(Debug)]
pub(crate) struct Shared {
    pub(crate) stream: NodeInstanceId,
    capacity: u64,
    max_queued: u64,
    /// Receipts are taken. Cleared once, when the spool stops or fails.
    pub(crate) accepting: AtomicBool,
    /// The writer failed.
    pub(crate) failed: AtomicBool,
    /// Receipts accepted and not yet written, plus entries the ledger does
    /// not yet hold.
    fill: AtomicU64,
    /// Receipts accepted and not yet written.
    pub(crate) queued: AtomicU64,
    published: Mutex<Published>,
    changed: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, Published> {
        // No code that holds the lock panics; if one ever did, the state it
        // left is still the best there is.
        self.published
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    /// Changes the published state and wakes every waiter.
    pub(crate) fn publish<T>(&self, change: impl FnOnce(&mut Published) -> T) -> T {
        let result = change(&mut self.lock());
        self.changed.notify_all();
        result
    }

    /// Reads the published state.
    pub(crate) fn read<T>(&self, look: impl FnOnce(&Published) -> T) -> T {
        look(&self.lock())
    }

    /// Waits until anything is published, or `timeout`.
    pub(crate) fn wait_any(&self, timeout: Duration) {
        let guard = self.lock();
        drop(
            self.changed
                .wait_timeout(guard, timeout)
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// Waits until `done` holds, or `timeout`.
    pub(crate) fn wait_until(&self, timeout: Duration, done: impl Fn(&Published) -> bool) {
        let guard = self.lock();
        drop(
            self.changed
                .wait_timeout_while(guard, timeout, |published| !done(published))
                .unwrap_or_else(PoisonError::into_inner),
        );
    }

    /// How the spool is being stopped, if it is.
    pub(crate) fn stop_request(&self) -> Option<StopRequest> {
        self.read(|published| published.stop)
    }

    /// Records where the shipper stands and returns where it stood.
    pub(crate) fn set_ledger(&self, state: LedgerState) -> LedgerState {
        self.publish(|published| std::mem::replace(&mut published.ledger, state))
    }

    /// Takes a place in the spool, if one is free.
    pub(crate) fn reserve_fill(&self) -> bool {
        reserve(&self.fill, self.capacity)
    }

    /// Takes the one place beyond the capacity that the final checkpoint
    /// may have: a full spool still closes with its chain's end covered.
    pub(crate) fn reserve_final(&self) -> bool {
        reserve(&self.fill, self.capacity.saturating_add(1))
    }

    /// Records that a thread ended without saying so: it panicked. The
    /// writer's end takes receipts no more.
    pub(crate) fn thread_gone(&self, writer: bool) {
        let ended = self.publish(|published| {
            let flag = if writer {
                &mut published.writer_done
            } else {
                &mut published.shipper_done
            };
            std::mem::replace(flag, true)
        });
        if writer && !ended {
            self.failed.store(true, Ordering::SeqCst);
            self.accepting.store(false, Ordering::SeqCst);
        }
    }

    /// Frees `count` places.
    pub(crate) fn release_fill(&self, count: u64) {
        release(&self.fill, count);
    }

    /// Counts `count` receipts as no longer queued.
    pub(crate) fn finish_queued(&self, count: u64) {
        release(&self.queued, count);
    }

    fn fill(&self) -> u64 {
        self.fill.load(Ordering::SeqCst)
    }

    fn level(&self) -> FillLevel {
        FillLevel::of(self.fill(), self.capacity)
    }
}

/// Takes one from what is left under `limit`, if anything is.
fn reserve(counter: &AtomicU64, limit: u64) -> bool {
    let mut taken = counter.load(Ordering::SeqCst);
    loop {
        if taken >= limit {
            return false;
        }
        match counter.compare_exchange_weak(
            taken,
            taken.saturating_add(1),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return true,
            Err(now) => taken = now,
        }
    }
}

/// Gives `count` back.
fn release(counter: &AtomicU64, count: u64) {
    let mut taken = counter.load(Ordering::SeqCst);
    loop {
        match counter.compare_exchange_weak(
            taken,
            taken.saturating_sub(count),
            Ordering::SeqCst,
            Ordering::SeqCst,
        ) {
            Ok(_) => return,
            Err(now) => taken = now,
        }
    }
}

/// A running spool. Dropping it stops the spool without a flush; call
/// [`Spool::shutdown`] to flush.
#[derive(Debug)]
pub struct Spool {
    shared: Arc<Shared>,
    dir: Arc<Directory>,
    key: Arc<SealingKey>,
    commands: Sender<Command>,
    clock: Arc<dyn Clock>,
    opened_at: UnixMillis,
    retry_after_secs: u32,
    threads: Vec<JoinHandle<()>>,
}

impl Spool {
    /// Opens the spool in `config.directory`, creating it if needed,
    /// recovers what a crash left, and starts the writer, the shipper and the
    /// monitor.
    ///
    /// `key` seals every entry: give the same key each time this node opens
    /// its spool. `signer` is the node's enrolled Ed25519 audit key; enrol it
    /// before opening the spool, since a receipt dated before the spool opened
    /// is refused. `link` is the node's stream to the Audit Ledger.
    ///
    /// A spool that holds entries signed by an earlier audit key opens only if
    /// the ledger already holds every one of them, which it asks the link once;
    /// those entries are then dropped and the chain continues under `signer`.
    /// Otherwise it fails with [`SpoolError::Backlog`]: read the spool with
    /// [`read_spool`] and give the receipts to the ledger's gap recovery first.
    ///
    /// # Errors
    /// [`SpoolError`] when the configuration is out of range, the directory is
    /// unsafe or in use, the spool does not open under `key`, it is damaged,
    /// it holds entries of another audit key that the ledger does not hold
    /// ([`SpoolError::Backlog`]), or a thread cannot start.
    pub fn open(
        config: SpoolConfig,
        key: SealingKey,
        signer: Arc<dyn Signer>,
        clock: Arc<dyn Clock>,
        mut link: Box<dyn LedgerLink>,
        observer: Arc<dyn SpoolObserver>,
    ) -> Result<Self, SpoolError> {
        check_config(&config)?;
        if signer.algorithm() != SignatureAlgorithm::Ed25519 {
            return Err(SpoolError::InvalidConfig("the audit key must be Ed25519"));
        }
        let signer_id = signer.key_id();
        let dir = Directory::open(&config.directory, true)?;
        let Recovered {
            mut segments,
            mut chain,
        } = recover(&dir, &config.stream, &key, Mode::Repair(&signer_id))?;
        let backlog: u64 = segments
            .iter()
            .filter(|segment| segment.signer != signer_id)
            .map(Segment::entries)
            .fold(0, u64::saturating_add);
        if backlog > 0 {
            // After an operator has recovered the ledger's gap from this
            // spool, or the shipper already delivered every retired-key entry
            // before a live key rotation (`SIGHUP`), the ledger holds every
            // receipt the retired key signed. Any trailing segments already
            // signed by `signer_id` that the ledger does not yet hold must be
            // kept and shipped rather than falsely triggering `Backlog` or
            // being wiped by full compaction.
            let split = segments
                .iter()
                .rposition(|segment| segment.signer != signer_id)
                .and_then(|idx| idx.checked_add(1))
                .ok_or(SpoolError::Gap)?;
            let (retired_receipts, retired_checkpoints) = segments
                .get(split.saturating_sub(1))
                .map(|segment| (segment.end_receipts, segment.end_checkpoints))
                .ok_or(SpoolError::Gap)?;
            let held = link
                .position()
                .map_err(|_| SpoolError::LedgerUnavailable { entries: backlog })?;
            if held.receipts > chain.receipts() {
                return Err(SpoolError::Diverged {
                    ledger_receipts: held.receipts,
                    spool_receipts: chain.receipts(),
                });
            }
            if held.checkpoints > chain.checkpoints() {
                return Err(SpoolError::CheckpointsAhead {
                    ledger_checkpoints: held.checkpoints,
                    spool_checkpoints: chain.checkpoints(),
                });
            }
            if held.receipts < retired_receipts {
                return Err(SpoolError::Backlog { entries: backlog });
            }
            if held.receipts == chain.receipts() {
                chain.resume_checkpoints(held.checkpoints, clock.now());
                if let Some(only) =
                    compact(&dir, &config.stream, &key, &signer_id, &segments, &chain)?
                {
                    segments = vec![only];
                }
            } else {
                if held.checkpoints < retired_checkpoints {
                    return Err(SpoolError::Backlog { entries: backlog });
                }
                for old in segments.get(..split).unwrap_or_default() {
                    remove_segment(&dir, old)?;
                }
                segments.drain(..split);
            }
        }

        // A new key writes in a segment of its own.
        let last = segments.last().cloned().ok_or(SpoolError::Gap)?;
        let (file, active) = if last.signer == signer_id {
            (reopen_for_append(&dir, &last)?, last)
        } else {
            let first_index = last.last_index.checked_add(1).ok_or(SpoolError::Gap)?;
            let (file, segment) =
                create_segment(&dir, &config.stream, &key, &signer_id, first_index, &chain)?;
            segments.push(segment.clone());
            (file, segment)
        };

        let entries: u64 = segments
            .iter()
            .map(Segment::entries)
            .fold(0, u64::saturating_add);
        let acked_index = segments.first().map_or(0, |oldest| oldest.first_index);
        let shared = Arc::new(Shared {
            stream: config.stream.clone(),
            capacity: config.capacity,
            max_queued: config.max_queued,
            accepting: AtomicBool::new(true),
            failed: AtomicBool::new(false),
            // What the ledger holds is not known until the shipper asks; until
            // then every entry counts.
            fill: AtomicU64::new(entries),
            queued: AtomicU64::new(0),
            published: Mutex::new(Published {
                receipts: chain.receipts(),
                checkpoints: chain.checkpoints(),
                segments: segments.into(),
                writer_done: false,
                end: None,
                lost: 0,
                delivered: Position::default(),
                acked_index,
                ledger: LedgerState::Connecting,
                closed: false,
                shipper_done: false,
                stop: None,
            }),
            changed: Condvar::new(),
        });
        let dir = Arc::new(dir);
        let key = Arc::new(key);
        let opened_at = clock.now();
        let (commands, received) = mpsc::channel();

        let writer = Writer {
            shared: Arc::clone(&shared),
            dir: Arc::clone(&dir),
            key: Arc::clone(&key),
            signer,
            clock: Arc::clone(&clock),
            observer: Arc::clone(&observer),
            commands: received,
            chain,
            file,
            active,
            opened_at,
            segment_bytes: config.segment_bytes,
            batch_receipts: config.batch_receipts,
        };
        let shipper = Shipper {
            shared: Arc::clone(&shared),
            dir: Arc::clone(&dir),
            key: Arc::clone(&key),
            link,
            observer: Arc::clone(&observer),
            batch_entries: SHIP_BATCH,
        };
        let mut spool = Self {
            shared: Arc::clone(&shared),
            dir,
            key,
            commands,
            clock,
            opened_at,
            retry_after_secs: retry_after_secs(config.retry_after),
            threads: Vec::new(),
        };
        // A thread that panics (in the signer, the link or the observer,
        // which the node supplies) still marks its end, so that `shutdown`
        // and `Drop` return.
        let writer_gone = Gone {
            shared: Arc::clone(&writer.shared),
            writer: true,
        };
        spool.spawn("tatarus-spool-writer", move || {
            let _gone = writer_gone;
            writer.run();
        })?;
        let shipper_gone = Gone {
            shared: Arc::clone(&shipper.shared),
            writer: false,
        };
        spool.spawn("tatarus-spool-shipper", move || {
            let _gone = shipper_gone;
            shipper.run();
        })?;
        spool.spawn("tatarus-spool-monitor", move || {
            monitor(&shared, &*observer)
        })?;
        Ok(spool)
    }

    fn spawn(&mut self, name: &str, run: impl FnOnce() + Send + 'static) -> Result<(), SpoolError> {
        let started = thread::Builder::new().name(name.to_owned()).spawn(run);
        match started {
            Ok(handle) => {
                self.threads.push(handle);
                Ok(())
            }
            Err(_) => {
                // Whatever started is stopped by `Drop`.
                Err(SpoolError::Thread)
            }
        }
    }

    /// A handle for the request path. Cheap to clone.
    #[must_use]
    pub fn recorder(&self) -> Recorder {
        Recorder {
            shared: Arc::clone(&self.shared),
            commands: self.commands.clone(),
            clock: Arc::clone(&self.clock),
            opened_at: self.opened_at,
            retry_after_secs: self.retry_after_secs,
        }
    }

    /// Queues a change of the spool's audit signing key on the writer thread.
    /// Success confirms enqueueing. A later writer failure stops admission
    /// and raises [`SpoolAlert::WriterFailed`].
    ///
    /// Receipts already queued are sealed under the previous key; the writer
    /// then switches to `next` and opens a fresh segment whose header records
    /// `next.key_id()` so every DSSE envelope carries the matching key ID and
    /// signature from a single immutable signer.
    ///
    /// # Errors
    /// [`SpoolError::InvalidConfig`] when `next` is not Ed25519, or
    /// [`SpoolError::Thread`] when the writer has stopped or failed.
    pub fn rotate_signer(&self, next: Arc<dyn Signer>) -> Result<(), SpoolError> {
        rotate_signer(&self.shared, &self.commands, next)
    }

    /// A snapshot of the spool.
    #[must_use]
    pub fn status(&self) -> SpoolStatus {
        let fill = self.shared.fill();
        self.shared.read(|published| SpoolStatus {
            fill,
            capacity: self.shared.capacity,
            level: FillLevel::of(fill, self.shared.capacity),
            receipts: published.receipts,
            checkpoints: published.checkpoints,
            delivered: published.delivered,
            lost: published.lost,
            ledger: published.ledger.clone(),
        })
    }

    /// Reads every durable entry still in the spool, oldest first: what the
    /// ledger may not yet hold (`RMP-016`).
    ///
    /// # Errors
    /// [`SpoolError`] when a segment cannot be read.
    pub fn read_spooled(&self) -> Result<Vec<Spooled>, SpoolError> {
        let segments: Vec<Segment> = self
            .shared
            .read(|published| published.segments.iter().cloned().collect());
        let mut spooled = Vec::new();
        for segment in &segments {
            match read_segment(
                &self.dir,
                segment,
                &self.shared.stream,
                &self.key,
                &mut spooled,
            ) {
                Ok(()) => {}
                // Delivered and deleted while it was being read.
                Err(SpoolError::Io { source, .. })
                    if source.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        Ok(spooled)
    }

    /// Stops the spool gracefully (`OBS-064`): takes no more receipts, writes
    /// those accepted and a final checkpoint, delivers everything and only
    /// then closes the stream as flushed. Gives up delivering after
    /// `deadline`; the ledger then sees an unflushed end (`OBS-065`) and the
    /// spool keeps what it did not deliver.
    ///
    /// The deadline applies to delivery. The shipper checks it between
    /// bounded [`LedgerLink`] calls. Shutdown also waits for accepted writes
    /// and joins the writer, shipper and monitor. A successful flush triggers
    /// compaction. A stalled signer or disk can therefore block this call
    /// indefinitely (`RS13` in the known limits).
    #[must_use]
    pub fn shutdown(mut self, deadline: Duration) -> ShutdownReport {
        let deadline = Instant::now()
            .checked_add(deadline)
            .unwrap_or_else(Instant::now);
        self.stop(StopRequest::Flush { deadline });
        let fill = self.shared.fill();
        let report = self.shared.read(|published| ShutdownReport {
            flushed: published.closed,
            receipts: published.receipts,
            undelivered: fill,
            lost: published.lost,
        });
        if report.flushed {
            // Everything is delivered: keep only the chain's end, so that a
            // node that comes back with a new audit key can continue it.
            let _compacted = self.compact();
        }
        report
    }

    /// Stops taking receipts, tells the threads how to stop, and waits for
    /// them.
    fn stop(&mut self, how: StopRequest) {
        self.shared.accepting.store(false, Ordering::SeqCst);
        // The writer may have stopped already; then there is no one to tell.
        let _gone = self.commands.send(Command::Stop);
        self.shared.publish(|published| {
            if published.stop.is_none() {
                published.stop = Some(how);
            }
        });
        for handle in self.threads.drain(..) {
            // A thread that panicked has nothing more to give back.
            let _joined = handle.join();
        }
    }

    /// Replaces every segment by one that holds only the chain's end. Only
    /// after a flush: the ledger holds everything.
    fn compact(&self) -> Result<(), SpoolError> {
        let (segments, end) = self.shared.read(|published| {
            (
                published.segments.iter().cloned().collect::<Vec<Segment>>(),
                published.end.clone(),
            )
        });
        let (Some(last), Some(chain)) = (segments.last(), end) else {
            return Ok(());
        };
        let signer = last.signer.clone();
        compact(
            &self.dir,
            &self.shared.stream,
            &self.key,
            &signer,
            &segments,
            &chain,
        )
        .map(|_| ())
    }
}

impl Drop for Spool {
    fn drop(&mut self) {
        if !self.threads.is_empty() {
            self.stop(StopRequest::Abandon);
        }
    }
}

/// The request path's handle on the spool. Every method returns at once.
#[derive(Debug, Clone)]
pub struct Recorder {
    shared: Arc<Shared>,
    commands: Sender<Command>,
    clock: Arc<dyn Clock>,
    opened_at: UnixMillis,
    retry_after_secs: u32,
}

impl Recorder {
    /// Queues a change of the spool's audit signing key on the writer thread.
    /// Success confirms enqueueing. A later writer failure stops admission
    /// and raises [`SpoolAlert::WriterFailed`].
    ///
    /// # Errors
    /// [`SpoolError::InvalidConfig`] when `next` is not Ed25519, or
    /// [`SpoolError::Thread`] when the writer has stopped or failed.
    pub fn rotate_signer(&self, next: Arc<dyn Signer>) -> Result<(), SpoolError> {
        rotate_signer(&self.shared, &self.commands, next)
    }

    /// Records a receipt outside the first class (`OBS-058`, `OBS-060`). The
    /// spool gives it its place in the node's chain: `seq` is set by the
    /// spool, whatever it held.
    ///
    /// Returns once the receipt is handed to the writer, without waiting for
    /// the disk or the ledger. The receipt reaches the disk within one group
    /// commit; a crash before that loses it.
    ///
    /// # Errors
    /// [`RecordError`]: the receipt is not recorded.
    pub fn record(&self, receipt: ReceiptBody) -> Result<(), RecordError> {
        self.enqueue(receipt, None)
    }

    /// As [`Self::record`], with a one-shot confirmation after local disk
    /// sync. Disconnect or timeout leaves durability unknown. This does
    /// not wait for delivery to the ledger.
    ///
    /// # Errors
    /// [`RecordError`] if the receipt could not be queued.
    pub fn record_with_ack(&self, receipt: ReceiptBody) -> Result<Receiver<()>, RecordError> {
        let (sender, receiver) = mpsc::sync_channel(1);
        self.enqueue(receipt, Some(sender))?;
        Ok(receiver)
    }

    fn enqueue(
        &self,
        receipt: ReceiptBody,
        ack: Option<mpsc::SyncSender<()>>,
    ) -> Result<(), RecordError> {
        if self.shared.failed.load(Ordering::SeqCst) {
            return Err(RecordError::Failed);
        }
        if !self.shared.accepting.load(Ordering::SeqCst) {
            return Err(RecordError::Closed);
        }
        self.check(&receipt)?;
        if !self.shared.reserve_fill() {
            return Err(RecordError::Full);
        }
        if !reserve(&self.shared.queued, self.shared.max_queued) {
            self.shared.release_fill(1);
            return Err(RecordError::Full);
        }
        // Checked again after the reservation: a receipt counted in `queued`
        // while the spool still accepts is one the writer waits for before
        // it stops (see `Writer::run`).
        if !self.shared.accepting.load(Ordering::SeqCst)
            || self
                .commands
                .send(Command::Record(Box::new(receipt), ack))
                .is_err()
        {
            self.shared.finish_queued(1);
            self.shared.release_fill(1);
            return Err(if self.shared.failed.load(Ordering::SeqCst) {
                RecordError::Failed
            } else {
                RecordError::Closed
            });
        }
        Ok(())
    }

    /// Whether a high-impact call may go ahead (`OBS-062`, `DEP-164`): not
    /// while the spool is full, closed or failed.
    #[must_use]
    pub fn admit_high_impact(&self) -> Admission {
        self.admit_at(FillLevel::Full)
    }

    /// Whether another receipt can be promised before a call is dispatched.
    ///
    /// Refuses at the critical high-water (90% of capacity), and when the
    /// spool is closed or failed, so admission stops while a receipt can
    /// still be stored for calls already in flight.
    #[must_use]
    pub fn admit_backpressure(&self) -> Admission {
        self.admit_at(FillLevel::Critical)
    }

    fn admit_at(&self, refuse_at: FillLevel) -> Admission {
        let open = self.shared.accepting.load(Ordering::SeqCst)
            && !self.shared.failed.load(Ordering::SeqCst);
        if open && self.shared.level() < refuse_at {
            Admission::Admit
        } else {
            Admission::Refuse {
                retry_after_secs: self.retry_after_secs,
            }
        }
    }

    /// Checks what the ledger would otherwise refuse, stopping every receipt
    /// after it.
    fn check(&self, receipt: &ReceiptBody) -> Result<(), RecordError> {
        let fits = receipt.instance_id() == self.shared.stream
            && receipt.timestamp >= self.opened_at
            && receipt.timestamp <= self.clock.now().plus(MAX_RECEIPT_CLOCK_SKEW)
            && receipt.canonical_hash().is_ok()
            && canonical_bytes_of(receipt).is_ok_and(|bytes| bytes.len() <= MAX_RECEIPT_BYTES);
        if fits {
            Ok(())
        } else {
            Err(RecordError::Invalid)
        }
    }
}

/// Marks a thread's end when it is dropped, however the thread ends.
struct Gone {
    shared: Arc<Shared>,
    writer: bool,
}

impl Drop for Gone {
    fn drop(&mut self) {
        self.shared.thread_gone(self.writer);
    }
}

/// Reports every change of the fill level until the spool stops.
fn monitor(shared: &Shared, observer: &dyn SpoolObserver) {
    let mut was = FillLevel::Normal;
    loop {
        let level = shared.level();
        if level != was {
            observer.alert(&SpoolAlert::Fill {
                level,
                was,
                fill: shared.fill(),
                capacity: shared.capacity,
            });
            was = level;
        }
        if shared.read(|published| published.writer_done && published.shipper_done) {
            return;
        }
        shared.wait_any(MONITOR_WAIT);
    }
}

/// Reads the durable entries of one segment into `into`, skipping its header.
fn read_segment(
    dir: &Directory,
    segment: &Segment,
    stream: &NodeInstanceId,
    key: &SealingKey,
    into: &mut Vec<Spooled>,
) -> Result<(), SpoolError> {
    let mut reader = SegmentReader::open(dir, segment)?;
    while let Some((_, entry)) = reader.next(segment.len, stream, key)? {
        match entry {
            Entry::Segment(_) => {}
            Entry::Receipt(receipt) => into.push(Spooled::Receipt(receipt)),
            Entry::Checkpoint(checkpoint) => into.push(Spooled::Checkpoint(checkpoint)),
        }
    }
    Ok(())
}

/// Reads a spool that is not running, without changing it: every receipt and
/// checkpoint it holds, oldest first. For an operator, or for the ledger's
/// recovery of a gap (`OBS-067`).
///
/// # Errors
/// [`SpoolError`] when the directory is unsafe, missing or in use, the spool
/// does not open under `key` for `stream`, or it is damaged.
pub fn read_spool(
    directory: &Path,
    stream: &NodeInstanceId,
    key: &SealingKey,
) -> Result<Vec<Spooled>, SpoolError> {
    let dir = Directory::open(directory, false)?;
    let recovered = recover(&dir, stream, key, Mode::ReadOnly)?;
    let mut spooled = Vec::new();
    for segment in &recovered.segments {
        read_segment(&dir, segment, stream, key, &mut spooled)?;
    }
    Ok(spooled)
}

fn check_config(config: &SpoolConfig) -> Result<(), SpoolError> {
    if config.capacity == 0 {
        return Err(SpoolError::InvalidConfig("the capacity must be at least 1"));
    }
    if config.max_queued == 0 {
        return Err(SpoolError::InvalidConfig(
            "at least one receipt must be able to wait for the writer",
        ));
    }
    if config.segment_bytes < MIN_SEGMENT_BYTES {
        return Err(SpoolError::InvalidConfig(
            "segments must be at least 64 KiB",
        ));
    }
    if config.segment_bytes > MAX_SEGMENT_BYTES {
        return Err(SpoolError::InvalidConfig(
            "segments must be at most 256 MiB",
        ));
    }
    if config.batch_receipts == 0 {
        return Err(SpoolError::InvalidConfig(
            "the writer must write at least one receipt at a time",
        ));
    }
    Ok(())
}

fn retry_after_secs(retry_after: Duration) -> u32 {
    let secs = retry_after.as_secs().max(1);
    u32::try_from(secs).unwrap_or(u32::MAX)
}

fn rotate_signer(
    shared: &Shared,
    commands: &Sender<Command>,
    next: Arc<dyn Signer>,
) -> Result<(), SpoolError> {
    if next.algorithm() != SignatureAlgorithm::Ed25519 {
        return Err(SpoolError::InvalidConfig("the audit key must be Ed25519"));
    }
    if shared.failed.load(Ordering::SeqCst) || !shared.accepting.load(Ordering::SeqCst) {
        return Err(SpoolError::Thread);
    }
    commands
        .send(Command::RotateSigner(next))
        .map_err(|_| SpoolError::Thread)
}
