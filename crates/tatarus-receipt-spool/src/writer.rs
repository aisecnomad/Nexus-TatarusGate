//! The writer thread: gives each receipt its place in the chain, signs it,
//! seals it and appends it, and signs a checkpoint every interval.

use std::fs::File;
use std::io::Write;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TryRecvError};
use std::time::Duration;

use tatarus_audit_ledger::merkle::hash_leaf;
use tatarus_audit_ledger::{
    CHECKPOINT_SCHEMA, CheckpointPayload, ReceiptBody, SignedCheckpoint, SignedReceipt,
};
use tatarus_core::limits::audit::CHECKPOINT_INTERVAL;
use tatarus_core::{Clock, UnixMillis};
use tatarus_crypto::Signer;
use tatarus_crypto::aead::SealingKey;

use crate::MAX_ENTRIES_PER_KEY;
use crate::format::{ChainState, Entry, seal_frame};
use crate::spool::{Published, Shared};
use crate::store::{Directory, Segment, create_segment, io_error};
use crate::{SpoolAlert, SpoolError, SpoolObserver};

/// The longest the writer sleeps without looking at the clock: how late a
/// checkpoint can be, beyond its interval, when no receipt wakes the writer.
const IDLE_WAIT: Duration = Duration::from_millis(100);
/// How often the writer looks for the last receipts while it stops.
const STOP_WAIT: Duration = Duration::from_millis(5);

/// What the writer is told.
pub(crate) enum Command {
    /// Record this receipt. Its place in the spool is already reserved.
    Record(Box<ReceiptBody>, Option<SyncSender<()>>),
    /// Replace the active audit signing key for all subsequent entries and
    /// open a fresh segment carrying the new signer's key ID.
    RotateSigner(Arc<dyn Signer>),
    /// Write what was accepted, a final checkpoint, and stop.
    Stop,
}

/// The writer's state. It owns the end of the chain.
pub(crate) struct Writer {
    pub(crate) shared: Arc<Shared>,
    pub(crate) dir: Arc<Directory>,
    pub(crate) key: Arc<SealingKey>,
    pub(crate) signer: Arc<dyn Signer>,
    pub(crate) clock: Arc<dyn Clock>,
    pub(crate) observer: Arc<dyn SpoolObserver>,
    pub(crate) commands: Receiver<Command>,
    /// The chain after the last durable entry.
    pub(crate) chain: ChainState,
    /// The segment being appended to, and its durable state.
    pub(crate) file: File,
    pub(crate) active: Segment,
    /// When the spool was opened: the first checkpoint of a new chain is due
    /// an interval after it.
    pub(crate) opened_at: UnixMillis,
    pub(crate) segment_bytes: u64,
    pub(crate) batch_receipts: usize,
}

/// Reservations that have left the channel but are not yet durable.
/// A checkpoint occupies space without counting as a lost receipt.
#[derive(Default)]
struct Pending {
    receipts: u64,
    checkpoint: bool,
}

impl Writer {
    /// Runs until told to stop, or until it fails.
    pub(crate) fn run(mut self) {
        // Keep the receiver and reservations alive across a signer or clock
        // panic. Never resume writing with potentially inconsistent state.
        let mut pending = Pending::default();
        let reason = match catch_unwind(AssertUnwindSafe(|| self.run_until_stop(&mut pending))) {
            Ok(Ok(())) => return,
            Ok(Err(error)) => error.to_string(),
            Err(_) => "receipt spool writer panicked".to_owned(),
        };
        self.fail(reason, pending);
    }

    fn run_until_stop(&mut self, pending: &mut Pending) -> Result<(), SpoolError> {
        let mut stopping = false;
        loop {
            let wait = if stopping {
                STOP_WAIT
            } else {
                self.until_checkpoint()
            };
            let mut batch: Vec<ReceiptBody> = Vec::new();
            let mut acks = Vec::new();
            let mut rotate_to: Option<Arc<dyn Signer>> = None;
            match self.commands.recv_timeout(wait) {
                Ok(Command::Record(body, ack)) => {
                    batch.push(*body);
                    acks.extend(ack);
                }
                Ok(Command::RotateSigner(next)) => rotate_to = Some(next),
                Ok(Command::Stop) | Err(RecvTimeoutError::Disconnected) => stopping = true,
                Err(RecvTimeoutError::Timeout) => {}
            }
            if rotate_to.is_none() {
                while batch.len() < self.batch_receipts {
                    match self.commands.try_recv() {
                        Ok(Command::Record(body, ack)) => {
                            batch.push(*body);
                            acks.extend(ack);
                        }
                        Ok(Command::RotateSigner(next)) => {
                            // Flush queued entries under the previous signer first so
                            // key rotation takes effect strictly at the command boundary.
                            rotate_to = Some(next);
                            break;
                        }
                        Ok(Command::Stop) => stopping = true,
                        Err(TryRecvError::Empty | TryRecvError::Disconnected) => break,
                    }
                }
            }
            pending.receipts = count(&batch);
            // Every receipt accepted before the spool stopped taking them is
            // counted in `queued` before it is sent, so once the count is
            // zero none is still on its way (see `Recorder::record`).
            let done = stopping
                && rotate_to.is_none()
                && self
                    .shared
                    .queued
                    .load(Ordering::SeqCst)
                    .checked_sub(pending.receipts)
                    == Some(0);
            let checkpoint = if done {
                self.chain.last_checkpoint_size
                    != Some(self.chain.receipts().saturating_add(pending.receipts))
            } else {
                self.checkpoint_due()
            };
            // A failed commit drops every sender without confirming.
            self.commit(batch, checkpoint, done, pending)?;
            for ack in acks {
                let _gone = ack.try_send(());
            }
            if let Some(next) = rotate_to {
                self.apply_signer_rotation(next)?;
            }
            if done {
                let end = self.chain.clone();
                self.shared.publish(|published| {
                    published.end = Some(end);
                    published.writer_done = true;
                });
                return Ok(());
            }
        }
    }

    /// How long until the next checkpoint is due, at most [`IDLE_WAIT`].
    fn until_checkpoint(&self) -> Duration {
        let due = self.next_checkpoint_at();
        let now = self.clock.now();
        let left = u64::try_from(due.0.saturating_sub(now.0)).unwrap_or(0);
        Duration::from_millis(left).min(IDLE_WAIT)
    }

    /// When the next checkpoint is due: an interval after the last one, or
    /// after the spool opened if the chain has none.
    fn next_checkpoint_at(&self) -> UnixMillis {
        self.chain
            .last_checkpoint_at
            .unwrap_or(self.opened_at)
            .plus(CHECKPOINT_INTERVAL)
    }

    fn checkpoint_due(&self) -> bool {
        self.clock.now() >= self.next_checkpoint_at()
    }

    /// Signs, seals and appends `batch`, then a checkpoint if `checkpoint`,
    /// synchronises the segment and publishes what became durable. `last`
    /// says that the checkpoint is the writer's last.
    ///
    /// Nothing is published until the bytes are synchronised: the shipper
    /// sends only what a crash cannot take back.
    fn commit(
        &mut self,
        batch: Vec<ReceiptBody>,
        checkpoint: bool,
        last: bool,
        pending: &mut Pending,
    ) -> Result<(), SpoolError> {
        if pending.receipts == 0 && !checkpoint {
            return Ok(());
        }
        // A checkpoint takes a place in the spool like a receipt. A full
        // spool skips it: the receipts it would cover are covered by the
        // next. The last one has a place of its own, so that a flushed
        // stream ends covered.
        pending.checkpoint = checkpoint
            && if last {
                self.shared.reserve_final()
            } else {
                self.shared.reserve_fill()
            };
        self.write(batch, pending.checkpoint)?;
        // The receipts are now entries: they stay in `fill` until the ledger
        // holds them, and leave `queued`.
        self.shared.finish_queued(pending.receipts);
        *pending = Pending::default();
        Ok(())
    }

    fn write(&mut self, batch: Vec<ReceiptBody>, checkpoint: bool) -> Result<(), SpoolError> {
        self.rotate_if_full()?;

        let mut chain = self.chain.clone();
        let mut index = self.active.last_index;
        let mut bytes = Vec::new();
        for mut body in batch {
            body.seq = chain.next_seq;
            let (signed, link) = SignedReceipt::sign(body, chain.prev_link, &*self.signer)
                .map_err(|error| SpoolError::Sign(error.to_string()))?;
            let leaf = hash_leaf(&signed.envelope.payload);
            index = index.checked_add(1).ok_or(SpoolError::Thread)?;
            bytes.extend(self.seal(index, &Entry::Receipt(signed))?);
            chain.tree.push(leaf).ok_or(SpoolError::Thread)?;
            chain.prev_link = Some(link);
            chain.next_seq = chain.next_seq.checked_add(1).ok_or(SpoolError::Thread)?;
        }

        if checkpoint {
            let signed_at = chain
                .last_checkpoint_at
                .map_or(self.clock.now(), |last| last.max(self.clock.now()));
            let payload = CheckpointPayload {
                schema: CHECKPOINT_SCHEMA.to_owned(),
                node_id: self.shared.stream.node_id.clone(),
                pod_uid: self.shared.stream.pod_uid.clone(),
                checkpoint_seq: chain.next_checkpoint_seq,
                tree_size: chain.tree.size,
                merkle_root: chain.tree.root(),
                last_receipt_link_hash: chain.prev_link,
                signed_at,
            };
            let signed = SignedCheckpoint::sign(payload, &*self.signer)
                .map_err(|error| SpoolError::Sign(error.to_string()))?;
            index = index.checked_add(1).ok_or(SpoolError::Thread)?;
            bytes.extend(self.seal(index, &Entry::Checkpoint(signed))?);
            chain.next_checkpoint_seq = chain
                .next_checkpoint_seq
                .checked_add(1)
                .ok_or(SpoolError::Thread)?;
            chain.last_checkpoint_at = Some(signed_at);
            chain.last_checkpoint_size = Some(chain.tree.size);
        }
        if bytes.is_empty() {
            return Ok(());
        }

        self.file
            .write_all(&bytes)
            .map_err(io_error("appending to a segment"))?;
        self.file
            .sync_data()
            .map_err(io_error("syncing a segment"))?;
        let written = u64::try_from(bytes.len()).map_err(|_| SpoolError::Thread)?;
        self.active.len = self
            .active
            .len
            .checked_add(written)
            .ok_or(SpoolError::Thread)?;
        self.active.last_index = index;
        self.active.end_receipts = chain.receipts();
        self.active.end_checkpoints = chain.checkpoints();
        self.chain = chain;

        let segment = self.active.clone();
        let chain_receipts = self.chain.receipts();
        let chain_checkpoints = self.chain.checkpoints();
        self.shared.publish(|published| {
            published.update_last(segment);
            published.receipts = chain_receipts;
            published.checkpoints = chain_checkpoints;
        });
        Ok(())
    }

    fn seal(&self, index: u64, entry: &Entry) -> Result<Vec<u8>, SpoolError> {
        // The index counts every entry sealed under the key in this
        // directory: the key's nonces are safe to this many.
        if index > MAX_ENTRIES_PER_KEY {
            return Err(SpoolError::Key);
        }
        seal_frame(
            &self.key,
            &self.shared.stream,
            self.active.first_index,
            index,
            entry,
        )
        .map_err(|_| SpoolError::Key)
    }

    /// Starts a new segment once the active one has reached its size and
    /// holds at least one entry. The new segment's header records the chain
    /// as it stands, so the older ones can be deleted once delivered.
    fn rotate_if_full(&mut self) -> Result<(), SpoolError> {
        if self.active.len < self.segment_bytes || self.active.entries() == 0 {
            return Ok(());
        }
        self.rotate_segment()
    }

    /// Switches to `next` and starts a new segment whenever the key ID changes
    /// so every segment header matches the key that signed its entries.
    fn apply_signer_rotation(&mut self, next: Arc<dyn Signer>) -> Result<(), SpoolError> {
        if next.algorithm() != tatarus_crypto::SignatureAlgorithm::Ed25519 {
            return Err(SpoolError::InvalidConfig("the audit key must be Ed25519"));
        }
        let next_id = next.key_id();
        self.signer = next;
        if self.active.signer != next_id {
            self.rotate_segment()?;
        }
        Ok(())
    }

    fn rotate_segment(&mut self) -> Result<(), SpoolError> {
        let first_index = self
            .active
            .last_index
            .checked_add(1)
            .ok_or(SpoolError::Thread)?;
        let signer_id = self.signer.key_id();
        let (file, segment) = create_segment(
            &self.dir,
            &self.shared.stream,
            &self.key,
            &signer_id,
            first_index,
            &self.chain,
        )?;
        self.file = file;
        self.active = segment.clone();
        self.shared.publish(|published| published.push(segment));
        Ok(())
    }

    /// Stops taking receipts for good. What was written is still shipped.
    fn fail(&self, reason: String, pending: Pending) {
        self.shared.failed.store(true, Ordering::SeqCst);
        self.shared.accepting.store(false, Ordering::SeqCst);
        self.shared.finish_queued(pending.receipts);
        self.shared.release_fill(pending.receipts);
        if pending.checkpoint {
            self.shared.release_fill(1);
        }
        // Receipts still queued were accepted and will not be written. Wait
        // for those whose senders are mid-way, then count them all as lost.
        let lost = pending.receipts.saturating_add(self.drain_lost());
        // Publish before invoking the node's observer, which can itself panic.
        let end = self.chain.clone();
        self.shared.publish(|published| {
            published.lost = published.lost.saturating_add(lost);
            published.end = Some(end);
            published.writer_done = true;
        });
        self.observer.alert(&SpoolAlert::WriterFailed { reason });
        if lost > 0 {
            self.observer
                .alert(&SpoolAlert::ReceiptsLost { count: lost });
        }
    }

    /// Takes every receipt still accepted after a failure, as lost.
    fn drain_lost(&self) -> u64 {
        let mut lost = 0u64;
        loop {
            match self.commands.recv_timeout(STOP_WAIT) {
                Ok(Command::Record(..)) => {
                    lost = lost.saturating_add(1);
                    self.shared.finish_queued(1);
                    self.shared.release_fill(1);
                }
                Ok(Command::RotateSigner(_)) => {}
                Ok(Command::Stop) | Err(RecvTimeoutError::Timeout) => {
                    if self.shared.queued.load(Ordering::SeqCst) == 0 {
                        return lost;
                    }
                }
                Err(RecvTimeoutError::Disconnected) => return lost,
            }
        }
    }
}

fn count(batch: &[ReceiptBody]) -> u64 {
    u64::try_from(batch.len()).unwrap_or(u64::MAX)
}

impl Published {
    /// Records the active segment's new durable state.
    fn update_last(&mut self, segment: Segment) {
        if let Some(last) = self.segments.back_mut()
            && last.first_index == segment.first_index
        {
            *last = segment;
        }
    }
}
