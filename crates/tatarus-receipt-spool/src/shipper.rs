//! The shipper thread: sends the spool's entries to the ledger in chain order
//! and deletes the segments the ledger holds.

use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use tatarus_crypto::aead::SealingKey;

use crate::format::Entry;
use crate::spool::{Published, Shared, StopRequest};
use crate::store::{
    Directory, Segment, SegmentReader, checkpoint_payload, receipt_seq, remove_segment,
};
use crate::{
    LedgerLink, LedgerState, LinkError, Position, SpoolAlert, SpoolError, SpoolObserver, Spooled,
};

/// The first wait after the ledger could not be reached.
const RETRY_FIRST: Duration = Duration::from_millis(50);
/// The longest wait between attempts to reach the ledger.
const RETRY_MOST: Duration = Duration::from_secs(1);
/// The wait after the ledger refused an entry, or its copy did not fit.
const RETRY_REFUSED: Duration = Duration::from_secs(5);
/// The longest the shipper waits for the writer without looking again.
const IDLE_WAIT: Duration = Duration::from_millis(100);

/// The shipper's state.
pub(crate) struct Shipper {
    pub(crate) shared: Arc<Shared>,
    pub(crate) dir: Arc<Directory>,
    pub(crate) key: Arc<SealingKey>,
    pub(crate) link: Box<dyn LedgerLink>,
    pub(crate) observer: Arc<dyn SpoolObserver>,
    pub(crate) batch_entries: usize,
}

/// Where the shipper reads, and what the ledger is known to hold.
struct Cursor {
    reader: SegmentReader,
    /// The ledger holds receipts and checkpoints up to these numbers.
    held: Position,
}

/// What one pass over the spool found.
struct Batch {
    /// Entries the ledger does not hold, in order.
    send: Vec<Spooled>,
    /// The index of the last entry read.
    last_index: Option<u64>,
    /// The highest receipt and checkpoint numbers in `send`.
    reaches: Position,
}

/// Why shipping stopped for now.
enum Halt {
    /// The ledger cannot be reached.
    Unreachable,
    /// The ledger refused an entry.
    Refused(String),
    /// The ledger's copy does not fit the spool.
    Diverged(Position),
    /// The spool could not be read.
    Spool(SpoolError),
}

impl Shipper {
    /// Runs until the spool stops.
    pub(crate) fn run(mut self) {
        let mut retry = RETRY_FIRST;
        let mut cursor: Option<Cursor> = None;
        loop {
            let deadline = match self.shared.stop_request() {
                Some(StopRequest::Abandon) => break,
                Some(StopRequest::Flush { deadline }) if Instant::now() >= deadline => break,
                Some(StopRequest::Flush { deadline }) => Some(deadline),
                None => None,
            };
            let step = match cursor.take() {
                None => self.connect().map(|found| {
                    cursor = Some(found);
                    Step::Connected
                }),
                Some(mut current) => {
                    let step = self.ship(&mut current);
                    cursor = Some(current);
                    step
                }
            };
            match step {
                Ok(Step::Connected) => {
                    retry = RETRY_FIRST;
                    if self.shared.set_ledger(LedgerState::Connected) == LedgerState::Unreachable {
                        self.observer.alert(&SpoolAlert::LedgerReachable);
                    }
                }
                Ok(Step::Shipped) => retry = RETRY_FIRST,
                Ok(Step::Idle) if self.flushed() => {
                    if self.close() {
                        break;
                    }
                    self.pause(retry, deadline);
                    retry = retry.saturating_mul(2).min(RETRY_MOST);
                }
                Ok(Step::Idle) => self.shared.wait_any(IDLE_WAIT),
                Err(halt) => {
                    cursor = None;
                    let wait = self.halted(halt, retry);
                    self.pause(wait, deadline);
                    retry = retry.saturating_mul(2).min(RETRY_MOST);
                }
            }
        }
        self.shared
            .publish(|published| published.shipper_done = true);
    }

    /// Waits `wait`, or until the shutdown deadline, or until the spool is
    /// abandoned.
    fn pause(&self, wait: Duration, deadline: Option<Instant>) {
        let wait = deadline.map_or(wait, |deadline| {
            wait.min(deadline.saturating_duration_since(Instant::now()))
        });
        self.shared.wait_until(wait, |published| {
            matches!(published.stop, Some(StopRequest::Abandon))
        });
    }

    /// Asks the ledger where its copy ends and opens a cursor after it.
    fn connect(&mut self) -> Result<Cursor, Halt> {
        let held = self.link.position().map_err(halt_of)?;
        let (oldest, receipts, checkpoints) = self.shared.read(|published| {
            (
                published.segments.front().cloned(),
                published.receipts,
                published.checkpoints,
            )
        });
        // The ledger cannot hold more than the node made durable: only
        // durable entries are sent.
        if held.receipts > receipts || held.checkpoints > checkpoints {
            return Err(Halt::Diverged(held));
        }
        let oldest = oldest.ok_or(Halt::Spool(SpoolError::Gap))?;
        let mut reader = SegmentReader::open(&self.dir, &oldest).map_err(Halt::Spool)?;
        // The oldest segment starts where the ledger's copy must already
        // reach: the spool no longer has what came before it.
        let header = reader
            .next(oldest.len, &self.shared.stream, &self.key)
            .map_err(Halt::Spool)?;
        let Some((_, Entry::Segment(header))) = header else {
            return Err(Halt::Spool(SpoolError::Damaged {
                first_index: oldest.first_index,
                offset: 0,
            }));
        };
        if held.receipts < header.chain.receipts() || held.checkpoints < header.chain.checkpoints()
        {
            return Err(Halt::Diverged(held));
        }
        self.shared.publish(|published| published.delivered = held);
        Ok(Cursor { reader, held })
    }

    /// Sends the next batch the ledger does not hold.
    fn ship(&mut self, cursor: &mut Cursor) -> Result<Step, Halt> {
        let batch = self.read_batch(cursor).map_err(Halt::Spool)?;
        let Some(last_index) = batch.last_index else {
            return Ok(Step::Idle);
        };
        if !batch.send.is_empty() {
            self.link.deliver(&batch.send).map_err(halt_of)?;
            cursor.held = Position {
                receipts: cursor.held.receipts.max(batch.reaches.receipts),
                checkpoints: cursor.held.checkpoints.max(batch.reaches.checkpoints),
            };
        }
        self.acknowledge(last_index, cursor.held)?;
        Ok(Step::Shipped)
    }

    /// Reads up to a batch of durable entries from the cursor, setting aside
    /// those the ledger holds.
    fn read_batch(&self, cursor: &mut Cursor) -> Result<Batch, SpoolError> {
        let mut batch = Batch {
            send: Vec::new(),
            last_index: None,
            reaches: cursor.held,
        };
        let mut read = 0usize;
        while read < self.batch_entries {
            let current = cursor.reader.first_index();
            let (segment, following) = self.shared.read(|published| {
                (
                    published.segment(current).cloned(),
                    published.segment_after(current).cloned(),
                )
            });
            // A segment that is gone was delivered and read to its end.
            let next = match &segment {
                Some(segment) => cursor
                    .reader
                    .next(segment.len, &self.shared.stream, &self.key)?,
                None => None,
            };
            let Some((index, entry)) = next else {
                // The end of what is durable in this segment. A newer segment
                // means this one is finished.
                match following {
                    Some(newer) => {
                        cursor.reader = SegmentReader::open(&self.dir, &newer)?;
                        continue;
                    }
                    None => break,
                }
            };
            read = read.saturating_add(1);
            batch.last_index = Some(index);
            let damaged = || SpoolError::Damaged {
                first_index: current,
                offset: 0,
            };
            match entry {
                Entry::Segment(_) => {}
                Entry::Receipt(receipt) => {
                    let seq = receipt_seq(&receipt).ok_or_else(damaged)?;
                    if seq > cursor.held.receipts {
                        batch.reaches.receipts = batch.reaches.receipts.max(seq);
                        batch.send.push(Spooled::Receipt(receipt));
                    }
                }
                Entry::Checkpoint(checkpoint) => {
                    let seq = checkpoint_payload(&checkpoint)
                        .ok_or_else(damaged)?
                        .checkpoint_seq;
                    if seq > cursor.held.checkpoints {
                        batch.reaches.checkpoints = batch.reaches.checkpoints.max(seq);
                        batch.send.push(Spooled::Checkpoint(checkpoint));
                    }
                }
            }
        }
        Ok(batch)
    }

    /// Records that the ledger holds every entry up to `last_index`, frees
    /// their places and deletes the segments it holds entirely, oldest first.
    fn acknowledge(&self, last_index: u64, held: Position) -> Result<(), Halt> {
        let delivered = self.shared.publish(|published| {
            published.delivered = held;
            if last_index <= published.acked_index {
                return Vec::new();
            }
            let freed = published.entries_between(published.acked_index, last_index);
            published.acked_index = last_index;
            self.shared.release_fill(freed);
            // Every segment but the last that the ledger holds entirely.
            let kept = published.segments.len().saturating_sub(1);
            published
                .segments
                .iter()
                .take(kept)
                .take_while(|oldest| oldest.last_index <= last_index)
                .cloned()
                .collect::<Vec<Segment>>()
        });
        // A segment leaves the list once its file is gone, so that one whose
        // removal failed is tried again and never leaves a hole behind it.
        for segment in &delivered {
            remove_segment(&self.dir, segment).map_err(Halt::Spool)?;
            self.shared.publish(|published| {
                if published
                    .segments
                    .front()
                    .is_some_and(|oldest| oldest.first_index == segment.first_index)
                {
                    published.segments.pop_front();
                }
            });
        }
        Ok(())
    }

    /// Whether the spool is stopping and the ledger holds everything the
    /// writer will ever write.
    fn flushed(&self) -> bool {
        self.shared.read(|published| {
            matches!(published.stop, Some(StopRequest::Flush { .. }))
                && published.writer_done
                && published.acked_index >= published.last_index()
        })
    }

    /// A failed writer may have lost receipts or the final checkpoint.
    /// In either case the stream must stay unflushed.
    fn close(&mut self) -> bool {
        if self.shared.failed.load(Ordering::SeqCst) {
            return true;
        }
        match self.link.close_flushed() {
            Ok(()) => {
                self.shared.publish(|published| published.closed = true);
                let _was = self.shared.set_ledger(LedgerState::Closed);
                true
            }
            Err(LinkError::Unavailable | LinkError::Refused(_)) => false,
        }
    }

    /// Reports why shipping stopped, and says how long to wait.
    fn halted(&self, halt: Halt, retry: Duration) -> Duration {
        match halt {
            Halt::Unreachable => {
                if self.shared.set_ledger(LedgerState::Unreachable) != LedgerState::Unreachable {
                    self.observer.alert(&SpoolAlert::LedgerUnreachable);
                }
                retry
            }
            Halt::Refused(reason) => {
                let _was = self.shared.set_ledger(LedgerState::Refused);
                self.observer.alert(&SpoolAlert::LedgerRefused { reason });
                RETRY_REFUSED
            }
            Halt::Diverged(held) => {
                let _was = self.shared.set_ledger(LedgerState::Diverged);
                let spool_receipts = self.shared.read(|published| published.receipts);
                self.observer.alert(&SpoolAlert::LedgerDiverged {
                    ledger_receipts: held.receipts,
                    spool_receipts,
                });
                RETRY_REFUSED
            }
            Halt::Spool(error) => {
                self.observer.alert(&SpoolAlert::Unreadable {
                    reason: error.to_string(),
                });
                RETRY_REFUSED
            }
        }
    }
}

/// What one step of the loop did.
enum Step {
    /// The shipper knows where the ledger's copy ends.
    Connected,
    /// Entries were shipped or set aside as held.
    Shipped,
    /// Nothing durable is left to ship.
    Idle,
}

fn halt_of(error: LinkError) -> Halt {
    match error {
        LinkError::Unavailable => Halt::Unreachable,
        LinkError::Refused(reason) => Halt::Refused(reason),
    }
}

impl Published {
    /// The segment named by `first_index`.
    pub(crate) fn segment(&self, first_index: u64) -> Option<&Segment> {
        self.segments.iter().find(|s| s.first_index == first_index)
    }

    /// The segment after the one named by `first_index`.
    fn segment_after(&self, first_index: u64) -> Option<&Segment> {
        self.segments.iter().find(|s| s.first_index > first_index)
    }

    /// The receipts and checkpoints with indexes in `(after, through]`.
    fn entries_between(&self, after: u64, through: u64) -> u64 {
        self.segments
            .iter()
            .map(|segment| {
                // Entries of a segment are the indexes after its header.
                let low = segment.first_index.max(after);
                let high = segment.last_index.min(through);
                high.saturating_sub(low)
            })
            .fold(0u64, u64::saturating_add)
    }
}
