//! The node's local receipt spool (`RMP-016`, `OBS-058..064`, `DEP-162..164`,
//! `DAT-170`).
//!
//! An enforcement point records every decision as a receipt in its own chain:
//! numbered from 1, each one signed with the node's Ed25519 audit key and
//! linked to the one before, with an RFC 6962 checkpoint over the whole chain
//! every 10 seconds. The Audit Ledger verifies and keeps that chain. Receipts
//! outside the first class are written first to this spool on the node's disk
//! and shipped to the ledger from there, so the request path never waits for
//! the disk or the ledger, and the ledger can be down without losing them.
//!
//! # How it works
//!
//! - **The request path** calls [`Recorder::record`]. It checks the receipt,
//!   takes a place in the spool and hands the receipt to the writer. It does
//!   not wait for the disk or the network: a spool that cannot take the
//!   receipt at once says so ([`RecordError::Full`]).
//! - **The writer thread** gives each receipt the next sequence number, signs
//!   it, links it to the receipt before it, seals it and appends it to the
//!   current segment file. Every 10 seconds it signs a checkpoint over the
//!   chain so far. It synchronises the file before anything it wrote can be
//!   shipped, so the ledger never holds a receipt that a crash could take
//!   from the node and the node then number again.
//!   On error or an unwinding panic it stops admission, reports
//!   [`SpoolAlert::WriterFailed`] and counts any accepted, unpublished
//!   receipts in [`SpoolAlert::ReceiptsLost`]. A process abort (including
//!   a panic in this workspace's release profile) cannot emit these alerts.
//! - **The shipper thread** asks the ledger where its copy of the chain ends,
//!   sends what follows in order and deletes the segments the ledger holds.
//!   When the ledger is down it keeps asking, and the spool fills.
//! - **The monitor thread** reports the spool's fill at 70%, 90% and 100% of
//!   its capacity ([`SpoolAlert::Fill`]). A full spool refuses high-impact
//!   calls ([`Recorder::admit_high_impact`]).
//! - **A graceful shutdown** ([`Spool::shutdown`]) writes the last receipts
//!   and a final checkpoint, delivers everything and only then closes the
//!   stream to the ledger as flushed.
//!
//! Every entry on disk is sealed with AES-256-GCM under the key the node
//! gives, bound to its stream and to its place in the spool (`DAT-170`).
//!
//! # What it does not do
//!
//! - **The gap marker** of a full spool (`OBS-063`). A receipt that a full
//!   spool refuses is not recorded anywhere; its content, signer and place are
//!   not defined (`OBS-Q9`).
//! - **Seal the key to the node.** The spool encrypts under the key it is
//!   given. Keeping that key on the node, so that a copy of the spool is
//!   unreadable elsewhere, is the deployment's part.
//! - **Hand over a backlog from an earlier audit key.** The ledger takes
//!   receipts and checkpoints only under the replica's active key, so a node
//!   that restarts with a new key while its spool still holds entries of the
//!   old one cannot deliver them. [`Spool::open`] refuses such a spool
//!   ([`SpoolError::Backlog`]) until the ledger holds every receipt in it,
//!   which an operator brings about by reading it with [`read_spool`] and
//!   giving the receipts to the ledger's gap recovery (`OBS-067`); while the
//!   ledger cannot be asked, it refuses as [`SpoolError::LedgerUnavailable`].
//!   The old key's undelivered checkpoints are then dropped, since the
//!   ledger will never take them, and the chain continues under the new key,
//!   its next checkpoint signed no earlier than the last one the old key
//!   signed.

mod format;
mod frontier;
mod reload;
mod shipper;
mod spool;
mod store;
mod writer;

use std::path::PathBuf;
use std::time::Duration;

use tatarus_audit_ledger::{NodeInstanceId, SignedCheckpoint, SignedReceipt};

pub use reload::ReloadableSigner;
pub use spool::{Recorder, Spool, read_spool};

/// The default number of receipts accepted and not yet written.
pub const DEFAULT_MAX_QUEUED: u64 = 4_096;
/// The default size at which the writer starts a new segment file.
pub const DEFAULT_SEGMENT_BYTES: u64 = 4 * 1024 * 1024;
/// The default number of receipts the writer signs and writes together.
pub const DEFAULT_BATCH_RECEIPTS: usize = 256;
/// The default delay a full spool asks a refused high-impact caller to wait.
pub const DEFAULT_RETRY_AFTER: Duration = Duration::from_secs(10);
/// The smallest segment size the writer accepts.
pub const MIN_SEGMENT_BYTES: u64 = 64 * 1024;

/// The largest segment the writer may be told to fill: a segment is read
/// whole by `open` and `read_spool`.
pub const MAX_SEGMENT_BYTES: u64 = 256 * 1024 * 1024;

/// How many entries, headers included, one sealing key seals in one
/// directory over the chain's life: the entry index is the count, and the
/// key's random nonces are safe to this many seals. The writer fails closed
/// (`WriterFailed`) at the next entry.
pub const MAX_ENTRIES_PER_KEY: u64 = (1 << 32) - 1;

/// How a spool is set up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolConfig {
    /// The spool's own directory. It is created with mode 0700 if it does
    /// not exist; an existing one must be a plain directory that only its
    /// owner can use.
    pub directory: PathBuf,
    /// The node replica whose chain the spool holds. Every receipt recorded
    /// must name it.
    pub stream: NodeInstanceId,
    /// How many entries, receipts and checkpoints, the spool may hold that
    /// the ledger does not yet hold, counting receipts accepted and not yet
    /// written. The specification gives no figure (`OBS-Q9`).
    pub capacity: u64,
    /// How many receipts may be accepted and not yet written: the memory the
    /// spool may use while its disk is slow.
    pub max_queued: u64,
    /// The size at which the writer starts a new segment file.
    pub segment_bytes: u64,
    /// The most receipts the writer signs and synchronises together.
    pub batch_receipts: usize,
    /// How long a refused high-impact caller is asked to wait.
    pub retry_after: Duration,
}

impl SpoolConfig {
    /// A configuration with the defaults for everything but the place, the
    /// stream and the capacity.
    #[must_use]
    pub const fn new(directory: PathBuf, stream: NodeInstanceId, capacity: u64) -> Self {
        Self {
            directory,
            stream,
            capacity,
            max_queued: DEFAULT_MAX_QUEUED,
            segment_bytes: DEFAULT_SEGMENT_BYTES,
            batch_receipts: DEFAULT_BATCH_RECEIPTS,
            retry_after: DEFAULT_RETRY_AFTER,
        }
    }
}

/// Why a spool could not be opened, read or written.
#[derive(Debug, thiserror::Error)]
pub enum SpoolError {
    /// A setting is out of range.
    #[error("invalid spool configuration: {0}")]
    InvalidConfig(&'static str),
    /// The directory or a segment file can be used by others than its owner.
    #[error("the spool directory or a segment in it is open to other users")]
    InsecurePermissions,
    /// The directory or a segment file is a link or not a plain file.
    #[error("the spool directory or a segment in it is not a plain directory or file")]
    NotPlain,
    /// Another process has the spool open.
    #[error("the spool is in use by another process")]
    InUse,
    /// The spool does not open under this key for this stream: the key is not
    /// the one it was written with, the spool is another stream's, or its
    /// first frame is damaged.
    #[error("the spool does not open under this key for this stream")]
    WrongKey,
    /// A frame does not open, or does not continue the chain, where a crash
    /// cannot explain it.
    #[error("the spool is damaged in segment {first_index} at byte {offset}")]
    Damaged {
        /// The segment, named by the index of its first entry.
        first_index: u64,
        /// Where in the segment the damage starts.
        offset: u64,
    },
    /// The segment files do not follow each other without a hole.
    #[error("a segment of the spool is missing")]
    Gap,
    /// The spool holds entries signed by another audit key, which this key
    /// cannot continue, and the ledger does not hold them all (see the crate
    /// documentation).
    #[error("the spool holds {entries} entries signed by another audit key")]
    Backlog {
        /// The receipts and checkpoints in the spool.
        entries: u64,
    },
    /// The spool holds entries signed by another audit key, and the ledger
    /// could not be asked whether it holds them. Open it again once the
    /// ledger can be reached.
    #[error(
        "the spool holds {entries} entries signed by another audit key, and the ledger could not be reached"
    )]
    LedgerUnavailable {
        /// The receipts and checkpoints in the spool.
        entries: u64,
    },
    /// The ledger holds more checkpoints of this stream than the spool wrote,
    /// with the same receipts: something else signed checkpoints as this
    /// stream.
    #[error(
        "the ledger holds {ledger_checkpoints} checkpoints of this stream, more than the spool's {spool_checkpoints}"
    )]
    CheckpointsAhead {
        /// Checkpoints the ledger holds.
        ledger_checkpoints: u64,
        /// Checkpoints the spool has written.
        spool_checkpoints: u64,
    },
    /// The ledger holds more of this stream's chain than the spool wrote:
    /// the spool is not the one the ledger knows, or something else wrote as
    /// this stream.
    #[error(
        "the ledger holds {ledger_receipts} receipts of this stream, more than the spool's {spool_receipts}"
    )]
    Diverged {
        /// Receipts the ledger holds.
        ledger_receipts: u64,
        /// Receipts the spool has written.
        spool_receipts: u64,
    },
    /// The spool key refused to seal, or has sealed every entry it may:
    /// [`MAX_ENTRIES_PER_KEY`] in this directory.
    #[error("the spool key could not seal an entry")]
    Key,
    /// The node's audit key could not sign.
    #[error("the audit key could not sign: {0}")]
    Sign(String),
    /// The file system failed.
    #[error("the spool's file system failed while {during}: {source}")]
    Io {
        /// What the spool was doing.
        during: &'static str,
        /// What the operating system said.
        #[source]
        source: std::io::Error,
    },
    /// A spool thread could not be started, or stopped unexpectedly.
    #[error("a spool thread could not be started or stopped unexpectedly")]
    Thread,
}

/// Why [`Recorder::record`] did not take a receipt. The receipt is not
/// recorded.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RecordError {
    /// The receipt names another stream, is dated too far ahead, or does not
    /// encode. The ledger would refuse it, and every receipt after it.
    #[error("the receipt cannot join this node's chain")]
    Invalid,
    /// The spool is at its capacity, or its writer is that far behind.
    #[error("the receipt spool is full")]
    Full,
    /// The spool is shutting down.
    #[error("the receipt spool is closed")]
    Closed,
    /// The spool's writer failed and writes nothing more.
    #[error("the receipt spool has failed")]
    Failed,
}

/// Whether a high-impact call may go ahead on this node.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// The spool has room.
    Admit,
    /// The spool is full, closed or failed: the call gets 503 and is not
    /// sent (`OBS-062`, `DEP-164`).
    Refuse {
        /// The caller's `Retry-After`, in seconds.
        retry_after_secs: u32,
    },
}

/// How full the spool is, against its capacity (`OBS-061`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FillLevel {
    /// Under 70%.
    Normal,
    /// At least 70%.
    Warning,
    /// At least 90%.
    Critical,
    /// At capacity: receipts are refused and high-impact calls get 503.
    Full,
}

impl FillLevel {
    /// The level of `fill` entries in a spool of `capacity`.
    #[must_use]
    pub fn of(fill: u64, capacity: u64) -> Self {
        let fill = u128::from(fill);
        let capacity = u128::from(capacity);
        let at =
            |percent: u8| fill.saturating_mul(100) >= capacity.saturating_mul(u128::from(percent));
        if fill >= capacity {
            Self::Full
        } else if at(tatarus_core::limits::audit::SPOOL_CRITICAL_PERCENT) {
            Self::Critical
        } else if at(tatarus_core::limits::audit::SPOOL_ALERT_PERCENT) {
            Self::Warning
        } else {
            Self::Normal
        }
    }
}

/// Something an operator should know about a spool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpoolAlert {
    /// The fill level changed (`OBS-061`). Reported once per change.
    Fill {
        /// The new level.
        level: FillLevel,
        /// The level before.
        was: FillLevel,
        /// Entries the ledger does not yet hold, with receipts not yet
        /// written.
        fill: u64,
        /// The spool's capacity.
        capacity: u64,
    },
    /// The ledger cannot be reached. The spool keeps everything and retries.
    LedgerUnreachable,
    /// The ledger can be reached again.
    LedgerReachable,
    /// The ledger refused an entry. Shipping stops at that entry, which stays
    /// in the spool, and is retried from time to time.
    LedgerRefused {
        /// What the ledger said.
        reason: String,
    },
    /// The ledger's copy of the chain does not fit the spool: it holds more
    /// than the node wrote, or lacks entries the spool no longer has.
    LedgerDiverged {
        /// Receipts the ledger holds.
        ledger_receipts: u64,
        /// Receipts the spool has written.
        spool_receipts: u64,
    },
    /// The writer failed. The spool takes nothing more; what it wrote before
    /// is still shipped.
    WriterFailed {
        /// What failed.
        reason: String,
    },
    /// The spool could not be read for shipping. Shipping stops there and is
    /// retried from time to time.
    Unreadable {
        /// What failed.
        reason: String,
    },
    /// Receipts that were accepted will never reach the ledger.
    ReceiptsLost {
        /// How many.
        count: u64,
    },
}

/// Receives a spool's alerts. Called from the spool's own threads: it must
/// return promptly.
pub trait SpoolObserver: Send + Sync {
    /// One alert.
    fn alert(&self, alert: &SpoolAlert);
}

/// An observer that ignores every alert.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoObserver;

impl SpoolObserver for NoObserver {
    fn alert(&self, _alert: &SpoolAlert) {}
}

/// One entry of the node's chain, as the spool holds and ships it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Spooled {
    /// A receipt.
    Receipt(SignedReceipt),
    /// A checkpoint over the receipts before it.
    Checkpoint(SignedCheckpoint),
}

/// How far the ledger's copy of the node's chain goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Position {
    /// Receipts the ledger holds: the chain up to this sequence number.
    pub receipts: u64,
    /// Checkpoints the ledger has taken: the last checkpoint sequence number.
    pub checkpoints: u64,
}

/// Why the ledger did not take what was sent.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LinkError {
    /// The ledger cannot be reached, or did not answer in time. What was sent
    /// may or may not have arrived; the spool asks the ledger's position
    /// before it sends again.
    #[error("the audit ledger is unavailable")]
    Unavailable,
    /// The ledger refused an entry.
    #[error("the audit ledger refused an entry: {0}")]
    Refused(String),
}

/// The node's stream to the Audit Ledger.
///
/// Each call must end within a bounded time, failing with
/// [`LinkError::Unavailable`] when the ledger does not answer: the shipper
/// checks its shutdown deadline only between calls.
pub trait LedgerLink: Send {
    /// How far the ledger's copy of this stream's chain goes.
    ///
    /// # Errors
    /// [`LinkError`] when the ledger cannot say.
    fn position(&mut self) -> Result<Position, LinkError>;

    /// Delivers entries in chain order. `Ok` means the ledger holds every one
    /// of them durably.
    ///
    /// # Errors
    /// [`LinkError`] when the ledger did not take all of them. Some may have
    /// arrived: the spool asks the ledger's position before it sends again.
    fn deliver(&mut self, entries: &[Spooled]) -> Result<(), LinkError>;

    /// Closes the stream, telling the ledger that the node flushed its spool:
    /// the ledger holds the chain to its end and records no gap (`OBS-064`).
    ///
    /// # Errors
    /// [`LinkError`] when the ledger did not record the close.
    fn close_flushed(&mut self) -> Result<(), LinkError>;
}

/// Where the shipper stands with the ledger.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LedgerState {
    /// Not yet in contact.
    Connecting,
    /// In contact; shipping.
    Connected,
    /// The ledger cannot be reached.
    Unreachable,
    /// The ledger refused an entry.
    Refused,
    /// The ledger's copy does not fit the spool.
    Diverged,
    /// The stream is closed.
    Closed,
}

/// A snapshot of a spool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolStatus {
    /// Entries the ledger does not yet hold, with receipts not yet written.
    pub fill: u64,
    /// The spool's capacity.
    pub capacity: u64,
    /// `fill` against `capacity`.
    pub level: FillLevel,
    /// Receipts written to the spool and synchronised: the chain's length.
    pub receipts: u64,
    /// Checkpoints written to the spool and synchronised.
    pub checkpoints: u64,
    /// Where the ledger's copy ended when the shipper last knew it.
    pub delivered: Position,
    /// Receipts accepted that will never reach the ledger.
    pub lost: u64,
    /// Where the shipper stands.
    pub ledger: LedgerState,
}

/// What a shutdown achieved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShutdownReport {
    /// The ledger holds every entry and recorded the close as flushed
    /// (`OBS-064`). When false, the ledger marks the chain after the last
    /// receipt it holds as a gap (`OBS-065`), and the spool keeps what it
    /// could not deliver.
    pub flushed: bool,
    /// The chain's length: the last sequence number written.
    pub receipts: u64,
    /// Entries left in the spool that the ledger does not hold.
    pub undelivered: u64,
    /// Receipts accepted that will never reach the ledger.
    pub lost: u64,
}
