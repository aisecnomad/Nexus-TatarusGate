//! The reader that feeds the Token Service the dispatch intents and outcomes a Receipt WAL
//! replica holds (`RMP-031`, `LIFE-114`, `ADR 0012`).
//!
//! An enforcement point writes a [`DispatchIntent`] to the Receipt WAL before it asks for a
//! token, and the Token Service holds a mint for a high-impact call to the intent on record
//! for its operation ([`TokenService::register_durable_intent`]). The service takes only an
//! [`Attested`] statement: one whose record a reader verified against the pinned trust roots
//! and whose writer the WAL's grants allow to write that kind of statement. This module is
//! that reader.
//!
//! [`IntentFeed::pull`] reads one page of records after its cursor from a [`RecordSource`],
//! verifies each record's envelope and node chain, sorts the verified ones under the grants
//! ([`VerifiedRecords::from_verified`]), hands every intent and outcome to the service, and
//! moves the cursor past each record it has dealt with. A record that does not verify, or
//! whose writer may not write it, is counted and left behind: the replica would not have
//! stored a forged record, so one that fails here is a damaged or misconfigured replica, and
//! the service must not act on it. A record of another kind (a mint record, an approval use,
//! a revocation) is not the service's to act on and is skipped.
//!
//! The one record the feed does not move past is an intent the service cannot hold because
//! its record is full ([`MintError::TooManyIntents`]): the pull stops there and says so
//! ([`FeedReport::stopped`]), so that the next pull offers the same record again once the
//! oldest intents have aged out, and no intent is dropped on the floor because the service was
//! busy. Every other refusal of an intent is the record's own fault (it is for an operation
//! that already has a record, or names a call window no enforcement point writes) and is
//! reported and passed.
//!
//! The feed holds no network code. A [`RecordSource`] over `GET /v1/wal/records` belongs to
//! the host that owns the connection to the replica; a test scripts one.

use tatarus_core::{OperationId, UnixMillis};
use tatarus_trust::TrustRoots;
use tatarus_wal::reconcile::{Attested, VerifiedRecords};
use tatarus_wal::record::WalRecord;
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome};
use tatarus_wal::wire::{ReadResponse, WireRecord};
use tatarus_wal::{WalAccess, WalProfile};

use crate::service::{IntentRegistration, MintError, OutcomeRegistration, TokenService};

/// The most records a pull asks a replica for. The replica caps a page at the same count
/// ([`tatarus_wal::store::MAX_PAGE_RECORDS`]), so asking for more changes nothing.
pub const MAX_PAGE_RECORDS: usize = tatarus_wal::store::MAX_PAGE_RECORDS;
/// The page a feed reads unless told otherwise.
pub const DEFAULT_PAGE_RECORDS: usize = 100;

/// Where the feed reads records: a Receipt WAL replica, or in a test a script of pages.
///
/// A source answers as `GET /v1/wal/records?after=<after>&limit=<limit>` does: the records with
/// a position after `after`, in position order, at most `limit` of them, and where the next
/// read starts. Positions are the replica's own and mean nothing to another replica, so one
/// feed reads one replica.
pub trait RecordSource {
    /// Reads the records after `after`, at most `limit`.
    ///
    /// # Errors
    /// Returns [`FeedUnavailable`] when the replica cannot be reached, refuses the read, or
    /// answers with something that is not a page. The feed's cursor does not move.
    fn read_after(&mut self, after: u64, limit: usize) -> Result<ReadResponse, FeedUnavailable>;
}

/// The replica could not be read. Nothing was taken from it and the cursor did not move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the Receipt WAL replica could not be read")]
pub struct FeedUnavailable;

/// Why a pull read nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum FeedError {
    /// The replica could not be read.
    #[error(transparent)]
    Unavailable(#[from] FeedUnavailable),
    /// The replica answered with a page that is not a page of records after the cursor: a
    /// position that does not come after the one before it, or a `next_after` that comes
    /// before the last record. Nothing on the page was taken, since the feed cannot tell which
    /// records it has already seen, and the cursor did not move.
    #[error("the Receipt WAL replica answered with a page that is not in position order")]
    PageOutOfOrder,
}

/// What a pull did with one page of records.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FeedReport {
    /// How many records the page held.
    pub records_read: usize,
    /// How many records did not verify against the roots, or were written by a workload the
    /// grants do not allow to write that kind of statement. Each is left behind.
    pub records_unverified: usize,
    /// How many verified records were of a kind the service does not act on.
    pub records_skipped: usize,
    /// How many intents the service put on record.
    pub intents_stored: usize,
    /// How many intents the service already held, as the same record.
    pub intents_already_held: usize,
    /// How many intents were read after their call deadline had passed.
    pub intents_expired: usize,
    /// The intents the service refused, each with why. These are the record's own fault
    /// ([`MintError::ConflictingIntent`], [`MintError::IntentOutsideCallWindow`]) and the
    /// feed moved past them.
    pub intents_refused: Vec<(OperationId, MintError)>,
    /// How many outcomes moved a reservation ([`OutcomeRegistration::Applied`]).
    pub outcomes_applied: usize,
    /// How many outcomes the service had no reservation for, or contradicted one.
    pub outcomes_ignored: usize,
    /// The operation whose intent the service could not hold because its record is full
    /// ([`MintError::TooManyIntents`]). The pull stopped at that record, which the next pull
    /// reads again; the records after it on the page were not read.
    pub stopped: Option<OperationId>,
    /// Where the next pull starts: the position of the last record the feed dealt with.
    pub next_after: u64,
    /// Whether the feed has dealt with every record the replica said was durable when it
    /// answered. A feed that is not caught up should pull again without waiting.
    pub caught_up: bool,
}

/// A reader of one Receipt WAL replica's records for one [`TokenService`].
///
/// The roots are the ones the replica's node chains are certified under, and the grants are
/// the ones the replica holds: a feed built with other grants would attest statements the
/// replica would have refused, or refuse ones it holds. Build both from the deployment's
/// configuration, once.
#[derive(Debug, Clone)]
pub struct IntentFeed {
    profile: WalProfile,
    roots: TrustRoots,
    grants: WalAccess,
    cursor: u64,
    page_records: usize,
}

impl IntentFeed {
    /// A feed over the replica's records from the start, verifying under `roots` and `grants`.
    #[must_use]
    pub fn new(roots: TrustRoots, grants: WalAccess) -> Self {
        Self {
            roots,
            grants,
            cursor: 0,
            page_records: DEFAULT_PAGE_RECORDS,
            profile: WalProfile::PRODUCTION,
        }
    }

    /// Require the configured WAL custody profile on this feed alone.
    #[must_use]
    pub fn with_profile(mut self, profile: WalProfile) -> Self {
        self.profile = profile;
        self
    }

    /// The same feed, reading from the record after `position`: for a host that persisted
    /// where an earlier feed stopped. A position the replica has never written reads nothing
    /// until it does.
    #[must_use]
    pub fn starting_after(mut self, position: u64) -> Self {
        self.cursor = position;
        self
    }

    /// The same feed, asking for `records` records a page, held to at least one and at most
    /// [`MAX_PAGE_RECORDS`].
    #[must_use]
    pub fn with_page_records(mut self, records: usize) -> Self {
        self.page_records = records.clamp(1, MAX_PAGE_RECORDS);
        self
    }

    /// Where the next pull starts: the position of the last record the feed dealt with.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.cursor
    }

    /// Reads one page after the cursor from `source`, hands its intents and outcomes to
    /// `service`, and moves the cursor past the records it dealt with.
    ///
    /// Records are verified as of `now`: a record whose node chain is not in force at `now` is
    /// counted as unverified, as [`WalRecord::verify_with_chain`] holds it. A feed that reads a
    /// replica from the start long after the fact therefore does not attest old intents, which
    /// is right: an intent's call window is minutes, and an old one is held to nothing.
    ///
    /// # Errors
    /// Returns [`FeedError`] when the replica could not be read or answered with a page that
    /// is not in position order. The cursor did not move.
    pub fn pull(
        &mut self,
        source: &mut dyn RecordSource,
        service: &mut TokenService,
        now: UnixMillis,
    ) -> Result<FeedReport, FeedError> {
        let (after, limit) = self.next_read();
        let page = source.read_after(after, limit)?;
        self.apply_page(page, service, now)
    }

    /// The read the next page is to answer: the position to read after, and how many records
    /// to ask for. A host that reads the replica itself, off this thread, asks for exactly
    /// this and hands the answer to [`IntentFeed::apply_page`].
    #[must_use]
    pub fn next_read(&self) -> (u64, usize) {
        (self.cursor, self.page_records)
    }

    /// Deals with one page that was read after [`IntentFeed::cursor`]: what
    /// [`IntentFeed::pull`] does with the page its source returns.
    ///
    /// # Errors
    /// Returns [`FeedError::PageOutOfOrder`] when `page` is not in position order after the
    /// cursor. The cursor did not move.
    pub fn apply_page(
        &mut self,
        page: ReadResponse,
        service: &mut TokenService,
        now: UnixMillis,
    ) -> Result<FeedReport, FeedError> {
        if !in_position_order(self.cursor, &page) {
            return Err(FeedError::PageOutOfOrder);
        }
        let mut report = FeedReport {
            records_read: page.records.len(),
            ..FeedReport::default()
        };
        for wire in page.records {
            let verified = WalRecord::from_envelope(wire.envelope).and_then(|record| {
                record.verify_with_chain_for(&wire.node_chain, &self.roots, now, self.profile)
            });
            let Ok(verified) = verified else {
                report.records_unverified = report.records_unverified.saturating_add(1);
                self.cursor = wire.position;
                continue;
            };
            let (sorted, refused) = VerifiedRecords::from_verified([verified], &self.grants);
            report.records_unverified = report.records_unverified.saturating_add(refused.len());
            report.records_skipped = report.records_skipped.saturating_add(
                sorted
                    .mints
                    .len()
                    .saturating_add(sorted.task_grants.len())
                    .saturating_add(sorted.approval_uses.len())
                    .saturating_add(sorted.revocations.len()),
            );
            for intent in &sorted.intents {
                match service.register_durable_intent(intent, now) {
                    Ok(IntentRegistration::Stored) => {
                        report.intents_stored = report.intents_stored.saturating_add(1);
                    }
                    Ok(IntentRegistration::AlreadyHeld) => {
                        report.intents_already_held = report.intents_already_held.saturating_add(1);
                    }
                    Ok(IntentRegistration::Expired) => {
                        report.intents_expired = report.intents_expired.saturating_add(1);
                    }
                    Err(MintError::TooManyIntents(operation)) => {
                        // The record is not the service's yet: stop before it, so that the
                        // next pull offers it again.
                        report.stopped = Some(operation);
                        report.next_after = self.cursor;
                        return Ok(report);
                    }
                    Err(error) => report.intents_refused.push((operation_of(intent), error)),
                }
            }
            for outcome in &sorted.outcomes {
                match service.register_durable_outcome(outcome) {
                    OutcomeRegistration::Applied { .. } => {
                        report.outcomes_applied = report.outcomes_applied.saturating_add(1);
                    }
                    OutcomeRegistration::NoReservation | OutcomeRegistration::Contradicted => {
                        report.outcomes_ignored = report.outcomes_ignored.saturating_add(1);
                    }
                }
            }
            self.cursor = wire.position;
        }
        // An empty page may still say that the positions up to `next_after` hold nothing.
        self.cursor = self.cursor.max(page.next_after);
        report.next_after = self.cursor;
        report.caught_up = self.cursor >= page.last_position;
        Ok(report)
    }

    /// Verifies one page after the cursor without handing anything to the service and without
    /// moving the cursor. A quorum reader uses this so that a record seen on one replica is
    /// not yet authority.
    ///
    /// # Errors
    /// Returns [`FeedError::PageOutOfOrder`] when `page` is not in position order after the
    /// cursor.
    pub fn inspect_page(
        &self,
        page: &ReadResponse,
        now: UnixMillis,
    ) -> Result<InspectedPage, FeedError> {
        if !in_position_order(self.cursor, page) {
            return Err(FeedError::PageOutOfOrder);
        }
        let mut inspected = InspectedPage {
            records_read: page.records.len(),
            last_position: page.last_position,
            next_after: page.next_after,
            records: Vec::with_capacity(page.records.len()),
        };
        for wire in &page.records {
            inspected.records.push(self.inspect_record(wire, now));
        }
        Ok(inspected)
    }

    /// Moves the cursor to `position` when that is ahead of it. A quorum reader advances a
    /// replica only after it has held what that replica offered.
    pub fn advance_to(&mut self, position: u64) {
        self.cursor = self.cursor.max(position);
    }

    fn inspect_record(&self, wire: &WireRecord, now: UnixMillis) -> InspectedRecord {
        let verified = WalRecord::from_envelope(wire.envelope.clone()).and_then(|record| {
            record.verify_with_chain_for(&wire.node_chain, &self.roots, now, self.profile)
        });
        let Ok(verified) = verified else {
            return InspectedRecord {
                position: wire.position,
                kind: InspectedKind::Unverified,
            };
        };
        let (sorted, refused) = VerifiedRecords::from_verified([verified], &self.grants);
        if !refused.is_empty() {
            return InspectedRecord {
                position: wire.position,
                kind: InspectedKind::Unverified,
            };
        }
        if let Some(intent) = sorted.intents.into_iter().next() {
            return InspectedRecord {
                position: wire.position,
                kind: InspectedKind::Intent(Box::new(intent)),
            };
        }
        if let Some(outcome) = sorted.outcomes.into_iter().next() {
            return InspectedRecord {
                position: wire.position,
                kind: InspectedKind::Outcome(outcome),
            };
        }
        InspectedRecord {
            position: wire.position,
            kind: InspectedKind::Skipped,
        }
    }
}

/// One verified page, held without registering its statements.
#[derive(Debug, Clone, Default)]
pub struct InspectedPage {
    /// How many records the page held.
    pub records_read: usize,
    /// The replica's last durable position when it answered.
    pub last_position: u64,
    /// Where the replica says the next read starts.
    pub next_after: u64,
    /// Each record, in position order.
    pub records: Vec<InspectedRecord>,
}

/// One record of an inspected page.
#[derive(Debug, Clone)]
pub struct InspectedRecord {
    /// The replica's position of this record.
    pub position: u64,
    /// What verification and the grants made of it.
    pub kind: InspectedKind,
}

/// What a reader made of one record, before any quorum decision.
#[derive(Debug, Clone)]
pub enum InspectedKind {
    /// The envelope, chain or grant failed. The record is left behind.
    Unverified,
    /// A verified record of a kind the service does not act on.
    Skipped,
    /// A dispatch intent the grants allow.
    Intent(Box<Attested<DispatchIntent>>),
    /// A dispatch outcome the grants allow.
    Outcome(Attested<DispatchOutcome>),
}

fn operation_of(intent: &Attested<DispatchIntent>) -> OperationId {
    intent.statement().operation_id.clone()
}

/// Whether `page` is a page of records after `after`: each position comes after the one
/// before it, and the replica's `next_after` is no earlier than the last record.
fn in_position_order(after: u64, page: &ReadResponse) -> bool {
    let mut last = after;
    for record in &page.records {
        if record.position <= last {
            return false;
        }
        last = record.position;
    }
    page.next_after >= last
}
