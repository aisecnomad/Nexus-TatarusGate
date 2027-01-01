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
//! In replicated mode, create a separate [`IntentFeed::for_quorum_member`] for each
//! authenticated member. Each cursor advances independently. A provisional intent
//! occupies a bounded store slot, but only matching copies on a quorum make it
//! available to a mint. Outcome observations belong to the corresponding reservation.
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

use tatarus_core::{OperationId, Outcome, UnixMillis};
use tatarus_trust::TrustRoots;
use tatarus_wal::client::QuorumSet;
use tatarus_wal::reconcile::VerifiedRecords;
use tatarus_wal::record::{WalRecord, Writer};
use tatarus_wal::statement::DispatchIntent;
use tatarus_wal::wire::ReadResponse;
use tatarus_wal::{ReplicaSpec, WalAccess, WalProfile};

use crate::service::{IntentRegistration, MintError, OutcomeRegistration, TokenService};

#[cfg(doc)]
use tatarus_wal::reconcile::Attested;

/// The most records a pull asks a replica for. The replica caps a page at the same count
/// ([`tatarus_wal::store::MAX_PAGE_RECORDS`]), so asking for more changes nothing.
pub const MAX_PAGE_RECORDS: usize = tatarus_wal::store::MAX_PAGE_RECORDS;
/// The page a feed reads unless told otherwise.
pub const DEFAULT_PAGE_RECORDS: usize = 100;

/// One cryptographically verified, grant-authorized WAL observation emitted by
/// [`IntentFeed::apply_page_observed`] for safe durable cursor checkpointing (`TD3`).
///
/// Unverified records, unauthorized writers, `Outcome::Unknown`, contradicted
/// outcomes, and pre-quorum outcomes are never emitted as terminal removals.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VerifiedFeedObservation {
    /// An authenticated dispatch intent accepted by (or pending quorum for) the
    /// service at WAL `position`.
    Intent {
        /// Monotonic WAL position on this replica.
        position: u64,
        /// Operation identifier named by the intent.
        operation: OperationId,
        /// Call deadline from the verified intent statement.
        deadline: UnixMillis,
        /// Verified writer identity that dispatched the intent.
        writer: Writer,
    },
    /// An authenticated, non-contradicted **terminal** outcome (`outcome != Outcome::Unknown`)
    /// that reached quorum (or single-replica durability) at WAL `position`.
    TerminalOutcome {
        /// Monotonic WAL position on this replica.
        position: u64,
        /// Operation identifier resolved by the outcome.
        operation: OperationId,
        /// Verified writer identity that signed the outcome.
        writer: Writer,
        /// Whether this outcome is a human-resolver decision (which may legitimately
        /// be signed by a different workload than the dispatching instance).
        persons_decision: bool,
    },
}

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
    /// Verified observations awaiting matching records from distinct WAL members.
    pub pending_quorum: usize,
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
    member: Option<(ReplicaSpec, usize)>,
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
            member: None,
        }
    }

    /// One cursor of an independently authenticated multi-replica reader.
    /// The host must keep a fixed membership and authenticate the exact
    /// selected peer before supplying pages. Never mix topologies on a service.
    /// Returns None for a peer outside the validated write configuration.
    #[must_use]
    pub fn for_quorum_member(
        roots: TrustRoots,
        grants: WalAccess,
        members: &QuorumSet,
        peer: &ReplicaSpec,
    ) -> Option<Self> {
        members.replicas().contains(peer).then(|| Self {
            member: Some((peer.clone(), members.quorum())),
            ..Self::new(roots, grants)
        })
    }

    /// The exact peer whose pages this reader counts towards a quorum.
    #[must_use]
    pub fn quorum_member(&self) -> Option<&ReplicaSpec> {
        self.member.as_ref().map(|(peer, _)| peer)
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
        self.apply_page_observed(page, service, now)
            .map(|(report, _)| report)
    }

    /// Like [`Self::apply_page`], also returning the cryptographically verified
    /// intent and terminal-outcome observations accepted during this page so a
    /// durable cursor store (`TD3`) advances only on authenticated records.
    ///
    /// # Errors
    /// Returns [`FeedError::PageOutOfOrder`] when `page` is not in position order after the
    /// cursor. The cursor did not move.
    pub fn apply_page_observed(
        &mut self,
        page: ReadResponse,
        service: &mut TokenService,
        now: UnixMillis,
    ) -> Result<(FeedReport, Vec<VerifiedFeedObservation>), FeedError> {
        if !in_position_order(self.cursor, &page) {
            return Err(FeedError::PageOutOfOrder);
        }
        let mut report = FeedReport {
            records_read: page.records.len(),
            ..FeedReport::default()
        };
        let mut observations = Vec::new();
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
                let registration = match &self.member {
                    Some((peer, quorum)) => {
                        service.register_replica_intent(intent, now, &peer.identity, *quorum)
                    }
                    None => service.register_durable_intent(intent, now).map(Some),
                };
                match registration {
                    Ok(None) => {
                        report.pending_quorum = report.pending_quorum.saturating_add(1);
                        observations.push(VerifiedFeedObservation::Intent {
                            position: wire.position,
                            operation: operation_of(intent),
                            deadline: intent.statement().call_deadline,
                            writer: intent.writer().clone(),
                        });
                    }
                    Ok(Some(IntentRegistration::Stored)) => {
                        report.intents_stored = report.intents_stored.saturating_add(1);
                        observations.push(VerifiedFeedObservation::Intent {
                            position: wire.position,
                            operation: operation_of(intent),
                            deadline: intent.statement().call_deadline,
                            writer: intent.writer().clone(),
                        });
                    }
                    Ok(Some(IntentRegistration::AlreadyHeld)) => {
                        report.intents_already_held = report.intents_already_held.saturating_add(1);
                        observations.push(VerifiedFeedObservation::Intent {
                            position: wire.position,
                            operation: operation_of(intent),
                            deadline: intent.statement().call_deadline,
                            writer: intent.writer().clone(),
                        });
                    }
                    Ok(Some(IntentRegistration::Expired)) => {
                        report.intents_expired = report.intents_expired.saturating_add(1);
                    }
                    Err(MintError::TooManyIntents(operation)) => {
                        // The record is not the service's yet: stop before it, so that the
                        // next pull offers it again.
                        report.stopped = Some(operation);
                        report.next_after = self.cursor;
                        return Ok((report, observations));
                    }
                    Err(error) => report.intents_refused.push((operation_of(intent), error)),
                }
            }
            for outcome in &sorted.outcomes {
                let registration = match &self.member {
                    Some((peer, quorum)) => {
                        service.register_replica_outcome(outcome, &peer.identity, *quorum)
                    }
                    None => Some(service.register_durable_outcome(outcome)),
                };
                let is_terminal = outcome.statement().outcome != Outcome::Unknown;
                match registration {
                    None => report.pending_quorum = report.pending_quorum.saturating_add(1),
                    Some(OutcomeRegistration::Applied { .. }) => {
                        report.outcomes_applied = report.outcomes_applied.saturating_add(1);
                        if is_terminal {
                            observations.push(VerifiedFeedObservation::TerminalOutcome {
                                position: wire.position,
                                operation: outcome.statement().operation_id.clone(),
                                writer: outcome.writer().clone(),
                                persons_decision: outcome.statement().is_persons_decision(),
                            });
                        }
                    }
                    Some(OutcomeRegistration::NoReservation) => {
                        report.outcomes_ignored = report.outcomes_ignored.saturating_add(1);
                        // Read-only / non-cumulative calls hold no reservation in TokenService
                        // yet still emit an authenticated terminal DispatchOutcome; emit it so
                        // the cursor window can retire matching-writer live intents safely.
                        if is_terminal {
                            observations.push(VerifiedFeedObservation::TerminalOutcome {
                                position: wire.position,
                                operation: outcome.statement().operation_id.clone(),
                                writer: outcome.writer().clone(),
                                persons_decision: outcome.statement().is_persons_decision(),
                            });
                        }
                    }
                    Some(OutcomeRegistration::Contradicted) => {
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
        Ok((report, observations))
    }
}

fn operation_of(intent: &tatarus_wal::reconcile::Attested<DispatchIntent>) -> OperationId {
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
