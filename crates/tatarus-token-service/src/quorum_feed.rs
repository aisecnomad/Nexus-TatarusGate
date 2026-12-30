//! The Token Service's reader of every configured Receipt WAL replica.
//!
//! A write quorum is a durability rule, not consensus (ADR 0010): a replica can hold a
//! signed record that never reached a quorum, because a write was interrupted or refused
//! after that replica stored it. Reading one replica therefore proves that the record
//! verified under the pinned roots and the grants, and that this replica stored it. It
//! does not prove that a quorum holds it.
//!
//! Accepting an intent from whichever replica has it would widen that gap: any one replica
//! could then supply a signed intent that was never quorum-committed. This reader keeps the
//! same signature, trust-root, custody, grant, tenant and freshness checks as [`IntentFeed`],
//! and registers an intent or an outcome only after the same digest has been verified on a
//! quorum of the configured replicas. One replica that is down, slow, lagging, returning
//! garbage or withholding records cannot block a record the others still hold as a quorum,
//! and cannot by itself supply a record the quorum does not hold. With fewer than a quorum
//! of replicas answering, nothing new is registered.
//!
//! The same digest from several replicas is one record. A second, different signed intent
//! for an operation is refused even when only one replica holds it, and the refusal is
//! reported. Memory is bounded: each replica keeps one cursor and one page, and the pending
//! set is capped at [`MAX_INTENTS_ON_RECORD`].

use std::collections::{BTreeMap, BTreeSet};

use tatarus_core::{OperationId, Sha256Digest, SpiffeId, UnixMillis};
use tatarus_trust::TrustRoots;
use tatarus_wal::statement::{DispatchIntent, DispatchOutcome};
use tatarus_wal::wire::ReadResponse;
use tatarus_wal::{WalAccess, WalProfile};

use crate::intent_feed::{FeedError, FeedReport, InspectedKind, IntentFeed};
use crate::service::{
    IntentRegistration, MAX_INTENT_CALL_WINDOW, MAX_INTENTS_ON_RECORD, MintError,
    OutcomeRegistration, TokenService, contradiction_kept_until,
};

/// Reads every configured replica and registers a statement only after a quorum holds it.
#[derive(Debug, Clone)]
pub struct QuorumIntentFeed {
    replicas: Vec<SpiffeId>,
    feeds: Vec<IntentFeed>,
    quorum: usize,
    pending_intents: BTreeMap<Sha256Digest, PendingIntent>,
    intent_holders: BTreeMap<Sha256Digest, BTreeSet<usize>>,
    intent_keep_until: BTreeMap<Sha256Digest, UnixMillis>,
    intent_remember_until: BTreeMap<Sha256Digest, UnixMillis>,
    digest_operation: BTreeMap<Sha256Digest, OperationId>,
    operation_intents: BTreeMap<OperationId, BTreeSet<Sha256Digest>>,
    pending_outcomes: BTreeMap<Sha256Digest, PendingOutcome>,
    outcome_holders: BTreeMap<Sha256Digest, BTreeSet<usize>>,
    outcome_keep_until: BTreeMap<Sha256Digest, UnixMillis>,
    registered_intents: BTreeSet<Sha256Digest>,
    applied_outcomes: BTreeSet<Sha256Digest>,
    contradicted: BTreeMap<OperationId, UnixMillis>,
}

#[derive(Debug, Clone)]
struct PendingIntent {
    intent: tatarus_wal::reconcile::Attested<DispatchIntent>,
}

#[derive(Debug, Clone)]
struct PendingOutcome {
    outcome: tatarus_wal::reconcile::Attested<DispatchOutcome>,
}

/// What one replica's page did, including conflicts the quorum reader refused.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct QuorumFeedReport {
    /// The per-replica read, before the quorum decision.
    pub page: FeedReport,
    /// Operations refused because two signed intents were read for them.
    pub conflicts: Vec<OperationId>,
}

impl QuorumIntentFeed {
    /// A reader of `replicas`, requiring `quorum` holders of the same digest.
    ///
    /// # Errors
    /// Returns an error when there are no replicas, more than the WAL allows, a duplicate
    /// identity, or a quorum that is not a strict majority of several replicas (or not one
    /// of a single replica).
    pub fn new(
        roots: TrustRoots,
        grants: WalAccess,
        replicas: Vec<SpiffeId>,
        quorum: usize,
    ) -> Result<Self, QuorumFeedConfigError> {
        if replicas.is_empty() {
            return Err(QuorumFeedConfigError::NoReplicas);
        }
        if replicas.len() > tatarus_wal::client::MAX_REPLICAS {
            return Err(QuorumFeedConfigError::TooManyReplicas);
        }
        let mut seen = BTreeSet::new();
        for replica in &replicas {
            if !seen.insert(replica.clone()) {
                return Err(QuorumFeedConfigError::DuplicateReplica);
            }
        }
        match (replicas.as_slice(), quorum) {
            ([_], 1) => {}
            ([_], _) => return Err(QuorumFeedConfigError::Quorum),
            (_, q) if q >= 2 && q <= replicas.len() && q.saturating_mul(2) > replicas.len() => {}
            _ => return Err(QuorumFeedConfigError::Quorum),
        }
        let feeds = replicas
            .iter()
            .map(|_| IntentFeed::new(roots.clone(), grants.clone()))
            .collect();
        Ok(Self {
            replicas,
            feeds,
            quorum,
            pending_intents: BTreeMap::new(),
            intent_holders: BTreeMap::new(),
            intent_keep_until: BTreeMap::new(),
            intent_remember_until: BTreeMap::new(),
            digest_operation: BTreeMap::new(),
            operation_intents: BTreeMap::new(),
            pending_outcomes: BTreeMap::new(),
            outcome_holders: BTreeMap::new(),
            outcome_keep_until: BTreeMap::new(),
            registered_intents: BTreeSet::new(),
            applied_outcomes: BTreeSet::new(),
            contradicted: BTreeMap::new(),
        })
    }

    /// Require the configured WAL custody profile on every replica feed.
    #[must_use]
    pub fn with_profile(mut self, profile: WalProfile) -> Self {
        self.feeds = self
            .feeds
            .into_iter()
            .map(|feed| feed.with_profile(profile))
            .collect();
        self
    }

    /// The configured replica identities, in configuration order.
    #[must_use]
    pub fn replicas(&self) -> &[SpiffeId] {
        &self.replicas
    }

    /// How many holders of one digest are required.
    #[must_use]
    pub const fn quorum(&self) -> usize {
        self.quorum
    }

    /// The index of `replica`, if this reader was built for it.
    #[must_use]
    pub fn index_of(&self, replica: &SpiffeId) -> Option<usize> {
        self.replicas.iter().position(|id| id == replica)
    }

    /// The next read for replica `index`.
    #[must_use]
    pub fn next_read(&self, index: usize) -> Option<(u64, usize)> {
        self.feeds.get(index).map(IntentFeed::next_read)
    }

    /// The cursor of replica `index`.
    #[must_use]
    pub fn cursor(&self, index: usize) -> Option<u64> {
        self.feeds.get(index).map(IntentFeed::cursor)
    }

    /// Inspects one page from replica `index`, records holders, and registers a statement
    /// only after a quorum of replicas has offered the same digest.
    ///
    /// # Errors
    /// Returns [`FeedError::PageOutOfOrder`] when the page is not in order after that
    /// replica's cursor. The cursor did not move. An unknown index is also refused as
    /// out of order, so a caller cannot apply a page to a replica this reader does not hold.
    pub fn apply_page(
        &mut self,
        index: usize,
        page: ReadResponse,
        service: &mut TokenService,
        now: UnixMillis,
    ) -> Result<QuorumFeedReport, FeedError> {
        let Some(feed) = self.feeds.get(index) else {
            return Err(FeedError::PageOutOfOrder);
        };
        let inspected = feed.inspect_page(&page, now)?;
        let mut report = QuorumFeedReport {
            page: FeedReport {
                records_read: inspected.records_read,
                ..FeedReport::default()
            },
            conflicts: Vec::new(),
        };
        self.forget_expired(now);
        for record in inspected.records {
            match record.kind {
                InspectedKind::Unverified => {
                    report.page.records_unverified =
                        report.page.records_unverified.saturating_add(1);
                }
                InspectedKind::Skipped => {
                    report.page.records_skipped = report.page.records_skipped.saturating_add(1);
                }
                InspectedKind::Intent(intent) => {
                    if !self.hold_intent(index, *intent, service, now, &mut report) {
                        report.page.stopped = report.page.stopped.clone().or_else(|| {
                            self.pending_intents
                                .values()
                                .next()
                                .map(|pending| pending.intent.statement().operation_id.clone())
                        });
                        report.page.next_after = self.cursor(index).unwrap_or(0);
                        report.page.caught_up = false;
                        return Ok(report);
                    }
                }
                InspectedKind::Outcome(outcome) => {
                    self.hold_outcome(index, outcome, service, &mut report);
                }
            }
            if let Some(feed) = self.feeds.get_mut(index) {
                feed.advance_to(record.position);
            }
        }
        let next = self.cursor(index).unwrap_or(0).max(inspected.next_after);
        if let Some(feed) = self.feeds.get_mut(index) {
            feed.advance_to(next);
        }
        report.page.next_after = self.cursor(index).unwrap_or(0);
        report.page.caught_up = report.page.next_after >= inspected.last_position;
        Ok(report)
    }

    fn hold_intent(
        &mut self,
        index: usize,
        intent: tatarus_wal::reconcile::Attested<DispatchIntent>,
        service: &mut TokenService,
        now: UnixMillis,
        report: &mut QuorumFeedReport,
    ) -> bool {
        let digest = intent.digest();
        let operation = intent.statement().operation_id.clone();
        let known =
            self.pending_intents.contains_key(&digest) || self.registered_intents.contains(&digest);
        if !known && self.bookkeeping_full() {
            report.page.stopped = Some(operation);
            return false;
        }
        let keep_until = intent
            .statement()
            .call_deadline
            .plus(MAX_INTENT_CALL_WINDOW);
        if !self.registered_intents.contains(&digest) {
            self.pending_intents
                .entry(digest)
                .or_insert_with(|| PendingIntent {
                    intent: intent.clone(),
                });
        }
        self.intent_holders.entry(digest).or_default().insert(index);
        self.intent_keep_until.entry(digest).or_insert(keep_until);
        self.intent_remember_until
            .entry(digest)
            .or_insert_with(|| contradiction_kept_until(keep_until));
        self.digest_operation
            .entry(digest)
            .or_insert_with(|| operation.clone());
        let digests = self.operation_intents.entry(operation.clone()).or_default();
        digests.insert(digest);
        if digests.len() > 1 || self.contradicted.contains_key(&operation) {
            return self.contradict(&operation, service, now, report);
        }
        let holders = self
            .intent_holders
            .get(&digest)
            .map(BTreeSet::len)
            .unwrap_or(0);
        if holders < self.quorum {
            return true;
        }
        self.register_intent(digest, service, now, report)
    }

    fn contradict(
        &mut self,
        operation: &OperationId,
        service: &mut TokenService,
        now: UnixMillis,
        report: &mut QuorumFeedReport,
    ) -> bool {
        match service.contradict_intent(operation, now) {
            Ok(()) => {
                self.contradicted
                    .insert(operation.clone(), contradiction_kept_until(now));
                if !report.conflicts.iter().any(|seen| seen == operation) {
                    report.conflicts.push(operation.clone());
                }
                report.page.intents_refused.push((
                    operation.clone(),
                    MintError::ConflictingIntent(operation.clone()),
                ));
                true
            }
            Err(MintError::TooManyIntents(stopped)) => {
                report.page.stopped = Some(stopped);
                false
            }
            Err(error) => {
                report.page.intents_refused.push((operation.clone(), error));
                true
            }
        }
    }

    fn register_intent(
        &mut self,
        digest: Sha256Digest,
        service: &mut TokenService,
        now: UnixMillis,
        report: &mut QuorumFeedReport,
    ) -> bool {
        let Some(pending) = self.pending_intents.get(&digest).cloned() else {
            return true;
        };
        match service.register_durable_intent(&pending.intent, now) {
            Ok(IntentRegistration::Stored) => {
                report.page.intents_stored = report.page.intents_stored.saturating_add(1);
                self.registered_intents.insert(digest);
                self.pending_intents.remove(&digest);
            }
            Ok(IntentRegistration::AlreadyHeld) => {
                report.page.intents_already_held =
                    report.page.intents_already_held.saturating_add(1);
                self.registered_intents.insert(digest);
                self.pending_intents.remove(&digest);
            }
            Ok(IntentRegistration::Expired) => {
                report.page.intents_expired = report.page.intents_expired.saturating_add(1);
                self.pending_intents.remove(&digest);
            }
            Err(MintError::TooManyIntents(operation)) => {
                report.page.stopped = Some(operation);
                return false;
            }
            Err(error) => {
                report
                    .page
                    .intents_refused
                    .push((pending.intent.statement().operation_id.clone(), error));
                self.pending_intents.remove(&digest);
            }
        }
        true
    }

    fn hold_outcome(
        &mut self,
        index: usize,
        outcome: tatarus_wal::reconcile::Attested<DispatchOutcome>,
        service: &mut TokenService,
        report: &mut QuorumFeedReport,
    ) {
        let digest = outcome.digest();
        if self.applied_outcomes.contains(&digest) {
            report.page.outcomes_ignored = report.page.outcomes_ignored.saturating_add(1);
            return;
        }
        if !self.pending_outcomes.contains_key(&digest)
            && self.pending_outcomes.len() >= MAX_INTENTS_ON_RECORD
        {
            report.page.outcomes_ignored = report.page.outcomes_ignored.saturating_add(1);
            return;
        }
        self.pending_outcomes
            .entry(digest)
            .or_insert_with(|| PendingOutcome {
                outcome: outcome.clone(),
            });
        self.outcome_holders
            .entry(digest)
            .or_default()
            .insert(index);
        self.outcome_keep_until
            .entry(digest)
            .or_insert_with(|| contradiction_kept_until(outcome.statement().time));
        let holders = self
            .outcome_holders
            .get(&digest)
            .map(BTreeSet::len)
            .unwrap_or(0);
        if holders < self.quorum {
            return;
        }
        let Some(pending) = self.pending_outcomes.remove(&digest) else {
            return;
        };
        match service.register_durable_outcome(&pending.outcome) {
            OutcomeRegistration::Applied { .. } => {
                report.page.outcomes_applied = report.page.outcomes_applied.saturating_add(1);
            }
            OutcomeRegistration::NoReservation | OutcomeRegistration::Contradicted => {
                report.page.outcomes_ignored = report.page.outcomes_ignored.saturating_add(1);
            }
        }
        self.applied_outcomes.insert(digest);
        self.outcome_holders.remove(&digest);
        self.pending_outcomes.remove(&digest);
    }

    fn bookkeeping_full(&self) -> bool {
        self.pending_intents
            .len()
            .saturating_add(self.registered_intents.len())
            >= MAX_INTENTS_ON_RECORD
    }

    fn forget_expired(&mut self, now: UnixMillis) {
        let expired: Vec<Sha256Digest> = self
            .intent_keep_until
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(digest, _)| *digest)
            .collect();
        for digest in expired {
            self.pending_intents.remove(&digest);
            self.registered_intents.remove(&digest);
            self.intent_holders.remove(&digest);
            self.intent_keep_until.remove(&digest);
        }
        let forgotten: Vec<Sha256Digest> = self
            .intent_remember_until
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(digest, _)| *digest)
            .collect();
        for digest in forgotten {
            if let Some(operation) = self.digest_operation.remove(&digest) {
                self.drop_operation_digest(&operation, digest, now);
            }
            self.intent_remember_until.remove(&digest);
        }
        self.contradicted.retain(|_, until| *until > now);
        let expired_outcomes: Vec<Sha256Digest> = self
            .outcome_keep_until
            .iter()
            .filter(|(_, until)| **until <= now)
            .map(|(digest, _)| *digest)
            .collect();
        for digest in expired_outcomes {
            self.pending_outcomes.remove(&digest);
            self.outcome_holders.remove(&digest);
            self.outcome_keep_until.remove(&digest);
            self.applied_outcomes.remove(&digest);
        }
    }

    fn drop_operation_digest(
        &mut self,
        operation: &OperationId,
        digest: Sha256Digest,
        now: UnixMillis,
    ) {
        if let Some(digests) = self.operation_intents.get_mut(operation) {
            digests.remove(&digest);
            let contradicted = self
                .contradicted
                .get(operation)
                .is_some_and(|until| *until > now);
            if digests.is_empty() && !contradicted {
                self.operation_intents.remove(operation);
            }
        }
    }
}

/// Why a quorum reader could not be built.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum QuorumFeedConfigError {
    /// No replica was named.
    #[error("an intent feed needs at least one replica")]
    NoReplicas,
    /// More replicas than a Receipt WAL configuration may name.
    #[error("an intent feed cannot name more replicas than the Receipt WAL allows")]
    TooManyReplicas,
    /// The same replica identity was named twice.
    #[error("an intent feed cannot name the same replica twice")]
    DuplicateReplica,
    /// The quorum is not one of one replica, or not a strict majority of several.
    #[error("an intent feed quorum must be a strict majority of the replicas")]
    Quorum,
}
