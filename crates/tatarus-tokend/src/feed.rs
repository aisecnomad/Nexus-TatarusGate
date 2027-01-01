//! The two streams that keep the Token Service current: the revocation list and the Receipt
//! WAL's dispatch intents.
//!
//! Both loops run for the life of the process, never stop on an error, and fail closed while
//! they are failing: a revocation stream that is down lets the heartbeat age until the mint
//! path refuses ([`crate::revocation`]). Independent WAL readers can make progress while one
//! stalls. A gateway still needs its quorum-acknowledged operation and exact intent digest.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tatarus_core::{Clock, OperationId, UnixMillis};
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{StreamEvent, unix_ms};
use tatarus_token_service::IntentFeed;
use tatarus_wal::{MtlsTransport, ReplicaSpec, Statement, WalRecord};
use tokio::time::sleep;

use crate::cursor::IntentCursorStore;
use crate::revocation::ReplicaView;
use crate::server::TokenEndpoint;

/// How long to wait before reconnecting a stream that ended.
const RECONNECT_AFTER: Duration = Duration::from_secs(1);
/// The longest wait for a stream to open or for its next event. The Revocation service sends a
/// heartbeat every second, so a stream silent for this long is dead.
const STREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest wait for one page of Receipt WAL records.
const READ_TIMEOUT: Duration = Duration::from_secs(2);
/// Safety retention window past `call_deadline` matching `tatarus-token-service` (`TS1`): 1 hour.
const INTENT_RETENTION_MS: i64 = 3_600_000;
/// Upper bound on live intents tracked by the pump for safe cursor computation.
const MAX_TRACKED_LIVE_INTENTS: usize = 65_536;

fn deadline(after: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(after)
        .unwrap_or_else(tokio::time::Instant::now)
}

/// Follows the Revocation service's push stream into a [`ReplicaView`].
pub struct RevocationFollower {
    client: DistributionClient,
    view: Arc<ReplicaView>,
}

impl std::fmt::Debug for RevocationFollower {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RevocationFollower").finish_non_exhaustive()
    }
}

impl RevocationFollower {
    /// A follower that feeds `view` from `client`.
    #[must_use]
    pub fn new(client: DistributionClient, view: Arc<ReplicaView>) -> Self {
        Self { client, view }
    }

    /// Reads the stream, and reads it again when it ends, until the task is dropped.
    pub async fn run(self) {
        loop {
            if let Err(error) = self.read_stream().await {
                // The reason is for the operator. Nothing from the stream is repeated into a
                // log: only the error the replica or the transport gave.
                tracing::warn!(%error, "revocation stream ended");
            }
            sleep(RECONNECT_AFTER).await;
        }
    }

    /// One connection: resume at the verified head, then apply every event.
    async fn read_stream(&self) -> Result<()> {
        let head = self.view.head();
        let opened = self.client.subscribe(&head, deadline(STREAM_TIMEOUT)).await;
        let mut stream = self.checked(opened)?;
        loop {
            let event = self.checked(stream.next(deadline(STREAM_TIMEOUT)).await)?;
            match event {
                StreamEvent::Entry(entry) => self.refuse_on_error(self.view.apply_entry(&entry))?,
                StreamEvent::Heartbeat(heartbeat) => self.refuse_on_error(
                    self.view
                        .apply_heartbeat(&heartbeat, unix_ms()?, Instant::now()),
                )?,
            }
        }
    }

    /// A transport loss lets the last heartbeat age. A protocol error discards it at once:
    /// what came over the connection is not what the authority sent.
    fn checked<T>(&self, received: Result<T, ReadError>) -> Result<T> {
        if let Err(error) = &received
            && error.invalidates_proof()
        {
            self.view.require_fresh_heartbeat();
        }
        Ok(received?)
    }

    /// An entry or heartbeat the replica refused is not the authority's. The proof is dropped
    /// and the connection ends, so a fresh one is verified from the head.
    fn refuse_on_error<T, E>(&self, result: Result<T, E>) -> Result<T>
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        result.map_err(|error| {
            self.view.require_fresh_heartbeat();
            anyhow::Error::new(error)
        })
    }
}

enum PageObservation {
    Intent {
        position: u64,
        operation: OperationId,
        deadline: UnixMillis,
    },
    Outcome {
        position: u64,
        operation: OperationId,
    },
}

#[derive(Default)]
struct LiveIntentWindow {
    live_intents: BTreeMap<OperationId, (u64, UnixMillis)>,
    overflow_floor: Option<u64>,
    overflow_until: Option<UnixMillis>,
}

impl LiveIntentWindow {
    fn len(&self) -> usize {
        self.live_intents.len()
    }

    fn observe_and_safe_cursor(
        &mut self,
        observations: &[PageObservation],
        new_cursor: u64,
        now: UnixMillis,
    ) -> u64 {
        for obs in observations {
            match obs {
                PageObservation::Intent {
                    position,
                    operation,
                    deadline,
                } if *position <= new_cursor => {
                    if deadline.0.saturating_add(INTENT_RETENTION_MS) > now.0 {
                        if self.live_intents.contains_key(operation)
                            || self.live_intents.len() < MAX_TRACKED_LIVE_INTENTS
                        {
                            self.live_intents
                                .entry(operation.clone())
                                .or_insert((*position, *deadline));
                        } else {
                            self.overflow_floor = Some(match self.overflow_floor {
                                Some(current) => current.min(*position),
                                None => *position,
                            });
                            self.overflow_until = Some(match self.overflow_until {
                                Some(current) if current.0 >= deadline.0 => current,
                                _ => *deadline,
                            });
                        }
                    }
                }
                PageObservation::Outcome {
                    position,
                    operation,
                } if *position <= new_cursor => {
                    self.live_intents.remove(operation);
                }
                PageObservation::Intent { .. } | PageObservation::Outcome { .. } => {}
            }
        }
        self.live_intents
            .retain(|_, (_, deadline)| deadline.0.saturating_add(INTENT_RETENTION_MS) > now.0);
        if self
            .overflow_until
            .is_some_and(|deadline| deadline.0.saturating_add(INTENT_RETENTION_MS) <= now.0)
        {
            self.overflow_floor = None;
            self.overflow_until = None;
        }
        let min_live = self.live_intents.values().map(|(pos, _)| *pos).min();
        match (min_live, self.overflow_floor) {
            (Some(a), Some(b)) => new_cursor.min(a.min(b).saturating_sub(1)),
            (Some(a), None) | (None, Some(a)) => new_cursor.min(a.saturating_sub(1)),
            (None, None) => new_cursor,
        }
    }
}

/// Reads dispatch intents and outcomes from a Receipt WAL replica into the service.
pub struct IntentPump {
    transport: Arc<MtlsTransport>,
    replica: ReplicaSpec,
    feed: IntentFeed,
    observed_head: u64,
    endpoint: Arc<TokenEndpoint>,
    clock: Arc<dyn Clock>,
    poll: Duration,
    cursor_store: Option<Arc<IntentCursorStore>>,
    live_window: LiveIntentWindow,
}

impl std::fmt::Debug for IntentPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntentPump")
            .field("cursor", &self.feed.cursor())
            .field("live_intents", &self.live_window.len())
            .finish_non_exhaustive()
    }
}

impl IntentPump {
    /// A pump over `replica` that hands what it reads to `endpoint`'s service every `poll`.
    #[must_use]
    pub fn new(
        transport: Arc<MtlsTransport>,
        replica: ReplicaSpec,
        feed: IntentFeed,
        endpoint: Arc<TokenEndpoint>,
        clock: Arc<dyn Clock>,
        poll: Duration,
    ) -> Self {
        Self {
            transport,
            replica,
            observed_head: feed.cursor(),
            feed,
            endpoint,
            clock,
            poll,
            cursor_store: None,
            live_window: LiveIntentWindow::default(),
        }
    }

    /// Attaches a durable cursor store (`TD3`) so safe monotonic positions are
    /// persisted strictly before the earliest live (unexpired, unresolved)
    /// dispatch intent.
    #[must_use]
    pub fn with_cursor_store(mut self, store: Arc<IntentCursorStore>) -> Self {
        self.cursor_store = Some(store);
        self
    }

    /// Current in-memory WAL cursor of this replica's feed.
    #[must_use]
    pub fn cursor(&self) -> u64 {
        self.feed.cursor()
    }

    /// Pulls pages until the task is dropped. A page that moved the cursor is followed at once
    /// by the next, so a backlog drains without waiting a poll interval per page.
    pub async fn run(mut self) {
        loop {
            let moved = match self.pull_once().await {
                Ok(moved) => moved,
                Err(error) => {
                    tracing::warn!(%error, replica = %self.replica.identity, "receipt WAL intent feed failed");
                    false
                }
            };
            if !moved {
                sleep(self.poll).await;
            }
        }
    }

    /// Reads and applies one page. Returns `true` when the cursor moved.
    ///
    /// # Errors
    /// Returns an error if the replica cannot be read, returns a malformed or
    /// non-contiguous page, or applying the page fails.
    pub async fn pull_once(&mut self) -> Result<bool> {
        ensure!(
            self.feed
                .quorum_member()
                .is_none_or(|peer| peer == &self.replica),
            "authenticated WAL destination differs from the quorum member"
        );
        let (after, limit) = self.feed.next_read();
        let page = self
            .transport
            .read_page(&self.replica, after, limit, deadline(READ_TIMEOUT))
            .await
            .context("read a page of the receipt WAL")?;
        // A network WAL returns unfiltered pages. A position gap, rolled
        // back head or bogus continuation could hide a conflicting intent.
        let head = page.last_position;
        ensure!(
            valid_page(
                after,
                limit,
                self.observed_head,
                head,
                page.next_after,
                page.records.iter().map(|record| record.position)
            ),
            "invalid receipt WAL page"
        );

        let now = self.clock.now();
        let observations: Vec<PageObservation> = if self.cursor_store.is_some() {
            page.records
                .iter()
                .filter_map(|wire| {
                    let record = WalRecord::from_envelope(wire.envelope.clone()).ok()?;
                    let verified = record
                        .verify_with_chain_for(
                            &wire.node_chain,
                            self.feed.roots(),
                            now,
                            self.feed.profile(),
                        )
                        .ok()?;
                    match verified.statement().clone() {
                        Statement::Intent(intent) => Some(PageObservation::Intent {
                            position: wire.position,
                            operation: intent.operation_id,
                            deadline: intent.call_deadline,
                        }),
                        Statement::Outcome(outcome)
                            if outcome.outcome != tatarus_core::Outcome::Unknown =>
                        {
                            Some(PageObservation::Outcome {
                                position: wire.position,
                                operation: outcome.operation_id,
                            })
                        }
                        Statement::Outcome(_)
                        | Statement::TaskGrant(_)
                        | Statement::Mint(_)
                        | Statement::ApprovalUse(_)
                        | Statement::RevocationAccepted(_) => None,
                    }
                })
                .collect()
        } else {
            Vec::new()
        };

        let report = self
            .endpoint
            .apply_intent_page(&mut self.feed, page, now)
            .context("apply a page of the receipt WAL")?;
        // IntentFeed alone advances the cursor. A full registry may have
        // stopped in the middle of this page, before the first unheld intent.
        self.observed_head = head;
        let new_cursor = self.feed.cursor();
        if let Some(store) = &self.cursor_store {
            let safe_cursor =
                self.live_window
                    .observe_and_safe_cursor(&observations, new_cursor, now);
            if let Err(error) = store.advance(&self.replica.identity, safe_cursor) {
                tracing::warn!(
                    %error,
                    replica = %self.replica.identity,
                    "failed to persist receipt WAL intent cursor"
                );
            }
        }
        if report.records_unverified > 0 || !report.intents_refused.is_empty() {
            tracing::warn!(
                unverified = report.records_unverified,
                refused = report.intents_refused.len(),
                "receipt WAL records were left behind"
            );
        }
        Ok(new_cursor != after)
    }
}

fn valid_page(
    after: u64,
    limit: usize,
    observed_head: u64,
    head: u64,
    next_after: u64,
    positions: impl ExactSizeIterator<Item = u64>,
) -> bool {
    if positions.len() > limit
        || head < observed_head
        || next_after > head
        || (positions.len() == 0 && after < observed_head)
    {
        return false;
    }
    let mut previous = after;
    for position in positions {
        if previous.checked_add(1) != Some(position) {
            return false;
        }
        previous = position;
    }
    previous == next_after
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    use tatarus_core::{OperationId, SpiffeId, UnixMillis};
    use tempfile::TempDir;

    use super::{INTENT_RETENTION_MS, LiveIntentWindow, PageObservation, valid_page};
    use crate::cursor::IntentCursorStore;

    #[test]
    fn only_contiguous_bounded_pages_advance_a_replica_cursor() {
        let page = |head, next, positions: &[u64]| {
            valid_page(5, 2, 7, head, next, positions.iter().copied())
        };
        assert!(page(7, 7, &[6, 7]));
        assert!(page(8, 6, &[6]));
        // A concurrent append need not be on this page. Previously
        // advertised records, however, must not vanish.
        assert!(valid_page(5, 2, 5, 8, 5, [].into_iter()));
        assert!(!page(8, 5, &[]));
        assert!(!page(6, 6, &[6]));
        assert!(!page(7, 8, &[6, 7]));
        assert!(!page(8, 8, &[6, 7, 8]));
        assert!(!page(8, 8, &[6, 8]));
        assert!(!page(8, 7, &[7, 6]));
        assert!(!page(8, 6, &[6, 6]));
        assert!(!page(8, 5, &[5]));
        assert!(!page(8, 7, &[]));
        assert!(!valid_page(
            u64::MAX,
            1,
            u64::MAX,
            u64::MAX,
            0,
            [0].into_iter()
        ));
    }

    #[test]
    fn live_window_pins_cursor_before_live_intents_and_advances_on_outcome_or_expiry() {
        let dir = TempDir::new().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let cursor_path = dir.path().join("cursors.json");
        let store = IntentCursorStore::open(&cursor_path).unwrap();
        let replica = SpiffeId::parse("spiffe://corp.example/ns/tatarus/sa/wal-0").unwrap();

        let now = UnixMillis(1_800_000_000_000);
        let expired_deadline = UnixMillis(now.0 - INTENT_RETENTION_MS - 1);
        let live_deadline = UnixMillis(now.0 + 60_000);
        let op_old = OperationId::from_random([1; 16]);
        let op_live_a = OperationId::from_random([2; 16]);
        let op_live_b = OperationId::from_random([3; 16]);

        let mut window = LiveIntentWindow::default();
        // Page 1..=52: pos 10 expired intent, pos 50 live intent A, pos 52 live intent B.
        let safe = window.observe_and_safe_cursor(
            &[
                PageObservation::Intent {
                    position: 10,
                    operation: op_old,
                    deadline: expired_deadline,
                },
                PageObservation::Intent {
                    position: 50,
                    operation: op_live_a.clone(),
                    deadline: live_deadline,
                },
                PageObservation::Intent {
                    position: 52,
                    operation: op_live_b,
                    deadline: live_deadline,
                },
            ],
            52,
            now,
        );
        // Must pin strictly before earliest live intent (50 -> 49), skipping historical 1..=49!
        assert_eq!(safe, 49);
        assert_eq!(store.advance(&replica, safe).unwrap(), 49);

        // Outcome for A arrives at 55: earliest live intent is now B (52 -> 51).
        let safe = window.observe_and_safe_cursor(
            &[PageObservation::Outcome {
                position: 55,
                operation: op_live_a,
            }],
            55,
            now,
        );
        assert_eq!(safe, 51);
        assert_eq!(store.advance(&replica, safe).unwrap(), 51);

        // Once B's deadline + retention window elapses, safe cursor catches up to head 55!
        let later = UnixMillis(live_deadline.0 + INTENT_RETENTION_MS);
        let safe = window.observe_and_safe_cursor(&[], 55, later);
        assert_eq!(safe, 55);
        assert_eq!(store.advance(&replica, safe).unwrap(), 55);
        drop(store);

        // Reopen simulates restart: resumes at 55 instead of scanning from 0!
        let reopened = IntentCursorStore::open(&cursor_path).unwrap();
        assert_eq!(reopened.cursor_for(&replica), 55);
    }
}
