//! The two streams that keep the Token Service current: the revocation list and the Receipt
//! WAL's dispatch intents.
//!
//! Both loops run for the life of the process, never stop on an error, and fail closed while
//! they are failing: a revocation stream that is down lets the heartbeat age until the mint
//! path refuses ([`crate::revocation`]). Independent WAL readers can make progress while one
//! stalls. A gateway still needs its quorum-acknowledged operation and exact intent digest.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, ensure};
use tatarus_core::Clock;
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{StreamEvent, unix_ms};
use tatarus_token_service::IntentFeed;
use tatarus_wal::{MtlsTransport, ReplicaSpec, StatementKind};
use tokio::time::sleep;

use crate::revocation::ReplicaView;
use crate::server::TokenEndpoint;

/// How long to wait before reconnecting a stream that ended.
const RECONNECT_AFTER: Duration = Duration::from_secs(1);
/// The longest wait for a stream to open or for its next event. The Revocation service sends a
/// heartbeat every second, so a stream silent for this long is dead.
const STREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// The longest wait for one page of Receipt WAL records.
const READ_TIMEOUT: Duration = Duration::from_secs(2);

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

/// Reads dispatch intents and outcomes from a Receipt WAL replica into the service.
pub struct IntentPump {
    transport: Arc<MtlsTransport>,
    replica: ReplicaSpec,
    feed: IntentFeed,
    observed_head: u64,
    intents_only: bool,
    endpoint: Arc<TokenEndpoint>,
    clock: Arc<dyn Clock>,
    poll: Duration,
}

impl std::fmt::Debug for IntentPump {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IntentPump")
            .field("cursor", &self.feed.cursor())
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
            intents_only: false,
            feed,
            endpoint,
            clock,
            poll,
        }
    }

    pub(crate) fn with_intents_only(mut self, enabled: bool) -> Self {
        self.intents_only = enabled;
        self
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

    /// Reads and applies one page. `true` when the cursor moved.
    async fn pull_once(&mut self) -> Result<bool> {
        let (after, limit) = self.feed.next_read();
        let mut page = self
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
        if self.intents_only {
            // After validating the entire page, skip ordinary non-intents
            // so they don't look like grant failures. Leave unknown types
            // (including test-profile records) to the profile-aware verifier.
            // The restricted grant set independently forbids any outcome.
            page.records.retain(|record| {
                matches!(
                    StatementKind::from_payload_type(&record.envelope.payload_type),
                    Some(StatementKind::DispatchIntent) | None
                )
            });
        }
        let report = self
            .endpoint
            .apply_intent_page(&mut self.feed, page, self.clock.now())
            .context("apply a page of the receipt WAL")?;
        // IntentFeed alone advances the cursor. A full registry may have
        // stopped in the middle of this page, before the first unheld intent.
        self.observed_head = head;
        if report.records_unverified > 0 || !report.intents_refused.is_empty() {
            tracing::warn!(
                unverified = report.records_unverified,
                refused = report.intents_refused.len(),
                "receipt WAL records were left behind"
            );
        }
        Ok(self.feed.cursor() != after)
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
mod tests {
    use super::valid_page;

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
}
