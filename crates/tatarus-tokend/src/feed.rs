//! The two streams that keep the Token Service current: the revocation list and the Receipt
//! WAL's dispatch intents.
//!
//! Both loops run for the life of the process, never stop on an error, and fail closed while
//! they are failing: a revocation stream that is down lets the heartbeat age until the mint
//! path refuses ([`crate::revocation`]), and an intent feed that is down means the service
//! holds no durable intent to mint a high-impact token against. Neither loop ever widens what
//! the service allows.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::{Context, Result};
use tatarus_core::Clock;
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{StreamEvent, unix_ms};
use tatarus_token_service::IntentFeed;
use tatarus_wal::{MtlsTransport, ReplicaSpec};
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
            feed,
            endpoint,
            clock,
            poll,
        }
    }

    /// Pulls pages until the task is dropped. A page that moved the cursor is followed at once
    /// by the next, so a backlog drains without waiting a poll interval per page.
    pub async fn run(mut self) {
        loop {
            let moved = match self.pull_once().await {
                Ok(moved) => moved,
                Err(error) => {
                    tracing::warn!(%error, "receipt WAL intent feed failed");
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
        let page = self
            .transport
            .read_page(&self.replica, after, limit, deadline(READ_TIMEOUT))
            .await
            .context("read a page of the receipt WAL")?;
        let report = self
            .endpoint
            .apply_intent_page(&mut self.feed, page, self.clock.now())
            .context("apply a page of the receipt WAL")?;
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
