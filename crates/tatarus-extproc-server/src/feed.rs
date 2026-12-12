//! Keeps the deployment's revocation replica current.
//!
//! Every call on the gateway reads one [`Replica`]: its kills and the age of
//! its freshness proof. [`follow`] subscribes to the revocation authority's
//! distribution service from the replica's verified head, applies each signed
//! entry and heartbeat as it arrives, and subscribes again
//! [`RETRY_INTERVAL`] after the stream ends. The authority sends a heartbeat
//! every second, so a stream that is silent for [`STREAM_TIMEOUT`] is taken
//! for lost.
//!
//! Nothing here decides whether a call may run; the replica does, and it
//! fails closed:
//!
//! - It admits nothing until it has verified a heartbeat for its head.
//! - Each entry it applies voids the held proof until a heartbeat for the
//!   new head arrives.
//! - An answer that shows the held proof can no longer be trusted (a rejected
//!   resume head, a response that does not verify, an identity the authority
//!   refuses) voids it at once ([`ReadError::invalidates_proof`]). Any other
//!   loss lets the proof age, so the replica's freshness window applies.
//!
//! The replica's lock is held only while one event is applied, never across
//! a read from the network.

use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use tatarus_revocation::Freshness;
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{Replica, StreamEvent, unix_ms};

/// How long to wait before subscribing again after a stream ends.
pub const RETRY_INTERVAL: Duration = Duration::from_secs(1);

/// How long a subscription may take to open.
pub const SUBSCRIBE_TIMEOUT: Duration = Duration::from_secs(3);

/// How long a stream may stay silent: three of the authority's heartbeat
/// intervals.
pub const STREAM_TIMEOUT: Duration = Duration::from_secs(3);

/// What the feed tells its operator. Every event is a change; a heartbeat
/// that only renews a fresh proof is not reported.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FeedEvent {
    /// A subscription opened from the replica's verified head.
    Subscribed {
        /// The sequence of the head the subscription resumed from.
        sequence: u64,
    },
    /// A heartbeat for the replica's head was verified after the
    /// subscription opened or after an entry: the replica is fresh.
    Fresh {
        /// The sequence of the head the heartbeat is for.
        sequence: u64,
    },
    /// The subscription could not be opened, or it ended.
    Lost {
        /// Why.
        reason: String,
        /// Whether the replica still holds a freshness proof, which then
        /// ages until the next heartbeat.
        proof_held: bool,
    },
}

/// Follows the authority into `replica` until the future is dropped,
/// telling `report` about each change.
pub async fn follow<R>(client: &DistributionClient, replica: &Mutex<Replica>, mut report: R)
where
    R: FnMut(FeedEvent),
{
    loop {
        let reason = subscription(client, replica, &mut report).await;
        let proof_held = lock(replica).freshness(Instant::now()) != Freshness::Unverified;
        report(FeedEvent::Lost { reason, proof_held });
        tokio::time::sleep(RETRY_INTERVAL).await;
    }
}

/// Runs one subscription to its end and says why it ended.
async fn subscription<R>(
    client: &DistributionClient,
    replica: &Mutex<Replica>,
    report: &mut R,
) -> String
where
    R: FnMut(FeedEvent),
{
    let head = lock(replica).head().clone();
    let mut stream = match client.subscribe(&head, deadline(SUBSCRIBE_TIMEOUT)).await {
        Ok(stream) => stream,
        Err(error) => return failed(replica, &error),
    };
    report(FeedEvent::Subscribed {
        sequence: head.sequence,
    });
    let mut fresh = false;
    loop {
        let event = match stream.next(deadline(STREAM_TIMEOUT)).await {
            Ok(event) => event,
            Err(error) => return failed(replica, &error),
        };
        let applied = {
            let mut replica = lock(replica);
            match &event {
                StreamEvent::Entry(entry) => replica.apply_entry(entry).map(|()| None),
                StreamEvent::Heartbeat(heartbeat) => unix_ms()
                    .and_then(|now| replica.apply_heartbeat(heartbeat, now, Instant::now()))
                    .map(|()| Some(replica.head().sequence)),
            }
        };
        match applied {
            // An entry voids the proof; the heartbeat after it renews it.
            Ok(None) => fresh = false,
            Ok(Some(sequence)) => {
                if !fresh {
                    fresh = true;
                    report(FeedEvent::Fresh { sequence });
                }
            }
            Err(error) => return format!("the authority sent what the replica refused: {error:#}"),
        }
    }
}

/// Voids the replica's proof when `error` says it can no longer be trusted,
/// and says what happened.
fn failed(replica: &Mutex<Replica>, error: &ReadError) -> String {
    if error.invalidates_proof() {
        lock(replica).require_fresh_heartbeat();
    }
    error.to_string()
}

fn lock(replica: &Mutex<Replica>) -> MutexGuard<'_, Replica> {
    // A poisoned lock still holds a consistent replica: every change to it
    // is made by one call that either completes or leaves it as it was, and
    // the deployment reads it the same way.
    match replica.lock() {
        Ok(guard) => guard,
        Err(poisoned) => poisoned.into_inner(),
    }
}

fn deadline(after: Duration) -> tokio::time::Instant {
    let now = tokio::time::Instant::now();
    now.checked_add(after).unwrap_or(now)
}
