use std::collections::BTreeMap;
use std::io;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Response, StatusCode};
use http_body_util::{Either, channel};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Reason, SpiffeId, Stage};
use tatarus_net::json_response;
use tatarus_revocation_state::revocation::{Authority, Head, StreamEvent};
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, timeout, timeout_at};

use crate::{DistributionBody, REQUEST_LIMITS, STREAM_CONTENT_TYPE, refuse};

const MAX_SUBSCRIPTIONS: usize = 64;
const MAX_SUBSCRIPTIONS_PER_READER: usize = 8;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const SEND_TIMEOUT: Duration = Duration::from_secs(3);

struct ReaderPermit {
    reader: SpiffeId,
    per_reader: Arc<Mutex<BTreeMap<SpiffeId, usize>>>,
}

impl Drop for ReaderPermit {
    fn drop(&mut self) {
        let mut counts = self
            .per_reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let should_remove = if let Some(active) = counts.get_mut(&self.reader) {
            *active = active.saturating_sub(1);
            *active == 0
        } else {
            false
        };
        if should_remove {
            counts.remove(&self.reader);
        }
    }
}

pub(super) struct Subscriptions {
    updates: watch::Receiver<()>,
    closed: watch::Receiver<()>,
    slots: Arc<Semaphore>,
    per_reader: Arc<Mutex<BTreeMap<SpiffeId, usize>>>,
}

impl Subscriptions {
    pub(super) fn new(updates: watch::Receiver<()>, closed: watch::Receiver<()>) -> Self {
        Self {
            updates,
            closed,
            slots: Arc::new(Semaphore::new(MAX_SUBSCRIPTIONS)),
            per_reader: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    fn try_acquire_reader(&self, reader: &SpiffeId) -> Option<ReaderPermit> {
        let mut counts = self
            .per_reader
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let current = counts.get(reader).copied().unwrap_or(0);
        if current >= MAX_SUBSCRIPTIONS_PER_READER {
            return None;
        }
        counts.insert(reader.clone(), current.saturating_add(1));
        Some(ReaderPermit {
            reader: reader.clone(),
            per_reader: self.per_reader.clone(),
        })
    }

    fn watch_new_commits(&self) -> watch::Receiver<()> {
        let mut updates = self.updates.clone();
        updates.mark_unchanged();
        updates
    }

    pub(super) async fn open(
        &self,
        reader: &SpiffeId,
        authority: &Arc<Mutex<Authority>>,
        head: Head,
        deadline: Instant,
    ) -> Response<DistributionBody> {
        let Some(reader_permit) = self.try_acquire_reader(reader) else {
            return refuse(Reason::Overloaded, Stage::Admit);
        };
        let Ok(permit) = self.slots.clone().try_acquire_owned() else {
            return refuse(Reason::Overloaded, Stage::Admit);
        };
        // The initial journal read covers earlier commits. Keep notifications
        // that arrive during cursor validation or while we drain the journal.
        let updates = self.watch_new_commits();
        let cursor = head.sequence;
        let check = {
            let authority = authority.clone();
            tokio::task::spawn_blocking(move || {
                let valid = crate::lock_authority(&authority).can_resume(&head);
                Ok::<_, ()>((valid, permit, reader_permit))
            })
        };
        let (permit, reader_permit) = match timeout_at(deadline, check).await {
            Ok(Ok(Ok((true, permit, reader_permit)))) => (permit, reader_permit),
            Ok(Ok(Ok((false, _, _)))) => {
                return refuse(Reason::StaleFreshness, Stage::VerifyTokens);
            }
            _ => return refuse(Reason::DependencyUnavailable, Stage::VerifyTokens),
        };

        let (sender, body) = channel::Channel::new(1);
        let mut closed = self.closed.clone();
        let authority = authority.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _reader_permit = reader_permit;
            tokio::select! {
                biased;
                _ = closed.changed() => {}
                () = deliver(sender, authority, updates, cursor) => {}
            }
        });

        let mut response = json_response(StatusCode::OK, Bytes::new()).map(|_| Either::Right(body));
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(STREAM_CONTENT_TYPE));
        response
    }
}

async fn deliver(
    mut sender: channel::Sender<Bytes, io::Error>,
    authority: Arc<Mutex<Authority>>,
    mut updates: watch::Receiver<()>,
    mut cursor: u64,
) {
    let mut heartbeat = interval(HEARTBEAT_INTERVAL);
    heartbeat.set_missed_tick_behavior(MissedTickBehavior::Delay);
    heartbeat.tick().await;
    let mut last_heartbeat = 0;
    loop {
        let authority = authority.clone();
        let event = tokio::task::spawn_blocking(move || {
            crate::lock_authority(&authority)
                .stream_event_after(cursor, last_heartbeat)
                .map_err(|_| ())
        })
        .await;
        match event {
            Ok(Ok(Some((event, issued_at)))) => {
                let Some(frame) = encode(&event) else {
                    return;
                };
                if !matches!(
                    timeout(SEND_TIMEOUT, sender.send_data(frame)).await,
                    Ok(Ok(()))
                ) {
                    return;
                }
                if let StreamEvent::Entry(entry) = event {
                    cursor = entry.body.sequence;
                    continue;
                }
                last_heartbeat = issued_at;
            }
            Ok(Ok(None)) => {}
            _ => return,
        }
        tokio::select! {
            _ = heartbeat.tick() => {}
            changed = updates.changed() => {
                if changed.is_err() {
                    return;
                }
            }
        }
    }
}

fn encode(event: &StreamEvent) -> Option<Bytes> {
    let json = canonical_bytes_of(event).ok()?;
    let frame_len = json.len().checked_add(2)?;
    if frame_len > REQUEST_LIMITS.max_bytes {
        return None;
    }
    let mut frame = Vec::with_capacity(frame_len);
    frame.push(0x1e);
    frame.extend(json);
    frame.push(b'\n');
    Some(Bytes::from(frame))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn each_subscription_wakes_only_for_commits_after_it_opens() {
        let (changes, updates) = watch::channel(());
        let (_shutdown, closed) = watch::channel(());
        let subscriptions = Subscriptions::new(updates, closed);

        changes.send_replace(());
        let first = subscriptions.watch_new_commits();
        assert!(matches!(first.has_changed(), Ok(false)));
        changes.send_replace(());
        let second = subscriptions.watch_new_commits();
        assert!(matches!(first.has_changed(), Ok(true)));
        assert!(matches!(second.has_changed(), Ok(false)));
        changes.send_replace(());
        assert!(matches!(second.has_changed(), Ok(true)));
    }

    #[test]
    fn per_reader_subscription_cap_isolates_other_readers() {
        let (_changes, updates) = watch::channel(());
        let (_shutdown, closed) = watch::channel(());
        let subscriptions = Subscriptions::new(updates, closed);

        let noisy = SpiffeId::parse("spiffe://trust.test/ns/gateway/sa/reader-a").unwrap();
        let honest = SpiffeId::parse("spiffe://trust.test/ns/gateway/sa/reader-b").unwrap();

        let mut held = Vec::new();
        for _ in 0..MAX_SUBSCRIPTIONS_PER_READER {
            held.push(subscriptions.try_acquire_reader(&noisy).unwrap());
        }
        assert!(subscriptions.try_acquire_reader(&noisy).is_none());
        assert!(subscriptions.try_acquire_reader(&honest).is_some());

        held.pop();
        assert!(subscriptions.try_acquire_reader(&noisy).is_some());
    }
}
