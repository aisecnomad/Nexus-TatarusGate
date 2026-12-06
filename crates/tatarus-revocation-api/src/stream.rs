use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderValue};
use http::{Response, StatusCode};
use http_body_util::{Either, channel};
use tatarus_canon::canonical_bytes_of;
use tatarus_core::{Reason, Stage};
use tatarus_net::json_response;
use tatarus_revocation_state::revocation::{Authority, Head, StreamEvent};
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, MissedTickBehavior, interval, timeout, timeout_at};

use crate::{DistributionBody, REQUEST_LIMITS, STREAM_CONTENT_TYPE, refuse};

const MAX_SUBSCRIPTIONS: usize = 64;
const HEARTBEAT_INTERVAL: Duration = Duration::from_secs(1);
const SEND_TIMEOUT: Duration = Duration::from_secs(3);

pub(super) struct Subscriptions {
    updates: watch::Receiver<()>,
    closed: watch::Receiver<()>,
    slots: Arc<Semaphore>,
}

impl Subscriptions {
    pub(super) fn new(updates: watch::Receiver<()>, closed: watch::Receiver<()>) -> Self {
        Self {
            updates,
            closed,
            slots: Arc::new(Semaphore::new(MAX_SUBSCRIPTIONS)),
        }
    }

    fn watch_new_commits(&self) -> watch::Receiver<()> {
        let mut updates = self.updates.clone();
        updates.mark_unchanged();
        updates
    }

    pub(super) async fn open(
        &self,
        authority: &Arc<Mutex<Authority>>,
        head: Head,
        deadline: Instant,
    ) -> Response<DistributionBody> {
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
                let valid = authority.lock().map_err(|_| ())?.can_resume(&head);
                Ok::<_, ()>((valid, permit))
            })
        };
        let permit = match timeout_at(deadline, check).await {
            Ok(Ok(Ok((true, permit)))) => permit,
            Ok(Ok(Ok((false, _)))) => return refuse(Reason::StaleFreshness, Stage::VerifyTokens),
            _ => return refuse(Reason::DependencyUnavailable, Stage::VerifyTokens),
        };

        let (sender, body) = channel::Channel::new(1);
        let mut closed = self.closed.clone();
        let authority = authority.clone();
        tokio::spawn(async move {
            let _permit = permit;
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
            authority
                .lock()
                .map_err(|_| ())?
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
}
