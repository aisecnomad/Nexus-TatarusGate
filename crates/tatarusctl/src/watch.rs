use std::cell::RefCell;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tatarus_crypto::PublicKey;
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{
    Block, Head, JournalBudget, Operation, PullEnd, Replica, Selector, StreamEvent, monotonic_ns,
    unix_ms,
};
use tokio::io::BufReader;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};

use crate::transport::{
    self, Endpoint, Frame, FrameReadError, PULL_PAGE_ENTRIES, PULL_TIMEOUT, PullRequest,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const STREAM_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Clone, Copy)]
pub(crate) enum Source<'a> {
    Unix(&'a Path),
    Network(&'a DistributionClient),
}

struct Watch {
    push: Replica,
    pull: Replica,
    selector: Selector,
    previous: Option<&'static str>,
    drill_timing: bool,
}

impl Watch {
    #[cfg(test)]
    fn new(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        selector: Selector,
        checkpoint: Option<Head>,
        drill_timing: bool,
    ) -> Result<Self> {
        Self::with_budget(
            cluster,
            entry_key,
            freshness_key,
            selector,
            checkpoint,
            drill_timing,
            JournalBudget::DEFAULT,
        )
    }

    fn with_budget(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        selector: Selector,
        checkpoint: Option<Head>,
        drill_timing: bool,
        budget: JournalBudget,
    ) -> Result<Self> {
        Ok(Self {
            push: Replica::with_checkpoint_and_budget(
                cluster,
                entry_key.clone(),
                freshness_key.clone(),
                checkpoint.clone(),
                budget,
            )?,
            pull: Replica::with_checkpoint_and_budget(
                cluster,
                entry_key,
                freshness_key,
                checkpoint,
                budget,
            )?,
            selector,
            previous: None,
            drill_timing,
        })
    }

    fn check(&self, now: Instant) -> (Result<(), Block>, &Head) {
        let (latest, other) = if self.push.head().sequence >= self.pull.head().sequence {
            (&self.push, &self.pull)
        } else {
            (&self.pull, &self.push)
        };
        let selectors = std::slice::from_ref(&self.selector);
        let result = latest.check(selectors, Operation::HighImpact, now);
        let alternative = other.check(selectors, Operation::HighImpact, now);
        // A fresh proof from a behind or forked feed cannot clear the newest head.
        let result = if matches!(result, Err(Block::Revoked))
            || matches!(alternative, Err(Block::Revoked))
        {
            Err(Block::Revoked)
        } else if !latest.contains_head(other.head()) {
            Err(Block::Unavailable)
        } else if latest.head() == other.head() && alternative.is_ok() {
            Ok(())
        } else {
            result
        };
        (result, latest.head())
    }

    fn report(&mut self) {
        let (result, head) = self.check(Instant::now());
        let status = match result {
            Ok(()) => "clear",
            Err(Block::Revoked) => "revoked",
            Err(Block::Unavailable) => "unavailable",
        };
        if self.drill_timing || self.previous != Some(status) {
            let observed_at = if self.drill_timing {
                monotonic_ns()
            } else {
                None
            };
            let event = match observed_at {
                Some(timestamp) => serde_json::json!({
                    "status": status, "head": head, "monotonic_ns": timestamp
                }),
                None => serde_json::json!({ "status": status, "head": head }),
            };
            println!("{event}");
            self.previous = Some(status);
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "the two transport pins and explicit history plan are independent trusted inputs"
)]
pub(crate) async fn run_with_budget(
    source: Source<'_>,
    cluster: &str,
    entry_key: PublicKey,
    freshness_key: PublicKey,
    selector: Selector,
    checkpoint: Option<Head>,
    drill_timing: bool,
    budget: JournalBudget,
) -> Result<()> {
    let state = RefCell::new(Watch::with_budget(
        cluster,
        entry_key,
        freshness_key,
        selector,
        checkpoint,
        drill_timing,
        budget,
    )?);
    // Both futures run in this task and borrow state only between I/O operations.
    tokio::join!(follow_push(source, &state), poll_pull(source, &state));
    Ok(())
}

async fn follow_push(source: Source<'_>, state: &RefCell<Watch>) {
    loop {
        let result = match source {
            Source::Unix(dir) => read_stream(dir, state).await,
            Source::Network(client) => read_network_stream(client, state).await,
        };
        if let Err(error) = result {
            state.borrow_mut().report();
            eprintln!("revocation stream disconnected: {error}");
        }
        sleep(REFRESH_INTERVAL).await;
    }
}

async fn read_stream(dir: &Path, state: &RefCell<Watch>) -> Result<()> {
    let head = state.borrow().push.head().clone();
    let mut io = transport::subscribe(dir, &head, None).await?;
    loop {
        let received = transport::read(&mut io).await;
        let mut watch = state.borrow_mut();
        match check_frame(received, &mut watch.push)? {
            Frame::Entry(entry) => watch.push.apply_entry(&entry)?,
            Frame::Heartbeat(heartbeat) => {
                watch
                    .push
                    .apply_heartbeat(&heartbeat, unix_ms()?, Instant::now())?;
            }
            Frame::Rejected => {
                watch.push.require_fresh_heartbeat();
                bail!("authority rejected the verified resume head");
            }
            Frame::More | Frame::Committed(_) => {
                watch.push.require_fresh_heartbeat();
                bail!("unexpected message on subscription");
            }
        }
        watch.report();
    }
}

async fn read_network_stream(client: &DistributionClient, state: &RefCell<Watch>) -> Result<()> {
    let head = state.borrow().push.head().clone();
    let opened = client.subscribe(&head, deadline(PULL_TIMEOUT)).await;
    let mut stream = check_network(opened, &mut state.borrow_mut().push)?;
    loop {
        let event = stream.next(deadline(STREAM_TIMEOUT)).await;
        let mut watch = state.borrow_mut();
        match check_network(event, &mut watch.push)? {
            StreamEvent::Entry(entry) => watch.push.apply_entry(&entry)?,
            StreamEvent::Heartbeat(heartbeat) => {
                watch
                    .push
                    .apply_heartbeat(&heartbeat, unix_ms()?, Instant::now())?;
            }
        }
        watch.report();
    }
}

async fn poll_pull(source: Source<'_>, state: &RefCell<Watch>) {
    let mut polls = interval(REFRESH_INTERVAL);
    polls.set_missed_tick_behavior(MissedTickBehavior::Skip);
    loop {
        polls.tick().await;
        // Each continuation must advance by a full page of verified records.
        loop {
            let result = match source {
                Source::Unix(dir) => timeout(PULL_TIMEOUT, read_page(dir, state))
                    .await
                    .context("pull request timed out")
                    .and_then(|result| result),
                Source::Network(client) => read_network_page(client, state).await,
            };
            match result {
                Ok(Page::More) => continue,
                Ok(Page::Complete) => break,
                Err(error) => {
                    state.borrow_mut().report();
                    eprintln!("revocation pull failed: {error}");
                    break;
                }
            }
        }
    }
}

enum Page {
    More,
    Complete,
}

async fn read_page(dir: &Path, state: &RefCell<Watch>) -> Result<Page> {
    let request = pull_request(state)?;
    let mut io = BufReader::new(transport::connect(dir, Endpoint::Pull).await?);
    transport::write(io.get_mut(), &request).await?;
    let mut count = 0usize;
    loop {
        let received = transport::read(&mut io).await;
        let mut watch = state.borrow_mut();
        match check_frame(received, &mut watch.pull)? {
            Frame::Entry(entry) => {
                if count == PULL_PAGE_ENTRIES {
                    watch.pull.require_fresh_heartbeat();
                    bail!("oversized revocation pull page");
                }
                watch.pull.apply_entry(&entry)?;
                watch.report();
                count = count
                    .checked_add(1)
                    .context("revocation pull count overflow")?;
            }
            Frame::Heartbeat(heartbeat) => {
                watch.pull.apply_pull_heartbeat(
                    &heartbeat,
                    unix_ms()?,
                    Instant::now(),
                    request.challenge,
                )?;
                watch.report();
                return Ok(Page::Complete);
            }
            Frame::More if count == PULL_PAGE_ENTRIES => return Ok(Page::More),
            Frame::Rejected => {
                watch.pull.require_fresh_heartbeat();
                bail!("authority rejected the verified pull head");
            }
            Frame::More | Frame::Committed(_) => {
                watch.pull.require_fresh_heartbeat();
                bail!("unexpected message in revocation pull response");
            }
        }
    }
}

async fn read_network_page(client: &DistributionClient, state: &RefCell<Watch>) -> Result<Page> {
    let request = pull_request(state)?;
    let page = client.pull(&request, deadline(PULL_TIMEOUT)).await;
    let mut watch = state.borrow_mut();
    let page = check_network(page, &mut watch.pull)?;
    for entry in &page.entries {
        watch.pull.apply_entry(entry)?;
        watch.report();
    }
    match page.end {
        PullEnd::More => Ok(Page::More),
        PullEnd::Heartbeat(heartbeat) => {
            watch.pull.apply_pull_heartbeat(
                &heartbeat,
                unix_ms()?,
                Instant::now(),
                request.challenge,
            )?;
            watch.report();
            Ok(Page::Complete)
        }
    }
}

fn pull_request(state: &RefCell<Watch>) -> Result<PullRequest> {
    Ok(PullRequest {
        head: state.borrow().pull.head().clone(),
        challenge: tatarus_crypto::random::random_array().context("OS entropy unavailable")?,
    })
}

fn deadline(after: Duration) -> tokio::time::Instant {
    tokio::time::Instant::now()
        .checked_add(after)
        .unwrap_or_else(tokio::time::Instant::now)
}

fn check_network<T>(received: Result<T, ReadError>, replica: &mut Replica) -> Result<T> {
    if let Err(error) = &received
        && error.invalidates_proof()
    {
        replica.require_fresh_heartbeat();
    }
    Ok(received?)
}

fn check_frame(received: Result<Frame, FrameReadError>, replica: &mut Replica) -> Result<Frame> {
    if let Err(error) = &received
        && error.invalidates_proof()
    {
        replica.require_fresh_heartbeat();
    }
    Ok(received?)
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_revocation_state::revocation::{Authority, Freshness, Kill, Kind};
    use tatarus_revocation_state::signing_key_from_seed;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{UnixListener, UnixStream};

    const CLUSTER: &str = "local";
    const TIME: u64 = 1_796_309_511_000;
    const FRESHNESS_SEED: [u8; 32] = [94; 32];

    /// A transaction selector for a short test name: the authority admits a
    /// kill that names a real transaction identifier.
    fn selector(name: &str) -> Selector {
        let mut hex: String = name.bytes().map(|b| format!("{b:02x}")).collect();
        assert!(hex.len() <= 12, "{name} is too long for a test identifier");
        while hex.len() < 12 {
            hex.push('0');
        }
        Selector {
            tenant: "drill".into(),
            kind: Kind::Transaction,
            value: format!("del-00000000-0000-4000-8000-{hex}"),
        }
    }

    fn kill(value: &str) -> Kill {
        Kill::operator(selector(value), "test-operator", "drill")
    }

    #[tokio::test]
    async fn transport_loss_ages_the_proof_and_invalid_frames_clear_it() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("kills");
        Authority::initialize(&journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let public = key.public_key();
        let freshness = signing_key_from_seed(&FRESHNESS_SEED)?;
        let freshness_pin = freshness.public_key();
        let mut authority = Authority::open(&journal, CLUSTER, key, freshness)?;
        let revoked = authority.kill(kill("killed"))?;
        let target = [selector("kept")];
        let killed = [revoked.body.payload.selector.clone()];
        let now = Instant::now();
        let mut replica = Replica::new(CLUSTER, public, freshness_pin)?;
        replica.apply_entry(&revoked)?;
        replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;

        let (mut input, output) = UnixStream::pair()?;
        input.write_all(b"{").await?;
        input.shutdown().await?;
        let closed = transport::read(&mut BufReader::new(output)).await;
        assert!(matches!(closed, Err(FrameReadError::Closed)));
        assert!(check_frame(closed, &mut replica).is_err());
        let warning = now + Duration::from_millis(4999);
        assert_eq!(replica.freshness(warning), Freshness::Warning);
        assert_eq!(
            replica.check(&target, Operation::HighImpact, warning),
            Ok(())
        );
        let restricted = now + Duration::from_secs(5);
        assert_eq!(
            replica.check(&target, Operation::HighImpact, restricted),
            Err(Block::Unavailable)
        );
        let contained = now + Duration::from_secs(900);
        assert_eq!(replica.freshness(contained), Freshness::Contained);
        let view = replica.view(&target, Some(TIME - 1), contained)?;
        assert!(view.tree_predates_heartbeat);
        assert!(
            view.freshness
                .permits(Operation::ReadOnly, view.tree_predates_heartbeat)
        );
        assert_eq!(
            replica.check(&killed, Operation::ReadOnly, contained),
            Err(Block::Revoked)
        );

        let (mut input, output) = UnixStream::pair()?;
        input.write_all(b"{}\n").await?;
        let invalid = transport::read(&mut BufReader::new(output)).await;
        assert!(matches!(invalid, Err(FrameReadError::Invalid(_))));
        assert!(check_frame(invalid, &mut replica).is_err());
        let view = replica.view(&target, Some(TIME - 1), contained)?;
        assert_eq!(view.freshness, Freshness::Unverified);
        assert!(!view.tree_predates_heartbeat);
        assert_eq!(
            replica.check(&killed, Operation::ReadOnly, contained),
            Err(Block::Revoked)
        );
        Ok(())
    }

    #[tokio::test]
    async fn an_oversized_frame_clears_a_verified_proof() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("kills");
        Authority::initialize(&journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let freshness = signing_key_from_seed(&FRESHNESS_SEED)?;
        let mut replica = Replica::new(CLUSTER, key.public_key(), freshness.public_key())?;
        let authority = Authority::open(&journal, CLUSTER, key, freshness)?;
        let now = Instant::now();
        replica.apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
        assert_eq!(replica.freshness(now), Freshness::Fresh);

        let (mut input, output) = UnixStream::pair()?;
        // A frame that reaches the 8 KiB wire limit needs a terminating newline.
        input.write_all(&[b' '; 8 * 1024]).await?;
        let frame = transport::read(&mut BufReader::new(output)).await;
        assert!(matches!(frame, Err(FrameReadError::Oversized)));
        assert!(check_frame(frame, &mut replica).is_err());
        assert_eq!(replica.freshness(now), Freshness::Unverified);
        Ok(())
    }

    #[tokio::test]
    async fn rejected_cursors_and_unexpected_frames_invalidate_only_the_affected_feed() -> Result<()>
    {
        // Use a short directory name to stay within the Unix socket path limit.
        let dir = tempfile::Builder::new()
            .prefix("tg-watch-")
            .tempdir_in("/tmp")?;
        let journal = dir.path().join("kills");
        Authority::initialize(&journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let public = key.public_key();
        let freshness = signing_key_from_seed(&FRESHNESS_SEED)?;
        let freshness_pin = freshness.public_key();
        let authority = Authority::open(&journal, CLUSTER, key, freshness)?;
        let challenge = [1; 32];
        let heartbeat = authority.heartbeat(TIME)?;
        let pull_heartbeat = authority.pull_heartbeat(TIME, challenge)?;
        for (push, socket) in [(true, "subscribe.sock"), (false, "pull.sock")] {
            let path = dir.path().join(socket);
            for frame in [Frame::Rejected, Frame::More] {
                let mut watch = Watch::new(
                    CLUSTER,
                    public.clone(),
                    freshness_pin.clone(),
                    selector("kept"),
                    None,
                    false,
                )?;
                let now = Instant::now();
                watch.push.apply_heartbeat(&heartbeat, TIME, now)?;
                watch
                    .pull
                    .apply_pull_heartbeat(&pull_heartbeat, TIME, now, challenge)?;
                assert_eq!(watch.push.freshness(now), Freshness::Fresh);
                assert_eq!(watch.pull.freshness(now), Freshness::Fresh);
                let state = RefCell::new(watch);
                let listener = UnixListener::bind(&path)?;
                let answer = async {
                    let (connection, _) = listener.accept().await?;
                    let mut connection = BufReader::new(connection);
                    let _: serde_json::Value = transport::read(&mut connection).await?;
                    transport::write(connection.get_mut(), &frame).await
                };
                let consume = async {
                    if push {
                        read_stream(dir.path(), &state).await
                    } else {
                        read_page(dir.path(), &state).await.map(|_| ())
                    }
                };
                let (answered, refused) = timeout(Duration::from_secs(5), async {
                    tokio::join!(answer, consume)
                })
                .await?;
                answered?;
                assert!(refused.is_err(), "{socket} accepted a refused frame");
                let watch = state.into_inner();
                let (affected, other) = if push {
                    (watch.push, watch.pull)
                } else {
                    (watch.pull, watch.push)
                };
                assert_eq!(affected.freshness(now), Freshness::Unverified, "{socket}");
                assert_eq!(other.freshness(now), Freshness::Fresh, "{socket}");
                std::fs::remove_file(&path)?;
            }
        }
        Ok(())
    }

    #[test]
    fn healthy_alternative_needs_the_latest_consistent_head() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("primary");
        let fork_journal = dir.path().join("fork");
        let key = signing_key_from_seed(&[91; 32])?;
        let freshness = signing_key_from_seed(&FRESHNESS_SEED)?;
        let freshness_pin = freshness.public_key();
        Authority::initialize(&journal)?;
        Authority::initialize(&fork_journal)?;
        let mut primary = Authority::open(
            &journal,
            CLUSTER,
            signing_key_from_seed(&[91; 32])?,
            freshness,
        )?;
        let mut fork = Authority::open(
            &fork_journal,
            CLUSTER,
            signing_key_from_seed(&[91; 32])?,
            signing_key_from_seed(&FRESHNESS_SEED)?,
        )?;
        let mut watch = Watch::new(
            CLUSTER,
            key.public_key(),
            freshness_pin,
            selector("kept"),
            None,
            false,
        )?;

        let shared = primary.kill(kill("shared"))?;
        assert_eq!(fork.kill(kill("shared"))?.hash, shared.hash);
        watch.push.apply_entry(&shared)?;
        watch.pull.apply_entry(&shared)?;
        let now = Instant::now();
        let challenge = [1; 32];
        watch.pull.apply_pull_heartbeat(
            &primary.pull_heartbeat(TIME, challenge)?,
            TIME,
            now,
            challenge,
        )?;
        assert_eq!(watch.check(now).0, Ok(()));

        watch.push.apply_entry(&primary.kill(kill("first"))?)?;
        assert_eq!(watch.check(now).0, Err(Block::Unavailable));
        watch
            .push
            .apply_heartbeat(&primary.heartbeat(TIME + 1)?, TIME + 1, now)?;
        assert_eq!(watch.check(now).0, Ok(()));

        watch.pull.apply_entry(&fork.kill(kill("fork"))?)?;
        let challenge = [2; 32];
        watch.pull.apply_pull_heartbeat(
            &fork.pull_heartbeat(TIME + 2, challenge)?,
            TIME + 2,
            now,
            challenge,
        )?;
        assert_eq!(watch.check(now).0, Err(Block::Unavailable));
        watch.selector = selector("fork");
        assert_eq!(watch.check(now).0, Err(Block::Revoked));
        Ok(())
    }

    #[test]
    fn pull_freshness_requires_the_signed_challenge() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("revocations");
        let key = signing_key_from_seed(&[92; 32])?;
        let freshness = signing_key_from_seed(&FRESHNESS_SEED)?;
        let mut replica = Replica::new(CLUSTER, key.public_key(), freshness.public_key())?;
        Authority::initialize(&journal)?;
        let authority = Authority::open(&journal, CLUSTER, key, freshness)?;
        let challenge = [1; 32];
        let now = Instant::now();
        let push = authority.heartbeat(TIME)?;
        let pull = authority.pull_heartbeat(TIME, challenge)?;
        assert!(
            replica
                .apply_pull_heartbeat(&push, TIME, now, challenge)
                .is_err()
        );
        assert!(replica.apply_heartbeat(&pull, TIME, now).is_err());
        assert!(
            replica
                .apply_pull_heartbeat(&pull, TIME, now, [2; 32])
                .is_err()
        );
        replica.apply_pull_heartbeat(&pull, TIME, now, challenge)?;
        assert!(
            replica
                .apply_pull_heartbeat(&pull, TIME, now, challenge)
                .is_err()
        );
        Ok(())
    }
}
