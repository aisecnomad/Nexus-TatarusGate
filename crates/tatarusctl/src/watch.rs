//! The watcher's two feeds and how each recovers.
//!
//! A disconnect lets a feed's last verified heartbeat age through the ladder.
//! A heartbeat for a head the feed has not replayed is refused and leaves the
//! feed's copy ageing in the same way until the reconnect, one second later,
//! resumes from the feed's head and delivers what it missed. When the
//! authority rejects a feed's head outright (the feed is on a history the
//! authority does not hold, or the authority compacted its journal past that
//! head), a network feed fetches the authority's signed snapshot, installs it
//! and continues from the snapshot head; if that fails, or the snapshot would
//! roll the feed back, the feed's proof is withdrawn at once as before. A
//! network feed that refused an entry the authority serves does the same at
//! its next reconnect ([`Replica::needs_snapshot`]) instead of asking for the
//! same entry again and again. The Unix-socket drill transport has no
//! snapshot endpoint, so there a rejected head still withdraws the proof and
//! a refused entry is refused again at each reconnect.

use std::cell::RefCell;
use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use tatarus_crypto::PublicKey;
use tatarus_revocation_api::{DistributionClient, ReadError};
use tatarus_revocation_state::revocation::{
    Block, Head, Operation, PullEnd, Replica, Selector, StreamEvent, monotonic_ns, unix_ms,
};
use tokio::io::BufReader;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};

use crate::transport::{
    self, Endpoint, Frame, FrameReadError, PULL_PAGE_ENTRIES, PULL_TIMEOUT, PullRequest,
};

const REFRESH_INTERVAL: Duration = Duration::from_secs(1);
const STREAM_TIMEOUT: Duration = Duration::from_secs(3);
/// A snapshot can approach `MAX_SNAPSHOT_BYTES` (about 19.5 MiB), so its read
/// gets longer than a pull page's.
const SNAPSHOT_TIMEOUT: Duration = Duration::from_secs(10);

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
    fn new(
        cluster: &str,
        entry_key: PublicKey,
        freshness_key: PublicKey,
        selector: Selector,
        checkpoint: Option<Head>,
        drill_timing: bool,
    ) -> Result<Self> {
        Ok(Self {
            push: Replica::with_checkpoint(
                cluster,
                entry_key.clone(),
                freshness_key.clone(),
                checkpoint.clone(),
            )?,
            pull: Replica::with_checkpoint(cluster, entry_key, freshness_key, checkpoint)?,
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

pub(crate) async fn run(
    source: Source<'_>,
    cluster: &str,
    entry_key: PublicKey,
    freshness_key: PublicKey,
    selector: Selector,
    checkpoint: Option<Head>,
    drill_timing: bool,
) -> Result<()> {
    let state = RefCell::new(Watch::new(
        cluster,
        entry_key,
        freshness_key,
        selector,
        checkpoint,
        drill_timing,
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
    let mut io = transport::subscribe(dir, &head).await?;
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

#[derive(Clone, Copy)]
enum Feed {
    Push,
    Pull,
}

impl Feed {
    fn replica(self, watch: &mut Watch) -> &mut Replica {
        match self {
            Self::Push => &mut watch.push,
            Self::Pull => &mut watch.pull,
        }
    }
}

/// Fetch the authority's signed snapshot and continue the feed from its head.
///
/// No borrow of the shared state is held across the network read. When the
/// snapshot cannot be fetched, does not verify, or would roll the feed back,
/// the feed's proof is withdrawn: the authority has disowned this feed's head
/// and nothing current replaces it.
async fn resync(client: &DistributionClient, state: &RefCell<Watch>, feed: Feed) -> Result<()> {
    let snapshot = client.snapshot(deadline(SNAPSHOT_TIMEOUT)).await;
    let mut watch = state.borrow_mut();
    let installed = match snapshot {
        Ok(snapshot) => feed.replica(&mut watch).install_snapshot(&snapshot),
        Err(error) => Err(error.into()),
    };
    if installed.is_err() {
        feed.replica(&mut watch).require_fresh_heartbeat();
    }
    watch.report();
    installed.context("resume from the authority's snapshot")
}

async fn read_network_stream(client: &DistributionClient, state: &RefCell<Watch>) -> Result<()> {
    if state.borrow().push.needs_snapshot() {
        resync(client, state, Feed::Push)
            .await
            .context("rebase the push feed before its history limit")?;
    }
    let head = state.borrow().push.head().clone();
    let opened = match client.subscribe(&head, deadline(PULL_TIMEOUT)).await {
        Err(ReadError::ResumeRejected) => {
            resync(client, state, Feed::Push)
                .await
                .context("authority rejected the verified resume head")?;
            let head = state.borrow().push.head().clone();
            client.subscribe(&head, deadline(PULL_TIMEOUT)).await
        }
        opened => opened,
    };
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
    if state.borrow().pull.needs_snapshot() {
        resync(client, state, Feed::Pull)
            .await
            .context("rebase the pull feed before its history limit")?;
    }
    let request = pull_request(state)?;
    let page = client.pull(&request, deadline(PULL_TIMEOUT)).await;
    if matches!(page, Err(ReadError::ResumeRejected)) {
        resync(client, state, Feed::Pull)
            .await
            .context("authority rejected the verified pull head")?;
        // The next poll pulls from the snapshot head and earns its heartbeat.
        return Ok(Page::Complete);
    }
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
    use std::sync::{Arc, Mutex};

    use super::*;
    use tatarus_core::{ManualClock, SpiffeId, TrustDomain, UnixMillis};
    use tatarus_devpki::DevCa;
    use tatarus_net::{
        Address, Client, IdentitySource, ServerTlsPolicy, WorkloadIdentity, server_config,
    };
    use tatarus_revocation_api::serve_distribution;
    use tatarus_revocation_state::revocation::{
        Authority, EXPIRY_SAFETY_MARGIN_MS, Freshness, HARD_STALE_AT, Kill, KillAlreadyExpired,
        Kind, SESSION_KILL_LIFETIME_MS,
    };
    use tatarus_revocation_state::signing_key_from_seed;
    use tokio::io::AsyncWriteExt;
    use tokio::net::{TcpListener, UnixListener, UnixStream};
    use tokio::sync::oneshot;

    const CLUSTER: &str = "local";
    const TIME: u64 = 1_796_309_511_000;
    const FRESHNESS_SEED: [u8; 32] = [94; 32];
    const PATIENCE: Duration = Duration::from_secs(10);
    /// The rig's TLS clock: certificates are valid for an hour from here.
    const TLS_NOW: UnixMillis = UnixMillis(1_796_309_511_000);

    fn spiffe(role: &str) -> SpiffeId {
        SpiffeId::parse(&format!("spiffe://dev.example/ns/test/sa/{role}")).unwrap()
    }

    fn identity(ca: &DevCa, id: &SpiffeId, clock: Arc<ManualClock>) -> Arc<IdentitySource> {
        let leaf = ca
            .issue_workload(id, None, Duration::from_secs(3600), TLS_NOW)
            .unwrap();
        let credentials = WorkloadIdentity::from_pem(
            leaf.cert_chain_pem().as_bytes(),
            leaf.private_key_pem().as_bytes(),
            ca.bundle_pem().as_bytes(),
        )
        .unwrap();
        IdentitySource::fixed(credentials, clock)
    }

    /// A loopback mTLS authority for the network feeds.
    struct Rig {
        authority: Arc<Mutex<Authority>>,
        updates: tokio::sync::watch::Sender<()>,
        client: DistributionClient,
        shutdown: oneshot::Sender<()>,
        server: tokio::task::JoinHandle<tatarus_net::ShutdownReport>,
    }

    impl Rig {
        async fn start(authority: Authority) -> Result<Self> {
            let trust_domain = TrustDomain::parse("dev.example")?;
            let ca = DevCa::generate(&trust_domain)?;
            let clock = Arc::new(ManualClock::new(TLS_NOW));
            let server_id = spiffe("revocation");
            let reader_id = spiffe("reader");
            let tls = server_config(
                identity(&ca, &server_id, clock.clone()),
                ServerTlsPolicy {
                    allowed_trust_domains: [trust_domain].into(),
                    require_pod_uid: false,
                },
            )?;
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = Address::from(listener.local_addr()?);
            let authority = Arc::new(Mutex::new(authority));
            let (updates, published) = tokio::sync::watch::channel(());
            let (shutdown, done) = oneshot::channel();
            let server = tokio::spawn(serve_distribution(
                listener,
                tls,
                authority.clone(),
                [reader_id.clone()].into(),
                published,
                async move {
                    let _shutdown = done.await;
                },
            ));
            let client = DistributionClient::new(
                Client::new(identity(&ca, &reader_id, clock)),
                address,
                server_id,
            );
            Ok(Self {
                authority,
                updates,
                client,
                shutdown,
                server,
            })
        }

        async fn stop(self) -> Result<()> {
            self.shutdown
                .send(())
                .map_err(|()| anyhow::anyhow!("server already stopped"))?;
            timeout(PATIENCE, self.server).await??;
            Ok(())
        }
    }

    /// Run the push stream, which only returns on a transport error, for a while.
    async fn follow_for(client: &DistributionClient, state: &RefCell<Watch>, for_: Duration) {
        assert!(
            timeout(for_, read_network_stream(client, state))
                .await
                .is_err(),
            "the stream ended with an error"
        );
    }

    fn selector(value: &str) -> Selector {
        Selector {
            tenant: "drill".into(),
            kind: Kind::Transaction,
            value: value.into(),
        }
    }

    /// Wait until the wall clock is past `at`.
    async fn wait_until(at: u64) -> Result<()> {
        while unix_ms()? <= at {
            sleep(Duration::from_millis(50)).await;
        }
        Ok(())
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
        let revoked = authority.kill(kill("revoked"))?;
        let target = [selector("protected")];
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
                    selector("protected"),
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
            selector("protected"),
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

        watch.push.apply_entry(&primary.kill(kill("primary"))?)?;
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

    #[test]
    fn a_heartbeat_for_a_newer_head_leaves_the_watch_on_the_ladder() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("kills");
        Authority::initialize(&journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let freshness = signing_key_from_seed(&FRESHNESS_SEED)?;
        let mut watch = Watch::new(
            CLUSTER,
            key.public_key(),
            freshness.public_key(),
            selector("protected"),
            None,
            false,
        )?;
        let mut authority = Authority::open(&journal, CLUSTER, key, freshness)?;
        let first = authority.kill(kill("first"))?;
        watch.push.apply_entry(&first)?;
        watch.pull.apply_entry(&first)?;
        let now = Instant::now();
        let challenge = [3; 32];
        watch
            .push
            .apply_heartbeat(&authority.heartbeat(TIME)?, TIME, now)?;
        watch.pull.apply_pull_heartbeat(
            &authority.pull_heartbeat(TIME, challenge)?,
            TIME,
            now,
            challenge,
        )?;
        assert_eq!(watch.check(now).0, Ok(()));

        // The authority moves on and proves its new head; both feeds refuse the proof but
        // keep their copies, so clearance follows the age of the heartbeat they hold.
        authority.kill(kill("protected"))?;
        assert!(
            watch
                .push
                .apply_heartbeat(&authority.heartbeat(TIME + 1)?, TIME + 1, now)
                .is_err()
        );
        assert!(
            watch
                .pull
                .apply_pull_heartbeat(
                    &authority.pull_heartbeat(TIME + 1, challenge)?,
                    TIME + 1,
                    now,
                    challenge
                )
                .is_err()
        );
        assert_eq!(watch.push.freshness(now), Freshness::Fresh);
        assert_eq!(watch.check(now).0, Ok(()));
        assert_eq!(watch.check(now + Duration::from_millis(4_999)).0, Ok(()));
        assert_eq!(
            watch.check(now + Duration::from_secs(5)).0,
            Err(Block::Unavailable)
        );
        assert_eq!(
            watch.push.freshness(now + Duration::from_secs(15 * 60)),
            Freshness::Contained
        );
        assert_eq!(
            watch.push.freshness(now + HARD_STALE_AT),
            Freshness::Unverified
        );
        assert_eq!(watch.check(now + HARD_STALE_AT).0, Err(Block::Unavailable));
        Ok(())
    }

    #[tokio::test]
    async fn rejected_network_feeds_resume_from_the_snapshot_and_follow_later_entries() -> Result<()>
    {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("kills");
        let fork_journal = dir.path().join("fork");
        Authority::initialize(&journal)?;
        Authority::initialize(&fork_journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let public = key.public_key();
        let freshness_pin = signing_key_from_seed(&FRESHNESS_SEED)?.public_key();
        let mut authority = Authority::open(
            &journal,
            CLUSTER,
            key,
            signing_key_from_seed(&FRESHNESS_SEED)?,
        )?;
        let mut fork = Authority::open(
            &fork_journal,
            CLUSTER,
            signing_key_from_seed(&[92; 32])?,
            signing_key_from_seed(&FRESHNESS_SEED)?,
        )?;
        authority.kill(kill("killed"))?;
        // An expired cutoff is in the chain but not in the snapshot. The authority
        // refuses one already expired, so this one expires moments after it is accepted.
        let expires_at = unix_ms()? + 300;
        authority.kill(Kill::session_cutoff(
            "drill",
            "old-user",
            "idp:okta",
            "session_revoked",
            expires_at - SESSION_KILL_LIFETIME_MS,
        ))?;
        wait_until(expires_at).await?;
        let head = authority.head().clone();
        let rig = Rig::start(authority).await?;

        // Both feeds sit on a history the authority does not hold.
        let forked = fork.kill(kill("elsewhere"))?;
        let mut watch = Watch::new(
            CLUSTER,
            public.clone(),
            freshness_pin.clone(),
            selector("killed"),
            None,
            false,
        )?;
        watch.push.apply_entry(&forked)?;
        watch.pull.apply_entry(&forked)?;
        let state = RefCell::new(watch);

        // The pull feed is rejected, resyncs from the snapshot, and the next poll earns a
        // challenge-bound heartbeat at the snapshot head.
        assert!(matches!(
            read_network_page(&rig.client, &state).await?,
            Page::Complete
        ));
        assert_eq!(state.borrow().pull.head(), &head);
        assert_eq!(state.borrow().pull.base(), &head);
        assert_eq!(
            state.borrow().pull.freshness(Instant::now()),
            Freshness::Unverified
        );
        assert!(matches!(
            read_network_page(&rig.client, &state).await?,
            Page::Complete
        ));
        assert_eq!(
            state.borrow().pull.freshness(Instant::now()),
            Freshness::Fresh
        );

        // The push feed is rejected, resyncs, and follows the stream from the snapshot head.
        follow_for(&rig.client, &state, Duration::from_secs(3)).await;
        {
            let watch = state.borrow();
            assert_eq!(watch.push.head(), &head);
            assert_eq!(watch.push.base(), &head);
            assert_eq!(watch.push.freshness(Instant::now()), Freshness::Fresh);
            assert_eq!(watch.check(Instant::now()).0, Err(Block::Revoked));
            let old_user = Selector {
                tenant: "drill".into(),
                kind: Kind::User,
                value: "old-user".into(),
            };
            assert!(
                !watch
                    .push
                    .view(std::slice::from_ref(&old_user), Some(1), Instant::now())?
                    .listed
            );
        }

        // A later kill continues the chain from the snapshot head on both feeds.
        let later = rig
            .authority
            .lock()
            .map_err(|_| anyhow::anyhow!("authority poisoned"))?
            .kill(kill("later"))?;
        rig.updates.send_replace(());
        assert_eq!(later.body.previous_hash, head.hash);
        follow_for(&rig.client, &state, Duration::from_secs(3)).await;
        assert!(matches!(
            read_network_page(&rig.client, &state).await?,
            Page::Complete
        ));
        {
            let mut watch = state.borrow_mut();
            assert_eq!(watch.push.head().sequence, later.body.sequence);
            assert_eq!(watch.pull.head().sequence, later.body.sequence);
            watch.selector = selector("later");
            assert_eq!(watch.check(Instant::now()).0, Err(Block::Revoked));
            watch.selector = selector("spared");
            assert_eq!(watch.check(Instant::now()).0, Ok(()));
        }
        rig.stop().await
    }

    #[tokio::test]
    async fn a_snapshot_behind_a_rejected_feed_withdraws_its_proof_instead() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("kills");
        let fork_journal = dir.path().join("fork");
        Authority::initialize(&journal)?;
        Authority::initialize(&fork_journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let public = key.public_key();
        let freshness_pin = signing_key_from_seed(&FRESHNESS_SEED)?.public_key();
        let mut authority = Authority::open(
            &journal,
            CLUSTER,
            key,
            signing_key_from_seed(&FRESHNESS_SEED)?,
        )?;
        let mut fork = Authority::open(
            &fork_journal,
            CLUSTER,
            signing_key_from_seed(&[92; 32])?,
            signing_key_from_seed(&FRESHNESS_SEED)?,
        )?;
        authority.kill(kill("one"))?;
        let rig = Rig::start(authority).await?;

        // The feeds are ahead of the authority on another history, with a fresh proof from
        // that history's signer. The authority rejects them; its snapshot is behind them and
        // cannot roll them back, so the proof is withdrawn as before.
        let mut watch = Watch::new(
            CLUSTER,
            public,
            freshness_pin,
            selector("protected"),
            None,
            false,
        )?;
        for value in ["a", "b"] {
            let record = fork.kill(kill(value))?;
            watch.push.apply_entry(&record)?;
            watch.pull.apply_entry(&record)?;
        }
        let now = Instant::now();
        let challenge = [5; 32];
        watch
            .push
            .apply_heartbeat(&fork.heartbeat(TIME)?, TIME, now)?;
        watch.pull.apply_pull_heartbeat(
            &fork.pull_heartbeat(TIME, challenge)?,
            TIME,
            now,
            challenge,
        )?;
        let before = watch.push.head().clone();
        let state = RefCell::new(watch);
        assert!(read_network_page(&rig.client, &state).await.is_err());
        assert!(read_network_stream(&rig.client, &state).await.is_err());
        let watch = state.into_inner();
        assert_eq!(watch.push.head(), &before);
        assert_eq!(watch.pull.head(), &before);
        assert_eq!(watch.push.freshness(now), Freshness::Unverified);
        assert_eq!(watch.pull.freshness(now), Freshness::Unverified);
        rig.stop().await
    }

    /// Both feeds are caught up on a tree kill; it expires and the authority compacts it
    /// away; the same kill is submitted again. Before the fix the authority accepted it
    /// as new and every caught-up feed refused it as a non-increasing bound, asking for
    /// it again at every reconnect. Now the authority refuses it as already expired, and
    /// the feeds follow the chain past the compaction.
    #[tokio::test]
    async fn a_kill_resubmitted_after_compaction_leaves_caught_up_feeds_following() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let journal = dir.path().join("kills");
        Authority::initialize(&journal)?;
        let key = signing_key_from_seed(&[92; 32])?;
        let public = key.public_key();
        let freshness_pin = signing_key_from_seed(&FRESHNESS_SEED)?.public_key();
        let mut authority = Authority::open(
            &journal,
            CLUSTER,
            key,
            signing_key_from_seed(&FRESHNESS_SEED)?,
        )?;
        let tree = Kill::tree(
            "drill",
            "short",
            "test-operator",
            "drill",
            unix_ms()? + 300 - EXPIRY_SAFETY_MARGIN_MS,
        );
        let until = tree
            .effective_until_unix_ms()
            .context("a tree kill is bounded")?;
        authority.kill(tree.clone())?;
        authority.kill(kill("killed"))?;
        let caught_up = authority.head().clone();
        let rig = Rig::start(authority).await?;
        let state = RefCell::new(Watch::new(
            CLUSTER,
            public,
            freshness_pin,
            selector("short"),
            None,
            false,
        )?);
        follow_for(&rig.client, &state, Duration::from_secs(2)).await;
        assert!(matches!(
            read_network_page(&rig.client, &state).await?,
            Page::Complete
        ));
        assert_eq!(state.borrow().push.head(), &caught_up);
        assert_eq!(state.borrow().pull.head(), &caught_up);

        wait_until(until).await?;
        {
            let mut authority = rig
                .authority
                .lock()
                .map_err(|_| anyhow::anyhow!("authority poisoned"))?;
            let report = authority.compact()?;
            assert_eq!(report.anchor, caught_up);
            assert_eq!((report.retained, report.dropped), (1, 1));
            let refused = authority
                .kill(tree)
                .err()
                .context("an expired kill is refused")?;
            assert!(refused.downcast_ref::<KillAlreadyExpired>().is_some());
            assert_eq!(authority.head(), &caught_up);
        }

        let later = rig
            .authority
            .lock()
            .map_err(|_| anyhow::anyhow!("authority poisoned"))?
            .kill(kill("later"))?;
        rig.updates.send_replace(());
        follow_for(&rig.client, &state, Duration::from_secs(3)).await;
        assert!(matches!(
            read_network_page(&rig.client, &state).await?,
            Page::Complete
        ));
        {
            let mut watch = state.borrow_mut();
            assert_eq!(watch.push.head().sequence, later.body.sequence);
            assert_eq!(watch.pull.head().sequence, later.body.sequence);
            assert!(!watch.push.needs_snapshot() && !watch.pull.needs_snapshot());
            assert_eq!(watch.push.freshness(Instant::now()), Freshness::Fresh);
            watch.selector = selector("later");
            assert_eq!(watch.check(Instant::now()).0, Err(Block::Revoked));
        }
        rig.stop().await
    }
}
