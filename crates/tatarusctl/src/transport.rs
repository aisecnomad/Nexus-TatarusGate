//! Single-host reference transport. Socket directory access is the local trust boundary.

use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use rustix::{io::Errno, process::geteuid};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tatarus_canon::{Limits, ParseAsError, parse_as};
use tatarus_revocation_state::revocation::{
    Authority, Head, Heartbeat, Kill, KillAcknowledgment, KillRequest, PullEnd, Record, StreamEvent,
};
pub(crate) use tatarus_revocation_state::revocation::{PULL_PAGE_ENTRIES, PullRequest};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::{interval, sleep, timeout};

const LIMIT: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);
const ACCEPT_RETRY_DELAY: Duration = Duration::from_millis(50);
pub(crate) const PULL_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Subscribe {
    after: u64,
    after_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    required_capacity: Option<usize>,
}

impl From<&Head> for Subscribe {
    fn from(head: &Head) -> Self {
        Self {
            after: head.sequence,
            after_hash: head.hash.clone(),
            required_capacity: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(
    tag = "type",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub(crate) enum Frame {
    Entry(Record<Kill>),
    Heartbeat(Heartbeat),
    More,
    Committed(KillAcknowledgment),
    Rejected,
}

#[derive(Clone, Copy)]
pub(crate) enum Endpoint {
    Push,
    Pull,
    Operator,
}

impl Endpoint {
    fn path(self, dir: &Path) -> PathBuf {
        dir.join(match self {
            Self::Push => "subscribe.sock",
            Self::Pull => "pull.sock",
            Self::Operator => "operator.sock",
        })
    }
}

pub(crate) async fn connect(dir: &Path, endpoint: Endpoint) -> Result<UnixStream> {
    timeout(IO_TIMEOUT, UnixStream::connect(endpoint.path(dir)))
        .await
        .context("socket connection timed out")?
        .context("cannot connect to revocation authority")
}

pub(crate) async fn subscribe(
    dir: &Path,
    head: &Head,
    required_capacity: Option<usize>,
) -> Result<BufReader<UnixStream>> {
    let mut io = BufReader::new(connect(dir, Endpoint::Push).await?);
    let request = Subscribe {
        required_capacity,
        ..Subscribe::from(head)
    };
    write(io.get_mut(), &request).await?;
    Ok(io)
}

struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Listener {
    fn bind(dir: &Path, endpoint: Endpoint) -> Result<Self> {
        let path = endpoint.path(dir);
        let socket =
            UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
        Ok(Self { socket, path })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.path)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            eprintln!("revocation socket cleanup failed: {error}");
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum FrameReadError {
    #[error("socket read timed out")]
    TimedOut,
    #[error("socket read failed: {0}")]
    Io(#[from] std::io::Error),
    #[error("socket closed before a complete frame")]
    Closed,
    #[error("socket frame is oversized")]
    Oversized,
    #[error("invalid socket frame: {0}")]
    Invalid(#[from] ParseAsError),
}

impl FrameReadError {
    pub(crate) fn invalidates_proof(&self) -> bool {
        matches!(self, Self::Oversized | Self::Invalid(_))
    }
}

pub(crate) async fn read<T: DeserializeOwned>(
    reader: &mut BufReader<UnixStream>,
) -> Result<T, FrameReadError> {
    let mut line = Vec::new();
    let size = timeout(
        IO_TIMEOUT,
        reader.take(LIMIT as u64).read_until(b'\n', &mut line),
    )
    .await
    .map_err(|_| FrameReadError::TimedOut)??;
    if line.pop() != Some(b'\n') {
        return Err(if size == LIMIT {
            FrameReadError::Oversized
        } else {
            FrameReadError::Closed
        });
    }
    let limits = Limits {
        max_bytes: LIMIT,
        ..Limits::DEFAULT
    };
    Ok(parse_as(&line, &limits)?)
}

pub(crate) async fn write<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    ensure!(line.len() <= LIMIT, "socket frame too large");
    timeout(IO_TIMEOUT, stream.write_all(&line))
        .await
        .context("socket write timed out")??;
    Ok(())
}

pub(crate) async fn serve(
    dir: &Path,
    authority: Authority,
    drill_timing: bool,
    network_config: Option<&Path>,
    cluster: &str,
) -> Result<()> {
    let metadata = fs::symlink_metadata(dir)?;
    ensure!(
        metadata.is_dir()
            && metadata.uid() == geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0,
        "socket directory must be owned by the current account and private (chmod 700)"
    );
    let subscriber = Listener::bind(dir, Endpoint::Push)?;
    let puller = Listener::bind(dir, Endpoint::Pull)?;
    let operator = Listener::bind(dir, Endpoint::Operator)?;
    eprintln!(
        "revocation journal at startup: free={} automated_available={} drill_available={}",
        authority.remaining_operator_slots(),
        authority.remaining_automated_pool_slots(),
        authority.remaining_drill_slots(),
    );
    let state = Arc::new(Mutex::new(authority));
    let updates = watch::Sender::new(());
    let local = serve_unix(
        subscriber,
        puller,
        operator,
        state.clone(),
        updates.clone(),
        drill_timing,
    );
    let Some(config) = network_config else {
        return local.await;
    };
    let listener = crate::network::Listener::open(config, dir, cluster).await?;
    let (stopping, mut stopped) = watch::channel(());
    let mut terminate = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    let shutdown = async move {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = terminate.recv() => {}
        }
        stopping.send_replace(());
    };
    let unix = async {
        tokio::select! {
            result = local => result,
            _ = stopped.changed() => Ok(()),
        }
    };
    let distribution = async {
        listener.run(state, updates, shutdown).await;
        Ok(())
    };
    tokio::try_join!(unix, distribution)?;
    Ok(())
}

async fn serve_unix(
    subscriber: Listener,
    puller: Listener,
    operator: Listener,
    state: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
    drill_timing: bool,
) -> Result<()> {
    let subscribers = Arc::new(Semaphore::new(64));
    let pollers = Arc::new(Semaphore::new(64));
    let writers = Arc::new(Semaphore::new(8));
    loop {
        let (connection, endpoint, slots) = tokio::select! {
            connection = subscriber.socket.accept() => (connection, Endpoint::Push, &subscribers),
            connection = puller.socket.accept() => (connection, Endpoint::Pull, &pollers),
            connection = operator.socket.accept() => (connection, Endpoint::Operator, &writers),
        };
        let (stream, _) = match connection {
            Ok(accepted) => accepted,
            Err(error) if retryable_accept_error(&error) => {
                eprintln!("revocation socket accept will retry: {error}");
                sleep(ACCEPT_RETRY_DELAY).await;
                continue;
            }
            Err(error) => return Err(error).context("accept a revocation connection"),
        };
        if let Ok(permit) = slots.clone().try_acquire_owned() {
            let state = state.clone();
            let updates = updates.clone();
            tokio::spawn(async move {
                let _permit = permit;
                let result = match endpoint {
                    Endpoint::Push => stream_entries(stream, state, updates.subscribe()).await,
                    Endpoint::Pull => serve_pull(stream, state).await,
                    Endpoint::Operator => submit(stream, state, updates, drill_timing).await,
                };
                if let Err(error) = result {
                    eprintln!("revocation connection ended: {error}");
                }
            });
        }
    }
}

fn retryable_accept_error(error: &std::io::Error) -> bool {
    matches!(
        Errno::from_io_error(error),
        Some(
            Errno::MFILE
                | Errno::NFILE
                | Errno::NOBUFS
                | Errno::NOMEM
                | Errno::CONNABORTED
                | Errno::INTR
        )
    )
}

/// Acquires the revocation authority mutex, recovering from poisoning rather
/// than terminating the operator listener.
///
/// # Invariants
/// `Authority::commit_entry` durably appends to the signed revocation journal
/// first and performs only panic-free in-memory bookkeeping afterwards
/// (`saturating_add`, `BTreeMap::insert`, `Vec::push`), and entries are
/// strictly append-only/monotonic. Recovering a poisoned guard therefore keeps
/// `entries`/`revoked` coherent with the journal without dropping revocations,
/// whereas dropping the listener would block emergency kill submissions.
fn lock_authority(state: &Mutex<Authority>) -> MutexGuard<'_, Authority> {
    match state.lock() {
        Ok(guard) => guard,
        Err(poisoned) => {
            eprintln!("warning: recovering poisoned revocation authority mutex");
            poisoned.into_inner()
        }
    }
}

const fn operator_uid_allowed(peer_uid: u32, expected_uid: u32) -> bool {
    peer_uid == expected_uid || peer_uid == 0
}

fn verify_operator_peer_cred(stream: &UnixStream, expected_uid: u32) -> Result<()> {
    let cred = stream
        .peer_cred()
        .context("inspect operator socket peer credentials")?;
    ensure!(
        operator_uid_allowed(cred.uid(), expected_uid),
        "operator socket peer uid {} does not match authority uid {} or root (0)",
        cred.uid(),
        expected_uid
    );
    Ok(())
}

async fn submit(
    stream: UnixStream,
    state: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
    drill_timing: bool,
) -> Result<()> {
    verify_operator_peer_cred(&stream, geteuid().as_raw())?;
    let mut io = BufReader::new(stream);
    let request: KillRequest = read(&mut io).await?;
    let result = tokio::task::spawn_blocking(move || {
        let committed = lock_authority(&state).commit_with_timing(request, drill_timing)?;
        updates.send_replace(());
        Ok::<_, anyhow::Error>(committed)
    })
    .await?;
    let (frame, timing) = match result {
        Ok((record, timing)) => (Frame::Committed(record), timing),
        Err(error) => {
            eprintln!("revocation commit rejected: {error}");
            (Frame::Rejected, None)
        }
    };
    let response = write(io.get_mut(), &frame).await;
    if let Some(timing) = timing {
        println!("{}", serde_json::to_string(&timing)?);
    }
    response
}

async fn stream_entries(
    stream: UnixStream,
    state: Arc<Mutex<Authority>>,
    mut updates: watch::Receiver<()>,
) -> Result<()> {
    let mut io = BufReader::new(stream);
    let Subscribe {
        after: mut cursor,
        after_hash,
        required_capacity,
    } = read(&mut io).await?;
    let can_resume = {
        let state = state.clone();
        tokio::task::spawn_blocking(move || {
            let state = lock_authority(&state);
            Ok::<_, anyhow::Error>(
                required_capacity.is_none_or(|expected| state.capacity().max_entries == expected)
                    && state.can_resume(&Head {
                        sequence: cursor,
                        hash: after_hash,
                    }),
            )
        })
        .await??
    };
    if !can_resume {
        return write(io.get_mut(), &Frame::Rejected).await;
    }
    let mut timer = interval(Duration::from_secs(1));
    timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    timer.tick().await;
    let mut last_signed_time = 0;
    loop {
        loop {
            let state = state.clone();
            let event = tokio::task::spawn_blocking(move || {
                let state = lock_authority(&state);
                state.stream_event_after(cursor, last_signed_time)
            })
            .await??;
            match event {
                Some((StreamEvent::Entry(entry), _)) => {
                    cursor = entry.body.sequence;
                    write(io.get_mut(), &Frame::Entry(entry)).await?;
                    continue;
                }
                Some((StreamEvent::Heartbeat(heartbeat), issued_at)) => {
                    last_signed_time = issued_at;
                    write(io.get_mut(), &Frame::Heartbeat(heartbeat)).await?;
                }
                None => {}
            }
            break;
        }
        tokio::select! {
            _ = timer.tick() => {}
            changed = updates.changed() => { changed?; }
        }
    }
}

async fn serve_pull(stream: UnixStream, state: Arc<Mutex<Authority>>) -> Result<()> {
    let mut io = BufReader::new(stream);
    let request = read(&mut io).await?;
    let page =
        tokio::task::spawn_blocking(move || lock_authority(&state).pull_page(&request)).await??;

    // The snapshot is bounded and no journal lock is held during socket writes.
    timeout(PULL_TIMEOUT, async {
        let Some(page) = page else {
            return write(io.get_mut(), &Frame::Rejected).await;
        };
        for entry in page.entries {
            write(io.get_mut(), &Frame::Entry(entry)).await?;
        }
        let end = match page.end {
            PullEnd::More => Frame::More,
            PullEnd::Heartbeat(heartbeat) => Frame::Heartbeat(heartbeat),
        };
        write(io.get_mut(), &end).await
    })
    .await
    .context("pull response write timed out")?
}

#[cfg(test)]
mod tests {
    use super::*;
    use tatarus_revocation_state::revocation::{Kind, Selector};
    use tatarus_revocation_state::signing_key_from_seed;

    #[test]
    fn accept_retries_transient_resource_errors() {
        for errno in [
            Errno::MFILE,
            Errno::NFILE,
            Errno::NOBUFS,
            Errno::NOMEM,
            Errno::CONNABORTED,
            Errno::INTR,
        ] {
            assert!(retryable_accept_error(&errno.into()));
        }
        assert!(!retryable_accept_error(&Errno::BADF.into()));
    }

    #[test]
    fn pull_uses_bounded_pages_and_rejects_a_wrong_cursor_hash() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revocations");
        Authority::initialize(&path)?;
        let key = signing_key_from_seed(&[93; 32])?;
        let mut authority =
            Authority::open(&path, "local", key, signing_key_from_seed(&[94; 32])?)?;
        for number in 0..=PULL_PAGE_ENTRIES {
            authority.kill(Kill::operator(
                Selector {
                    tenant: "drill".into(),
                    kind: Kind::Transaction,
                    value: format!("del-00000000-0000-4000-8000-{number:012}"),
                },
                "test-operator",
                "drill",
            ))?;
        }

        let first = authority
            .pull_page(&PullRequest {
                head: Head::default(),
                challenge: [1; 32],
            })?
            .context("expected the first pull page")?;
        assert_eq!(first.entries.len(), PULL_PAGE_ENTRIES);
        assert!(matches!(first.end, PullEnd::More));
        let last = first.entries.last().unwrap();
        let mut request = PullRequest {
            head: Head {
                sequence: last.body.sequence,
                hash: Some(last.hash.clone()),
            },
            challenge: [2; 32],
        };
        let second = authority
            .pull_page(&request)?
            .context("expected the final pull page")?;
        assert_eq!(second.entries.len(), 1);
        assert_eq!(second.entries[0].body.sequence, last.body.sequence + 1);
        assert!(matches!(second.end, PullEnd::Heartbeat(_)));

        request.head.hash = Some("0".repeat(64));
        assert!(authority.pull_page(&request)?.is_none());
        Ok(())
    }

    #[test]
    #[allow(clippy::panic)]
    fn poisoned_authority_mutex_recovers_for_subsequent_kills_and_pulls() -> Result<()> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("revocations");
        Authority::initialize(&path)?;
        let key = signing_key_from_seed(&[95; 32])?;
        let authority = Authority::open(&path, "local", key, signing_key_from_seed(&[96; 32])?)?;
        let shared = Arc::new(Mutex::new(authority));

        let poisoned_handle = {
            let shared = shared.clone();
            std::thread::spawn(move || {
                let _guard = shared.lock();
                panic!("simulated handler panic while holding authority mutex");
            })
        };
        assert!(poisoned_handle.join().is_err());

        {
            let mut guard = lock_authority(&shared);
            guard.kill(Kill::operator(
                Selector {
                    tenant: "drill".into(),
                    kind: Kind::Transaction,
                    value: "del-00000000-0000-4000-8000-0000000000ff".into(),
                },
                "test-operator",
                "drill",
            ))?;
            let page = guard
                .pull_page(&PullRequest {
                    head: Head::default(),
                    challenge: [7; 32],
                })?
                .context("expected pull page after mutex poison recovery")?;
            assert_eq!(page.entries.len(), 1);
            assert_eq!(
                page.entries[0].body.payload.selector.value,
                "del-00000000-0000-4000-8000-0000000000ff"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn operator_socket_verifies_peer_uid_matches_authority_uid() -> Result<()> {
        let (_client, server) = UnixStream::pair()?;
        let own_uid = geteuid().as_raw();
        verify_operator_peer_cred(&server, own_uid)?;
        let wrong_uid = if own_uid == u32::MAX { 1 } else { own_uid + 1 };
        if own_uid != 0 {
            assert!(verify_operator_peer_cred(&server, wrong_uid).is_err());
        }
        assert!(operator_uid_allowed(1000, 1000));
        assert!(operator_uid_allowed(0, 1000));
        assert!(!operator_uid_allowed(1001, 1000));
        Ok(())
    }
}
