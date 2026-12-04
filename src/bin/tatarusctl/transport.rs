//! Single-host reference transport. Socket directory access is the local trust boundary.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use nexus_tatarusgate::revocation::{
    Authority, Head, Heartbeat, Kill, KillAcknowledgment, KillRequest, Record, unix_ms,
};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Semaphore, watch};
use tokio::time::{interval, timeout};

const LIMIT: usize = 8 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subscribe {
    pub after: u64,
    pub after_hash: Option<String>,
}

impl From<&Head> for Subscribe {
    fn from(head: &Head) -> Self {
        Self {
            after: head.sequence,
            after_hash: head.hash.clone(),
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
pub enum Frame {
    Entry(Record<Kill>),
    Heartbeat(Heartbeat),
    Committed(KillAcknowledgment),
    Rejected,
}

pub fn socket_path(dir: &Path, operator: bool) -> PathBuf {
    dir.join(if operator {
        "operator.sock"
    } else {
        "subscribe.sock"
    })
}

pub async fn connect(dir: &Path, operator: bool) -> Result<UnixStream> {
    timeout(IO_TIMEOUT, UnixStream::connect(socket_path(dir, operator)))
        .await
        .context("socket connection timed out")?
        .context("cannot connect to revocation authority")
}

struct Listener {
    socket: UnixListener,
    path: PathBuf,
}

impl Listener {
    fn bind(dir: &Path, operator: bool) -> Result<Self> {
        let path = socket_path(dir, operator);
        let socket =
            UnixListener::bind(&path).with_context(|| format!("bind {}", path.display()))?;
        Ok(Self { socket, path })
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

pub async fn read<T: DeserializeOwned>(reader: &mut BufReader<UnixStream>) -> Result<T> {
    let mut line = Vec::new();
    timeout(
        IO_TIMEOUT,
        reader.take(LIMIT as u64).read_until(b'\n', &mut line),
    )
    .await
    .context("socket read timed out")??;
    ensure!(
        line.pop() == Some(b'\n'),
        "socket frame missing, incomplete or oversized"
    );
    Ok(serde_json::from_slice(&line)?)
}

pub async fn write<T: Serialize>(stream: &mut UnixStream, value: &T) -> Result<()> {
    let mut line = serde_json::to_vec(value)?;
    line.push(b'\n');
    ensure!(line.len() <= LIMIT, "socket frame too large");
    timeout(IO_TIMEOUT, stream.write_all(&line))
        .await
        .context("socket write timed out")??;
    Ok(())
}

pub async fn serve(dir: &Path, authority: Authority) -> Result<()> {
    let metadata = fs::symlink_metadata(dir)?;
    ensure!(
        metadata.is_dir() && metadata.permissions().mode() & 0o077 == 0,
        "socket directory must be a private directory (chmod 700)"
    );
    let subscriber = Listener::bind(dir, false)?;
    let operator = Listener::bind(dir, true)?;
    let state = Arc::new(Mutex::new(authority));
    let updates = watch::Sender::new(());
    let readers = Arc::new(Semaphore::new(64));
    let writers = Arc::new(Semaphore::new(8));
    loop {
        tokio::select! {
            connection = subscriber.socket.accept() => {
                let (stream, _) = connection?;
                if let Ok(permit) = readers.clone().try_acquire_owned() {
                    let state = state.clone();
                    let updates = updates.subscribe();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = subscribe(stream, state, updates).await;
                    });
                }
            }
            connection = operator.socket.accept() => {
                let (stream, _) = connection?;
                if let Ok(permit) = writers.clone().try_acquire_owned() {
                    let state = state.clone();
                    let updates = updates.clone();
                    tokio::spawn(async move {
                        let _permit = permit;
                        let _ = submit(stream, state, updates).await;
                    });
                }
            }
        }
    }
}

async fn submit(
    stream: UnixStream,
    state: Arc<Mutex<Authority>>,
    updates: watch::Sender<()>,
) -> Result<()> {
    let mut io = BufReader::new(stream);
    let request: KillRequest = read(&mut io).await?;
    let result = tokio::task::spawn_blocking(move || {
        let committed = state
            .lock()
            .map_err(|_| anyhow::anyhow!("authority state unavailable"))?
            .commit(request)?;
        updates.send_replace(());
        Ok::<_, anyhow::Error>(committed)
    })
    .await?;
    let frame = match result {
        Ok(record) => Frame::Committed(record),
        Err(error) => {
            eprintln!("revocation commit rejected: {error}");
            Frame::Rejected
        }
    };
    write(io.get_mut(), &frame).await
}

async fn subscribe(
    stream: UnixStream,
    state: Arc<Mutex<Authority>>,
    mut updates: watch::Receiver<()>,
) -> Result<()> {
    let mut io = BufReader::new(stream);
    let Subscribe {
        after: mut cursor,
        after_hash,
    } = read(&mut io).await?;
    let can_resume = {
        let state = state.clone();
        tokio::task::spawn_blocking(move || {
            let state = state
                .lock()
                .map_err(|_| anyhow::anyhow!("authority state unavailable"))?;
            Ok::<_, anyhow::Error>(state.can_resume(&Head {
                sequence: cursor,
                hash: after_hash,
            }))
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
            let frame = tokio::task::spawn_blocking(move || {
                let state = state
                    .lock()
                    .map_err(|_| anyhow::anyhow!("authority state unavailable"))?;
                if let Some(record) = state.entry_after(cursor)? {
                    return Ok::<_, anyhow::Error>((
                        Some(Frame::Entry(record.clone())),
                        last_signed_time,
                    ));
                }
                let now = unix_ms()?;
                if now <= last_signed_time {
                    return Ok((None, last_signed_time));
                }
                Ok((Some(Frame::Heartbeat(state.heartbeat(now)?)), now))
            })
            .await??;
            let (frame, issued_at) = frame;
            if let Some(frame) = frame {
                write(io.get_mut(), &frame).await?;
                if matches!(frame, Frame::Entry(_)) {
                    cursor += 1;
                    continue;
                }
            }
            last_signed_time = issued_at;
            break;
        }
        tokio::select! {
            _ = timer.tick() => {}
            changed = updates.changed() => { changed?; }
        }
    }
}
