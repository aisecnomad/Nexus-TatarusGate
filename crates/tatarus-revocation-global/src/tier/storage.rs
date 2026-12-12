//! One generation commits the queue and its global history prefix together.
//! The guard serializes writers and names the only recoverable digest. As with
//! other VersionGuard users, the host must protect the guard against rollback.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use tatarus_core::Sha256Digest;
use tatarus_crypto::{frame_fields, sha256};
use tatarus_trust::VersionGuard;

use super::{
    ClusterRevocationNode, GlobalTierError, MAX_PENDING_OUTBOX, outbox_line, parse_outbox_line,
};

const KIND: &str = "revocation";
const SCOPE: &str = "cluster-outbox";
const HEADER: &str = "history-v1\t";

#[derive(Debug)]
pub(super) struct Checkpoint {
    path: PathBuf,
    stage: PathBuf,
    guard: VersionGuard,
}

fn digest(cluster: &str, body: &str) -> Sha256Digest {
    sha256(&frame_fields(&[
        b"tatarus.revocation.cluster.state.v1",
        cluster.as_bytes(),
        body.as_bytes(),
    ]))
}

fn read(path: &Path) -> io::Result<Option<String>> {
    #[cfg(unix)]
    let opened = {
        use rustix::fs::{Mode, OFlags, open};
        let flags = OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC;
        open(path, flags, Mode::empty())
            .map(File::from)
            .map_err(io::Error::from)
    };
    #[cfg(not(unix))]
    let opened = File::open(path);
    let mut file = match opened {
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::ErrorKind::InvalidData.into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o022 != 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
    }
    let mut body = String::new();
    file.read_to_string(&mut body)?;
    Ok(Some(body))
}

impl Checkpoint {
    pub(super) fn open(path: PathBuf, cluster: &str) -> io::Result<(Self, String)> {
        let mut witness = path.as_os_str().to_owned();
        witness.push(".checkpoint");
        let mut stage = path.as_os_str().to_owned();
        stage.push(".next");
        let guard = VersionGuard::open(Path::new(&witness)).map_err(io::Error::other)?;
        let store = Self {
            path,
            stage: stage.into(),
            guard,
        };
        let current = read(&store.path)?;
        let staged = read(&store.stage)?;
        if staged
            .as_ref()
            .is_some_and(|bytes| !bytes.starts_with(HEADER) && !HEADER.starts_with(bytes))
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let body = match store.highest()? {
            None => {
                // Only an empty start or a legacy queue can bootstrap a guard.
                let body = current.unwrap_or_default();
                if body.starts_with(HEADER) {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                body
            }
            Some((_, expected)) => {
                let matches =
                    |text: &String| text.starts_with(HEADER) && digest(cluster, text) == expected;
                if let Some(body) = current.filter(matches) {
                    body
                } else if let Some(body) = staged.as_ref().filter(|body| matches(body)) {
                    // Crash after the guard advanced, before the rename.
                    store.install()?;
                    return Ok((store, body.clone()));
                } else {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
        };
        // A crash before the guard advanced left an uncommitted staging file.
        if staged.is_some() {
            fs::remove_file(&store.stage)?;
        }
        Ok((store, body))
    }

    fn highest(&self) -> io::Result<Option<(u64, Sha256Digest)>> {
        self.guard.highest(KIND, SCOPE).map_err(io::Error::other)
    }

    fn sync_directory(&self) -> io::Result<()> {
        let parent = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        File::open(parent)?.sync_all()
    }

    fn install(&self) -> io::Result<()> {
        fs::rename(&self.stage, &self.path)?;
        self.sync_directory()
    }

    fn save(&self, cluster: &str, body: &str) -> io::Result<()> {
        let next = digest(cluster, body);
        let generation = match self.highest()? {
            Some((_, current)) if current == next => return Ok(()),
            Some((version, _)) => version.checked_add(1).ok_or(io::ErrorKind::InvalidData)?,
            None => 1,
        };
        let mut options = OpenOptions::new();
        options.create_new(true).write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&self.stage)?;
        file.write_all(body.as_bytes())?;
        file.sync_all()?;
        drop(file);
        self.sync_directory()?;
        self.guard
            .accept(KIND, SCOPE, generation, &next)
            .map_err(io::Error::other)?;
        self.install()
    }
}

impl ClusterRevocationNode {
    pub(super) fn persist_outbox(&mut self) -> Result<(), GlobalTierError> {
        let Some(store) = &self.storage else {
            return Ok(());
        };
        if self.storage_failed {
            return Err(GlobalTierError::OutboxUnreadable);
        }
        let mut body = match self.prefix {
            Some((sequence, digest)) => format!("{HEADER}{sequence}\t{}\n", digest.to_hex()),
            None => format!("{HEADER}0\t-\n"),
        };
        for (target, issued_at) in &self.pending_outbox {
            body.push_str(&outbox_line("pending", target, *issued_at));
        }
        for (target, issued_at) in &self.overflow {
            body.push_str(&outbox_line("overflow", target, *issued_at));
        }
        for (target, issued_at) in &self.conflict_denials {
            body.push_str(&outbox_line("conflict", target, *issued_at));
        }
        if store.save(&self.cluster_id, &body).is_err() {
            self.storage_failed = true;
            self.last_global_sync = None;
            self.last_global_sync_monotonic = None;
            return Err(GlobalTierError::OutboxUnreadable);
        }
        Ok(())
    }

    pub(super) fn load_outbox(&mut self, text: &str) -> Result<(), GlobalTierError> {
        const INVALID: GlobalTierError = GlobalTierError::OutboxUnreadable;
        let entries = if let Some(header) = text.strip_prefix(HEADER) {
            let (history, entries) = header.split_once('\n').ok_or(INVALID)?;
            if history != "0\t-" {
                let (sequence, digest) = history.split_once('\t').ok_or(INVALID)?;
                let sequence = sequence.parse::<u64>().map_err(|_| INVALID)?;
                if sequence == 0 {
                    return Err(INVALID);
                }
                self.prefix = Some((
                    sequence,
                    Sha256Digest::from_hex(digest).map_err(|_| INVALID)?,
                ));
            }
            entries
        } else {
            text
        };
        for line in entries.split_inclusive('\n') {
            let (bucket, target, issued_at) =
                parse_outbox_line(line.strip_suffix('\n').ok_or(INVALID)?).ok_or(INVALID)?;
            if outbox_line(bucket, &target, issued_at) != line
                || !self.local_revocations.insert(target.clone())
            {
                return Err(INVALID);
            }
            match bucket {
                "pending" if self.pending_outbox.len() < MAX_PENDING_OUTBOX => {
                    self.pending_outbox.push_back((target, issued_at))
                }
                "overflow" => {
                    self.overflow.insert(target, issued_at);
                }
                "conflict" if text.starts_with(HEADER) => {
                    self.conflict_denials.insert(target, issued_at);
                }
                _ => return Err(INVALID),
            }
        }
        Ok(())
    }
}
