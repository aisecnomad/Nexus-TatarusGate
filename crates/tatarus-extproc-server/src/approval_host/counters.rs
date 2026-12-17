//! Durable single-host WebAuthn counters. An append is acknowledged only
//! after synchronization. Every update checks the current journal under an
//! exclusive filesystem lock, including updates by another host process.

use std::collections::BTreeMap;
use std::fs::{File, Metadata};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::Mutex;

use rustix::fs::{Mode, OFlags, open, openat};
use serde::{Deserialize, Serialize};
use tatarus_approval::verifier::Counters;
use tatarus_crypto::sha256;
use tatarus_registry::CredentialId;

const JOURNAL: &str = "authenticator-counters.v1";
const MAX_BYTES: u64 = 16 * 1024 * 1024;
const MAX_RECORD_BYTES: usize = 4096;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Transition {
    credential: CredentialId,
    previous: Option<u32>,
    next: u32,
}

struct Journal {
    file: File,
    uncertain: bool,
}

/// A bounded, append-only counter store for processes on one host sharing
/// a private local filesystem with working `flock` and `fsync` semantics.
/// It is not a multi-host or network-filesystem authority. Protect the store
/// and backups against rollback; restoring old counters can hide a cloned
/// authenticator. Missing, corrupt, busy or full storage fails closed.
pub struct DurableCounters {
    journal: Mutex<Journal>,
}

impl std::fmt::Debug for DurableCounters {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DurableCounters").finish_non_exhaustive()
    }
}

fn invalid() -> io::Error {
    io::Error::other("invalid or unavailable authenticator counter store")
}

fn private(metadata: &Metadata) -> io::Result<()> {
    if metadata.uid() != rustix::process::geteuid().as_raw() || metadata.mode() & 0o077 != 0 {
        return Err(invalid());
    }
    Ok(())
}

impl DurableCounters {
    /// Explicitly initialize a new store in an existing private directory.
    /// Never call this as a fallback when [`Self::open`] fails.
    ///
    /// # Errors
    /// Refuses an existing store, non-private directory or failed durable write.
    pub fn create(directory: &Path) -> io::Result<Self> {
        Self::load(directory, true)
    }

    /// Open and validate an existing store. Never creates missing state.
    ///
    /// # Errors
    /// Refuses missing, unsafe, corrupt, oversized or busy storage.
    pub fn open(directory: &Path) -> io::Result<Self> {
        Self::load(directory, false)
    }

    fn load(directory: &Path, create: bool) -> io::Result<Self> {
        let directory = File::from(open(
            directory,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?);
        private(&directory.metadata()?)?;
        let mut flags = OFlags::RDWR | OFlags::APPEND | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        if create {
            flags |= OFlags::CREATE | OFlags::EXCL;
        }
        // NONBLOCK prevents an invalid FIFO from blocking before descriptor validation.
        let file = File::from(openat(
            &directory,
            JOURNAL,
            flags | OFlags::NONBLOCK,
            Mode::RUSR | Mode::WUSR,
        )?);
        let metadata = file.metadata()?;
        private(&metadata)?;
        if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > MAX_BYTES {
            return Err(invalid());
        }
        let this = Self {
            journal: Mutex::new(Journal {
                file,
                uncertain: false,
            }),
        };
        this.with_locked(|file| read(file).map(|_| ()))?;
        if create {
            this.with_locked(|file| file.sync_all())?;
            directory.sync_all()?;
        }
        Ok(this)
    }

    fn with_locked<T>(&self, f: impl FnOnce(&mut File) -> io::Result<T>) -> io::Result<T> {
        let mut state = self.journal.lock().map_err(|_| invalid())?;
        if state.uncertain {
            return Err(invalid());
        }
        state.file.try_lock().map_err(|_| invalid())?;
        let result = f(&mut state.file);
        // A failed read or write fences this instance, including partial appends
        // and fsync failures. Reopening must verify the complete journal again.
        if result.is_err() {
            state.uncertain = true;
        }
        if state.file.unlock().is_err() {
            state.uncertain = true;
            return Err(invalid());
        }
        result
    }

    /// Enroll a reviewed authenticator at zero exactly once. This does not
    /// reset a counter and does not make the credential eligible: the signed
    /// Registry and WebAuthn verifier independently decide that.
    ///
    /// # Errors
    /// Refuses an existing enrollment or unavailable storage.
    pub fn enroll(&self, credential: &CredentialId) -> io::Result<()> {
        let enrolled = self.with_locked(|file| {
            let (counters, length) = read(file)?;
            if counters.contains_key(credential) {
                return Ok(false);
            }
            append(
                file,
                length,
                Transition {
                    credential: credential.clone(),
                    previous: None,
                    next: 0,
                },
            )?;
            Ok(true)
        })?;
        if enrolled { Ok(()) } else { Err(invalid()) }
    }
}

fn read(file: &mut File) -> io::Result<(BTreeMap<CredentialId, u32>, u64)> {
    let metadata = file.metadata()?;
    private(&metadata)?;
    if !metadata.is_file() || metadata.nlink() != 1 || metadata.len() > MAX_BYTES {
        return Err(invalid());
    }
    file.seek(SeekFrom::Start(0))?;
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut bytes)?;
    if u64::try_from(bytes.len()).ok() != Some(metadata.len()) {
        return Err(invalid());
    }
    let mut counters = BTreeMap::new();
    for line in bytes.split_inclusive(|byte| *byte == b'\n') {
        if line.len() > MAX_RECORD_BYTES || line.last() != Some(&b'\n') {
            return Err(invalid());
        }
        let Some((checksum, payload)) = line
            .strip_suffix(b"\n")
            .and_then(|record| record.split_at_checked(64))
        else {
            return Err(invalid());
        };
        if checksum != sha256(payload).to_hex().as_bytes() {
            return Err(invalid());
        }
        let record: Transition = serde_json::from_slice(payload).map_err(|_| invalid())?;
        if counters.get(&record.credential).copied() != record.previous
            || match record.previous {
                None => record.next != 0,
                Some(previous) => !advances(previous, record.next),
            }
        {
            return Err(invalid());
        }
        counters.insert(record.credential, record.next);
    }
    Ok((counters, metadata.len()))
}

fn advances(previous: u32, next: u32) -> bool {
    next > previous || (previous == 0 && next == 0)
}

fn append(file: &mut File, length: u64, record: Transition) -> io::Result<()> {
    let payload = serde_json::to_vec(&record).map_err(|_| invalid())?;
    let mut bytes = sha256(&payload).to_hex().into_bytes();
    bytes.extend(payload);
    bytes.push(b'\n');
    if bytes.len() > MAX_RECORD_BYTES
        || length.saturating_add(u64::try_from(bytes.len()).unwrap_or(u64::MAX)) > MAX_BYTES
    {
        return Err(invalid());
    }
    file.write_all(&bytes)?;
    file.sync_all()
}

impl Counters for DurableCounters {
    fn current(&self, id: &CredentialId) -> Option<u32> {
        self.with_locked(|file| read(file).map(|(counters, _)| counters.get(id).copied()))
            .ok()
            .flatten()
    }

    fn advance(&mut self, id: &CredentialId, previous: u32, next: u32) -> bool {
        if !advances(previous, next) {
            return false;
        }
        self.with_locked(|file| {
            let (counters, length) = read(file)?;
            if counters.get(id).copied() != Some(previous) {
                return Ok(false);
            }
            append(
                file,
                length,
                Transition {
                    credential: id.clone(),
                    previous: Some(previous),
                    next,
                },
            )?;
            Ok(true)
        })
        .unwrap_or(false)
    }
}
