//! The independent VersionGuard is the commit point. Encrypted data is flushed first.
//! Replay validates a second, externally retained minimum in case both files were restored.

use std::fs::{self, File};
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;

use tatarus_core::Sha256Digest;
use tatarus_crypto::{
    Secret, Zeroizing,
    aead::{SEAL_OVERHEAD, SealingKey},
    frame_fields, hkdf_sha256_secret, sha256,
};
use tatarus_trust::{MAX_VERSION, VersionGuard};

use super::{AuditStorageError as Error, Event, JournalConfig, JournalHead};

const KIND: &str = "audit-journal-v1";
const MAX_SEALED: usize = 8 * 1024 * 1024;

// Enforce the limit during serialization, including batches supplied by a node.
#[derive(Default)]
struct Frame(Zeroizing<Vec<u8>>);

impl Write for Frame {
    fn write(&mut self, chunk: &[u8]) -> std::io::Result<usize> {
        if self.0.len().saturating_add(chunk.len()) > MAX_SEALED - SEAL_OVERHEAD {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(chunk);
        Ok(chunk.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub(super) fn encode(event: &Event) -> Result<Zeroizing<Vec<u8>>, Error> {
    let mut plain = Frame::default();
    serde_json::to_writer(&mut plain, event).map_err(|err| {
        if err.is_io() {
            Error::Limit
        } else {
            Error::Encoding
        }
    })?;
    Ok(plain.0)
}

struct ExclusiveGuards {
    _writer: VersionGuard,
    commit: VersionGuard,
}

enum GuardMode {
    Exclusive(Box<ExclusiveGuards>),
    ReadOnly { commit_path: std::path::PathBuf },
}

impl GuardMode {
    fn highest(&self) -> Result<Option<(u64, Sha256Digest)>, Error> {
        match self {
            Self::Exclusive(guards) => Ok(guards.commit.highest(KIND, "tip")?),
            Self::ReadOnly { commit_path } => {
                Ok(VersionGuard::read_highest(commit_path, KIND, "tip")?)
            }
        }
    }

    fn accept(&mut self, bytes: u64, digest: &Sha256Digest) -> Result<(), Error> {
        match self {
            Self::Exclusive(guards) => {
                guards.commit.accept(KIND, "tip", bytes, digest)?;
                Ok(())
            }
            Self::ReadOnly { .. } => Err(Error::Unavailable),
        }
    }
}

pub(super) struct Storage<'a> {
    guard: GuardMode,
    file: File,
    data_dir: File,
    head_dir: File,
    data_path: std::path::PathBuf,
    head_path: std::path::PathBuf,
    data_meta: fs::Metadata,
    head_meta: fs::Metadata,
    key: &'a Secret<32>,
    binding: Sha256Digest,
    pub(super) head: JournalHead,
}

impl Storage<'_> {
    fn revalidate_directories(&self) -> Result<(), Error> {
        same_directory(&self.data_path, &self.data_dir, &self.data_meta)?;
        same_directory(&self.head_path, &self.head_dir, &self.head_meta)?;
        Ok(())
    }
}

impl<'a> Storage<'a> {
    /// Reauthenticate committed frames without moving the writer's file offset.
    /// The caller publishes an export only after this pass reaches the retained head.
    pub(super) fn visit(
        &self,
        mut apply: impl FnMut(Event) -> Result<(), Error>,
    ) -> Result<(), Error> {
        use std::os::unix::fs::FileExt as _;
        self.revalidate_directories()?;
        let expected = self.head;
        let is_exclusive = matches!(self.guard, GuardMode::Exclusive(_));
        let pin = self.guard.highest()?.ok_or(Error::Mismatch)?;
        let initial_len = self.file.metadata()?.len();
        if is_exclusive {
            if pin != (expected.bytes, expected.digest) || initial_len != expected.bytes {
                return Err(Error::Mismatch);
            }
        } else if pin.0 < expected.bytes
            || (pin.0 == expected.bytes && pin.1 != expected.digest)
            || initial_len < pin.0
        {
            return Err(Error::Mismatch);
        }

        let decode_frame = |at: JournalHead, ceiling: u64| -> Result<(JournalHead, Event), Error> {
            let mut prefix = [0_u8; 4];
            self.file.read_exact_at(&mut prefix, at.bytes)?;
            let length = u32::from_be_bytes(prefix);
            let size = usize::try_from(length).map_err(|_| Error::Limit)?;
            let start = at.bytes.checked_add(4).ok_or(Error::Limit)?;
            let end = start.checked_add(u64::from(length)).ok_or(Error::Limit)?;
            if size > MAX_SEALED || end > ceiling {
                return Err(Error::Limit);
            }
            let mut sealed = vec![0_u8; size];
            self.file.read_exact_at(&mut sealed, start)?;
            let aad = frame_fields(&[
                self.binding.as_bytes(),
                &at.bytes.to_be_bytes(),
                at.digest.as_bytes(),
            ]);
            let plain = self
                .frame_key(&aad)?
                .open(&aad, &sealed)
                .map_err(|_| Error::Authentication)?;
            let event: Event = serde_json::from_slice(&plain).map_err(|_| Error::Encoding)?;
            if matches!(event, Event::Start) != (at.bytes == 0) {
                return Err(Error::Mismatch);
            }
            Ok((
                JournalHead {
                    bytes: end,
                    digest: sha256(&sealed),
                },
                event,
            ))
        };

        let mut held = JournalHead {
            bytes: 0,
            digest: self.binding,
        };
        while held.bytes < expected.bytes {
            let (next, event) = decode_frame(held, expected.bytes)?;
            held = next;
            apply(event)?;
        }
        if held != expected {
            return Err(Error::Mismatch);
        }
        // In ReadOnly mode, a live writer may have committed additional frames
        // after open_read_only captured `expected`. Authenticate the continuation
        // up to `pin` so a forked/replaced file that merely exceeds `expected.bytes`
        // still fails closed without emitting post-snapshot events to `apply`.
        if !is_exclusive && pin.0 > expected.bytes {
            while held.bytes < pin.0 {
                let (next, _) = decode_frame(held, pin.0)?;
                held = next;
            }
            if held
                != (JournalHead {
                    bytes: pin.0,
                    digest: pin.1,
                })
            {
                return Err(Error::Mismatch);
            }
        }
        let after = self.guard.highest()?.ok_or(Error::Mismatch)?;
        let final_len = self.file.metadata()?.len();
        if is_exclusive {
            if final_len != expected.bytes || after != pin {
                return Err(Error::Mismatch);
            }
        } else if after.0 < pin.0 || (after.0 == pin.0 && after.1 != pin.1) || final_len < after.0 {
            return Err(Error::Mismatch);
        }
        Ok(())
    }
}

fn check_dir_ancestors(path: &std::path::Path) -> Result<(), Error> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let euid = rustix::process::geteuid().as_raw();
    for ancestor in absolute.ancestors().skip(1) {
        if ancestor.as_os_str().is_empty() {
            continue;
        }
        let meta = fs::symlink_metadata(ancestor)?;
        if !meta.file_type().is_dir() {
            return Err(Error::Mismatch);
        }
        let trusted_owner = meta.uid() == 0 || meta.uid() == euid;
        let sticky_trusted = trusted_owner && meta.mode() & 0o1000 != 0;
        if !trusted_owner || (meta.mode() & 0o022 != 0 && !sticky_trusted) {
            return Err(Error::Mismatch);
        }
    }
    Ok(())
}

/// `Path` drops a trailing slash and a trailing `.` from its components, but
/// `lstat` and `open` follow a symlink when the spelling ends in `/` or `/.`.
/// Refuse those spellings so the final component is inspected as itself.
fn path_spelling_is_plain(path: &std::path::Path) -> bool {
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes.is_empty() || (bytes != b"/" && bytes.ends_with(b"/")) {
        return false;
    }
    let absolute = bytes.first() == Some(&b'/');
    bytes
        .split(|byte| *byte == b'/')
        .enumerate()
        .all(|(index, segment)| {
            if segment.is_empty() {
                absolute && index == 0
            } else {
                segment != b"." && segment != b".."
            }
        })
}

fn open_verified_dir(path: &std::path::Path) -> Result<(File, fs::Metadata), Error> {
    if !path_spelling_is_plain(path)
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(Error::Mismatch);
    }
    check_dir_ancestors(path)?;
    let dir = File::from(
        rustix::fs::open(
            path,
            rustix::fs::OFlags::RDONLY
                | rustix::fs::OFlags::DIRECTORY
                | rustix::fs::OFlags::NOFOLLOW
                | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        )
        .map_err(std::io::Error::from)?,
    );
    let meta = dir.metadata()?;
    let euid = rustix::process::geteuid().as_raw();
    if !meta.is_dir() || meta.uid() != euid || meta.mode() & 0o022 != 0 {
        return Err(Error::Mismatch);
    }
    Ok((dir, meta))
}

fn same_directory(
    path: &std::path::Path,
    held: &File,
    expected: &fs::Metadata,
) -> Result<(), Error> {
    let (reopened, meta) = open_verified_dir(path)?;
    if meta.dev() != expected.dev() || meta.ino() != expected.ino() {
        return Err(Error::Mismatch);
    }
    let held_meta = held.metadata()?;
    if held_meta.dev() != expected.dev() || held_meta.ino() != expected.ino() {
        return Err(Error::Mismatch);
    }
    drop(reopened);
    Ok(())
}

impl<'a> Storage<'a> {
    pub(super) fn open(config: &JournalConfig<'a>, create: bool) -> Result<Self, Error> {
        let (data_dir, data) = open_verified_dir(config.data_dir)?;
        let (head_dir, head) = open_verified_dir(config.head_dir)?;
        if data.dev() == head.dev() && data.ino() == head.ino() {
            return Err(Error::Mismatch);
        }
        // Lock both directories. Another process cannot point a second checkpoint at
        // this journal, or replace the writer's data while retaining its checkpoint.
        let writer = VersionGuard::open(&config.data_dir.join("audit-writer"))?;
        let commit = VersionGuard::open(&config.head_dir.join("audit-head"))?;
        // Verify directory identity did not change while acquiring advisory locks.
        same_directory(config.data_dir, &data_dir, &data)?;
        same_directory(config.head_dir, &head_dir, &head)?;
        let binding = sha256(&frame_fields(&[
            KIND.as_bytes(),
            config.identity.as_str().as_bytes(),
            config.partition.as_str().as_bytes(),
        ]));
        if create && commit.highest(KIND, "tip")?.is_some() {
            return Err(Error::Mismatch);
        }
        let mut flags = rustix::fs::OFlags::RDWR
            | rustix::fs::OFlags::APPEND
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC;
        if create {
            flags |= rustix::fs::OFlags::CREATE | rustix::fs::OFlags::EXCL;
        }
        let file = File::from(
            rustix::fs::openat(
                &data_dir,
                "audit.log",
                flags,
                rustix::fs::Mode::from_raw_mode(0o600),
            )
            .map_err(std::io::Error::from)?,
        );
        let meta = file.metadata()?;
        let euid = rustix::process::geteuid().as_raw();
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 || meta.uid() != euid {
            return Err(Error::Mismatch);
        }
        if create {
            data_dir.sync_all()?;
        }
        Ok(Self {
            guard: GuardMode::Exclusive(Box::new(ExclusiveGuards {
                _writer: writer,
                commit,
            })),
            file,
            data_dir,
            head_dir,
            data_path: config.data_dir.to_path_buf(),
            head_path: config.head_dir.to_path_buf(),
            data_meta: data,
            head_meta: head,
            key: config.key,
            binding,
            head: JournalHead {
                bytes: 0,
                digest: binding,
            },
        })
    }

    pub(super) fn open_read_only(config: &JournalConfig<'a>) -> Result<Self, Error> {
        let (data_dir, data) = open_verified_dir(config.data_dir)?;
        let (head_dir, head) = open_verified_dir(config.head_dir)?;
        if data.dev() == head.dev() && data.ino() == head.ino() {
            return Err(Error::Mismatch);
        }
        let commit_path = config.head_dir.join("audit-head");
        let _ = VersionGuard::read_highest(&commit_path, KIND, "tip")?;
        let binding = sha256(&frame_fields(&[
            KIND.as_bytes(),
            config.identity.as_str().as_bytes(),
            config.partition.as_str().as_bytes(),
        ]));
        let flags = rustix::fs::OFlags::RDONLY
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC;
        let file = File::from(
            rustix::fs::openat(&data_dir, "audit.log", flags, rustix::fs::Mode::empty())
                .map_err(std::io::Error::from)?,
        );
        let meta = file.metadata()?;
        let euid = rustix::process::geteuid().as_raw();
        if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o077 != 0 || meta.uid() != euid {
            return Err(Error::Mismatch);
        }
        Ok(Self {
            guard: GuardMode::ReadOnly { commit_path },
            file,
            data_dir,
            head_dir,
            data_path: config.data_dir.to_path_buf(),
            head_path: config.head_dir.to_path_buf(),
            data_meta: data,
            head_meta: head,
            key: config.key,
            binding,
            head: JournalHead {
                bytes: 0,
                digest: binding,
            },
        })
    }

    fn aad(&self) -> Vec<u8> {
        frame_fields(&[
            self.binding.as_bytes(),
            &self.head.bytes.to_be_bytes(),
            self.head.digest.as_bytes(),
        ])
    }

    // Each committed frame gets a different key, including after process restarts.
    // A retried uncommitted position still gets a fresh random AES-GCM nonce.
    fn frame_key(&self, aad: &[u8]) -> Result<SealingKey, Error> {
        // Extract with the trusted ledger/partition binding. The fixed domain
        // label and framed position are HKDF info, identical on replay.
        let key = hkdf_sha256_secret::<32>(
            self.key.expose_secret(),
            self.binding.as_bytes(),
            &[b"tatarusgate/v1/derive/audit_journal", aad],
        )
        .map_err(|_| Error::Authentication)?;
        SealingKey::new(&key).map_err(|_| Error::Authentication)
    }

    fn next(&self, sealed: &[u8]) -> Result<JournalHead, Error> {
        let size = u32::try_from(sealed.len()).map_err(|_| Error::Limit)?;
        let bytes = self
            .head
            .bytes
            .checked_add(4)
            .and_then(|n| n.checked_add(u64::from(size)))
            .filter(|n| *n <= MAX_VERSION)
            .ok_or(Error::Limit)?;
        // The ciphertext authenticates the predecessor's digest as associated data.
        Ok(JournalHead {
            bytes,
            digest: sha256(sealed),
        })
    }

    pub(super) fn append(&mut self, plain: &[u8]) -> Result<(), Error> {
        self.revalidate_directories()?;
        if self.file.metadata()?.len() != self.head.bytes {
            return Err(Error::Mismatch);
        }
        let aad = self.aad();
        let sealed = self
            .frame_key(&aad)?
            .seal(&aad, plain)
            .map_err(|_| Error::Authentication)?;
        if sealed.len() > MAX_SEALED {
            return Err(Error::Limit);
        }
        let next = self.next(&sealed)?;
        let size = u32::try_from(sealed.len()).map_err(|_| Error::Limit)?;
        self.file.write_all(&size.to_be_bytes())?;
        self.file.write_all(&sealed)?;
        self.file.sync_all()?;
        self.guard.accept(next.bytes, &next.digest)?;
        self.head = next;
        Ok(())
    }

    pub(super) fn replay(
        &mut self,
        floor: JournalHead,
        mut apply: impl FnMut(Event) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.revalidate_directories()?;
        let (bytes, digest) = self.guard.highest()?.ok_or(Error::Mismatch)?;
        let size = self.file.metadata()?.len();
        if floor.bytes == 0 || bytes < floor.bytes || size < bytes {
            return Err(Error::Mismatch);
        }
        let mut saw_floor = false;
        while self.head.bytes < bytes {
            let mut prefix = [0u8; 4];
            self.file.read_exact(&mut prefix)?;
            let len = u32::from_be_bytes(prefix);
            let remaining = bytes.saturating_sub(self.head.bytes).saturating_sub(4);
            let count = usize::try_from(len).map_err(|_| Error::Limit)?;
            if count > MAX_SEALED || u64::from(len) > remaining {
                return Err(Error::Limit);
            }
            let mut sealed = vec![0u8; count];
            self.file.read_exact(&mut sealed)?;
            let aad = self.aad();
            let plain = self
                .frame_key(&aad)?
                .open(&aad, &sealed)
                .map_err(|_| Error::Authentication)?;
            let event = serde_json::from_slice(&plain).map_err(|_| Error::Encoding)?;
            if matches!(event, Event::Start) != (self.head.bytes == 0) {
                return Err(Error::Mismatch);
            }
            self.head = self.next(&sealed)?;
            saw_floor |= floor == self.head;
            apply(event)?;
        }
        if !saw_floor || self.head.digest != digest {
            return Err(Error::Mismatch);
        }
        Ok(())
    }

    // Only after ALL signature checks pass. Never remove a suffix on ordinary startup.
    pub(super) fn finish(&mut self, repair: bool, floor: JournalHead) -> Result<(), Error> {
        if repair && self.head != floor {
            return Err(Error::Mismatch);
        }
        let size = self.file.metadata()?.len();
        if size < self.head.bytes {
            return Err(Error::Mismatch);
        }
        if size > self.head.bytes {
            if !repair {
                return Err(Error::Tail);
            }
            self.file.set_len(self.head.bytes)?;
            self.file.sync_all()?;
        }
        Ok(())
    }
}
