//! The independent VersionGuard is the commit point. Encrypted data is flushed first.
//! Replay validates a second, externally retained minimum in case both files were restored.

use std::fs::File;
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
    ReadOnly { head_dir: File, name: &'static str },
}

impl GuardMode {
    fn highest(&self) -> Result<Option<(u64, Sha256Digest)>, Error> {
        match self {
            Self::Exclusive(guards) => Ok(guards.commit.highest(KIND, "tip")?),
            Self::ReadOnly { head_dir, name } => Ok(VersionGuard::read_highest_in_dir(
                head_dir, name, KIND, "tip",
            )?),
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

// Descriptor-relative operations keep I/O on the original directories. Also
// check their public names so a writer cannot acknowledge a detached history.
struct DirectoryPin {
    path: std::path::PathBuf,
    dev: u64,
    ino: u64,
}

impl DirectoryPin {
    fn same_directory(&self, other: &Self) -> bool {
        self.dev == other.dev && self.ino == other.ino
    }

    fn check(&self) -> Result<(), Error> {
        let (_, current) = open_verified_dir(&self.path)?;
        if !self.same_directory(&current) {
            return Err(Error::Mismatch);
        }
        Ok(())
    }
}

pub(super) struct Storage<'a> {
    guard: GuardMode,
    data_pin: DirectoryPin,
    head_pin: DirectoryPin,
    file: File,
    key: &'a Secret<32>,
    binding: Sha256Digest,
    pub(super) head: JournalHead,
}

impl<'a> Storage<'a> {
    fn check_directories(&self) -> Result<(), Error> {
        self.data_pin.check()?;
        self.head_pin.check()
    }

    /// Reauthenticate committed frames without moving the writer's file offset.
    /// The caller publishes an export only after this pass reaches the retained head.
    pub(super) fn visit(
        &self,
        mut apply: impl FnMut(Event) -> Result<(), Error>,
    ) -> Result<(), Error> {
        use std::os::unix::fs::FileExt as _;
        self.check_directories()?;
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
        self.check_directories()
    }
}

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

fn open_verified_dir(path: &std::path::Path) -> Result<(File, DirectoryPin), Error> {
    if !path_spelling_is_plain(path)
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
    {
        return Err(Error::Mismatch);
    }
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let euid = rustix::process::geteuid().as_raw();
    let dir_flags = rustix::fs::OFlags::RDONLY
        | rustix::fs::OFlags::DIRECTORY
        | rustix::fs::OFlags::NOFOLLOW
        | rustix::fs::OFlags::CLOEXEC;
    let mut parts: Vec<std::ffi::OsString> = Vec::new();
    for component in absolute.components() {
        match component {
            std::path::Component::RootDir | std::path::Component::CurDir => {}
            std::path::Component::Normal(seg) => parts.push(seg.to_os_string()),
            std::path::Component::ParentDir | std::path::Component::Prefix(_) => {
                return Err(Error::Mismatch);
            }
        }
    }
    if parts.is_empty() {
        return Err(Error::Mismatch);
    }
    let mut cur = File::from(
        rustix::fs::open("/", dir_flags, rustix::fs::Mode::empty())
            .map_err(std::io::Error::from)?,
    );
    let root_meta = cur.metadata()?;
    if !root_meta.is_dir()
        || (root_meta.uid() != 0 && root_meta.uid() != euid)
        || (root_meta.mode() & 0o022 != 0 && root_meta.mode() & 0o1000 == 0)
    {
        return Err(Error::Mismatch);
    }
    let last_idx = parts.len().saturating_sub(1);
    for (idx, seg) in parts.iter().enumerate() {
        let next = File::from(
            rustix::fs::openat(&cur, seg.as_os_str(), dir_flags, rustix::fs::Mode::empty())
                .map_err(std::io::Error::from)?,
        );
        let meta = next.metadata()?;
        if !meta.is_dir() {
            return Err(Error::Mismatch);
        }
        if idx < last_idx {
            let trusted_owner = meta.uid() == 0 || meta.uid() == euid;
            let safe_mode = meta.mode() & 0o022 == 0 || meta.mode() & 0o1000 != 0;
            if !trusted_owner || !safe_mode {
                return Err(Error::Mismatch);
            }
        } else if meta.uid() != euid || meta.mode() & 0o022 != 0 {
            return Err(Error::Mismatch);
        }
        cur = next;
    }
    let meta = cur.metadata()?;
    Ok((
        cur,
        DirectoryPin {
            path: absolute,
            dev: meta.dev(),
            ino: meta.ino(),
        },
    ))
}

impl<'a> Storage<'a> {
    pub(super) fn open(config: &JournalConfig<'a>, create: bool) -> Result<Self, Error> {
        let (data_dir, data) = open_verified_dir(config.data_dir)?;
        let (head_dir, head) = open_verified_dir(config.head_dir)?;
        if data.same_directory(&head) {
            return Err(Error::Mismatch);
        }
        // Lock both pinned directory descriptors. Another process cannot point
        // a second checkpoint at this journal or swap an ancestor pathname.
        let writer = VersionGuard::open_in_dir(data_dir.try_clone()?, "audit-writer")?;
        let commit = VersionGuard::open_in_dir(head_dir, "audit-head")?;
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
            data_pin: data,
            head_pin: head,
            file,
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
        if data.same_directory(&head) {
            return Err(Error::Mismatch);
        }
        let _ = VersionGuard::read_highest_in_dir(&head_dir, "audit-head", KIND, "tip")?;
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
            guard: GuardMode::ReadOnly {
                head_dir,
                name: "audit-head",
            },
            data_pin: data,
            head_pin: head,
            file,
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
        self.check_directories()?;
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
        self.check_directories()?;
        self.head = next;
        Ok(())
    }

    pub(super) fn replay(
        &mut self,
        floor: JournalHead,
        mut apply: impl FnMut(Event) -> Result<(), Error>,
    ) -> Result<(), Error> {
        self.check_directories()?;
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
        self.check_directories()
    }

    // Only after ALL signature checks pass. Never remove a suffix on ordinary startup.
    pub(super) fn finish(&mut self, repair: bool, floor: JournalHead) -> Result<(), Error> {
        self.check_directories()?;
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
