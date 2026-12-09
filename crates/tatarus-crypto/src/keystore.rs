//! The software key store, for evaluation deployments only.
//!
//! [`SoftwareKeyStore`] implements [`KeyManager`] with keys in files. It
//! exists so the product can be tried without a hardware security module. It
//! is **not** a production key manager: the keys are in the memory of this
//! process and on a disk, protected only by file permissions. It says so
//! itself, and cannot be made to say otherwise: its custody is always
//! [`KeyCustody::Evaluation`], which every verifier learns from signed data
//! and on which the platform refuses high-impact work.
//!
//! # On disk
//!
//! A store is one directory, mode `0700`, holding:
//!
//! | File | Contents | Mode |
//! |---|---|---|
//! | `manifest.json` | format version, custody, access policy | `0600` |
//! | `root.<class>.p8` | one ES256 root key, PKCS#8 DER | `0600` |
//! | `master.<name>.key` | one derivation master, 32 raw bytes | `0600` |
//!
//! Keys are stored as raw bytes and DER, not as text, so no base64 or PEM
//! decoder (none of which is constant time) ever handles them.
//!
//! [`SoftwareKeyStore::open`] refuses a directory or a file that anyone but
//! the owner can read, write or enter, anything that is a symbolic link or
//! not a regular file, and anything whose owner is not the user the process
//! runs as. It also refuses to open at all when the process runs as root,
//! because root reads every file whatever its mode, so the permission checks
//! would mean nothing; [`OpenPolicy::allow_root`] overrides that for the
//! cases its documentation names. The user of the process is read from
//! `/proc/self/status` on Linux and, elsewhere, from the owner of a file the
//! process creates; see [`process_uid`] for why that is reliable without a
//! `libc` binding.
//!
//! # Custody
//!
//! The store's custody is [`KeyCustody::Evaluation`] and it attests nothing
//! else: [`KeyManager::attest_custody`] on a store signs an evaluation
//! attestation whatever a wrapper around the store may report. The store has
//! no root that a verifier pins as hardware, so it cannot sign the hardware
//! claim, and its code has no path that writes one.
//!
//! # Erasure
//!
//! The derivation masters are held in [`Secret`] values and every key file
//! is read into a [`Zeroizing`] buffer, both erased when dropped. The root
//! keys are [`SigningKey`] values, which keep the private key inside the
//! library's own key object; that object is freed by the library and this
//! crate does not check that it is cleared.
//!
//! This module is Unix-only, because those permission checks are.

use std::fmt;
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use tatarus_core::{KeyCustody, SpiffeId, UnixMillis};
use zeroize::Zeroizing;

use crate::framing::frame_fields;
use crate::kdf::hkdf_sha256_secret;
use crate::keymanager::{
    AccessPolicy, CustodyAttestation, DerivationMaster, KeyManager, KeyManagerError, RootKeyClass,
    attest_with_root,
};
use crate::random;
use crate::secret::Secret;
use crate::sig::{PublicKey, SignatureAlgorithm, SigningKey};

/// The manifest format this code writes and reads.
const FORMAT_VERSION: u32 = 1;
/// Mode of the store directory: the owner only.
const DIR_MODE: u32 = 0o700;
/// Mode of every file in the store: the owner only, no execute.
const FILE_MODE: u32 = 0o600;
/// The permission bits of group and others.
const GROUP_AND_OTHERS: u32 = 0o077;
/// The permission bits of a mode, without the file type.
const PERMISSION_BITS: u32 = 0o7777;
/// The largest manifest that will be read.
const MAX_MANIFEST_LEN: u64 = 64 * 1024;
/// The largest root key file that will be read. A P-256 PKCS#8 is 138 bytes.
const MAX_ROOT_KEY_LEN: u64 = 512;
/// The exact size of a derivation master file.
const MASTER_LEN: u64 = 32;
/// The name of the manifest file.
const MANIFEST_FILE: &str = "manifest.json";
/// The warning written into every manifest.
const NOTICE: &str = "EVALUATION ONLY - NOT FOR PRODUCTION. This is a software key store: the keys \
                      are files protected by permissions alone. Deployments on it are labelled \
                      non-production and refuse high-impact routes.";

/// Why a key store could not be created or opened.
///
/// `what` names a file by its fixed role (`"manifest"`, `"root key"` and so
/// on), never by a path taken from input, and no variant carries file
/// contents.
#[derive(Debug, thiserror::Error)]
pub enum KeyStoreError {
    /// The path given to `create` already exists. A store is never
    /// overwritten or completed in place.
    #[error("the key store path already exists; refusing to overwrite it")]
    AlreadyExists,
    /// The file system refused an operation.
    #[error("key store I/O failed on the {what}: {source}")]
    Io {
        /// The role of the file or directory.
        what: &'static str,
        /// The error from the operating system.
        #[source]
        source: io::Error,
    },
    /// Something in the store is a symbolic link, or is not a directory or
    /// regular file where one is required, or changed while it was opened.
    #[error("the {what} is a symbolic link or not a plain file or directory")]
    NotPlain {
        /// The role of the file or directory.
        what: &'static str,
    },
    /// Group or others can read, write or enter something in the store.
    #[error("the {what} is accessible to group or others (mode {mode:04o}); refusing to use it")]
    InsecurePermissions {
        /// The role of the file or directory.
        what: &'static str,
        /// The permission bits found.
        mode: u32,
    },
    /// Something in the store is owned by another user than the one the
    /// process runs as. Its mode then says nothing about who can read it.
    #[error(
        "the {what} is owned by uid {owner}, not by this process (uid {process}); refusing to use it"
    )]
    WrongOwner {
        /// The role of the file or directory.
        what: &'static str,
        /// The user that owns it.
        owner: u32,
        /// The user the process runs as.
        process: u32,
    },
    /// The process runs as root and the policy did not allow it. Root reads
    /// every file whatever its mode, so none of the permission checks would
    /// protect the keys.
    #[error("refusing to open a key store as root; see OpenPolicy::allow_root")]
    RunningAsRoot,
    /// The user the process runs as could not be determined, so neither the
    /// root refusal nor the ownership check could be applied.
    #[error("the user of the process could not be determined")]
    UnknownUser,
    /// A file is larger than anything this store writes.
    #[error("the {what} is larger than a key store file can be")]
    TooLarge {
        /// The role of the file.
        what: &'static str,
    },
    /// The manifest is not valid, is of another format version, or claims a
    /// custody a software store cannot have.
    #[error("the key store manifest is invalid: {0}")]
    Manifest(&'static str),
    /// A key file does not hold a key of the expected kind.
    #[error("the {what} does not hold a valid key")]
    InvalidKey {
        /// The role of the file.
        what: &'static str,
    },
    /// A key could not be generated.
    #[error("key generation failed")]
    Generate,
}

/// What `manifest.json` holds.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format_version: u32,
    custody: KeyCustody,
    notice: String,
    access: AccessPolicy,
}

/// The six root keys.
struct Roots {
    issuer: SigningKey,
    revocation: SigningKey,
    freshness: SigningKey,
    enrolment: SigningKey,
    ledger_checkpoint: SigningKey,
    agent_card: SigningKey,
}

impl Roots {
    fn get(&self, class: RootKeyClass) -> &SigningKey {
        match class {
            RootKeyClass::Issuer => &self.issuer,
            RootKeyClass::Revocation => &self.revocation,
            RootKeyClass::Freshness => &self.freshness,
            RootKeyClass::Enrolment => &self.enrolment,
            RootKeyClass::LedgerCheckpoint => &self.ledger_checkpoint,
            RootKeyClass::AgentCard => &self.agent_card,
        }
    }
}

/// The four derivation masters.
struct Masters {
    argument_hash: Secret<32>,
    session_seal: Secret<32>,
    approval_code: Secret<32>,
    subject_map: Secret<32>,
}

impl Masters {
    fn get(&self, master: DerivationMaster) -> &Secret<32> {
        match master {
            DerivationMaster::ArgumentHash => &self.argument_hash,
            DerivationMaster::SessionSeal => &self.session_seal,
            DerivationMaster::ApprovalCode => &self.approval_code,
            DerivationMaster::SubjectMap => &self.subject_map,
        }
    }
}

/// The file that holds a root key.
fn root_file(class: RootKeyClass) -> String {
    format!("root.{}.p8", class.as_str())
}

/// The file that holds a derivation master.
fn master_file(master: DerivationMaster) -> String {
    format!("master.{}.key", master.as_str())
}

/// The HKDF salt for derivations from `master`: a fixed label, one per
/// master, so the same `info` under two masters is two unrelated keys even
/// if the two masters were ever given the same bytes.
fn derivation_label(master: DerivationMaster) -> &'static [u8] {
    match master {
        DerivationMaster::ArgumentHash => b"tatarusgate/v1/derive/argument_hash",
        DerivationMaster::SessionSeal => b"tatarusgate/v1/derive/session_seal",
        DerivationMaster::ApprovalCode => b"tatarusgate/v1/derive/approval_code",
        DerivationMaster::SubjectMap => b"tatarusgate/v1/derive/subject_map",
    }
}

/// What [`SoftwareKeyStore::open_with`] permits beyond the default.
///
/// The default permits nothing: the process must not be root, and every
/// file must be owned by the process's user with no access for anyone else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[must_use]
pub struct OpenPolicy {
    allow_root: bool,
}

impl OpenPolicy {
    /// Permits opening the store while the process runs as root.
    ///
    /// **Do not set this in a service.** Root bypasses the file permissions
    /// that are the only thing protecting these keys, so a store opened by
    /// a root process is protected by nothing but the process boundary, and
    /// every other process root runs can read the key files. The ownership
    /// and mode checks still run, so a store that root created is still
    /// held to `0700`/`0600` and root ownership. The cases for this are a
    /// key ceremony run once by an operator in a container that has no
    /// other user, and a test harness that cannot drop privileges. Both are
    /// evaluation deployments; nothing with hardware custody opens a
    /// software store at all.
    pub const fn allow_root(self) -> Self {
        Self { allow_root: true }
    }

    /// Whether root was permitted.
    #[must_use]
    pub const fn permits_root(self) -> bool {
        self.allow_root
    }
}

/// A [`KeyManager`] with its keys in files. For evaluation only; see the
/// [module documentation](self).
pub struct SoftwareKeyStore {
    dir: PathBuf,
    access: AccessPolicy,
    roots: Roots,
    masters: Masters,
}

impl SoftwareKeyStore {
    /// Creates a new store at `dir` with freshly generated root keys and
    /// derivation masters, and opens it.
    ///
    /// `dir` must not exist; its parent must. Creating the directory is what
    /// claims the store: if anything is already at that path, nothing is
    /// written, so an existing store can never be overwritten, and of two
    /// processes that race to create one, exactly one proceeds.
    ///
    /// Every file is written to a temporary name, flushed to disk and then
    /// renamed, and the manifest is written last. A store that was
    /// interrupted part way therefore has no manifest, does not open, and
    /// must be removed by the operator; it is not cleaned up automatically,
    /// because deleting key files is not a decision this code should make.
    ///
    /// This is the key-ceremony form: the files it writes are its own, so
    /// the store it returns is opened with [`OpenPolicy::allow_root`], and a
    /// ceremony or a test harness that runs as root gets its store. A
    /// service never calls `create`; it opens an existing store with
    /// [`open`](Self::open), which refuses root. To create under the strict
    /// policy, call [`create_with`](Self::create_with).
    ///
    /// # Errors
    /// Returns [`KeyStoreError::AlreadyExists`] when `dir` exists, and other
    /// [`KeyStoreError`] values when generation or the file system fails.
    pub fn create(dir: &Path, access: AccessPolicy) -> Result<Self, KeyStoreError> {
        Self::create_with(dir, access, OpenPolicy::default().allow_root())
    }

    /// Creates a new store as [`create`](Self::create) does and opens it
    /// under `policy`. With the default policy a root process writes the
    /// store and is then refused it, with [`KeyStoreError::RunningAsRoot`];
    /// the files stay for a non-root process to open.
    ///
    /// # Errors
    /// Those of [`create`](Self::create) and of
    /// [`open_with`](Self::open_with).
    pub fn create_with(
        dir: &Path,
        access: AccessPolicy,
        policy: OpenPolicy,
    ) -> Result<Self, KeyStoreError> {
        DirBuilder::new()
            .mode(DIR_MODE)
            .create(dir)
            .map_err(|source| {
                if source.kind() == io::ErrorKind::AlreadyExists {
                    KeyStoreError::AlreadyExists
                } else {
                    KeyStoreError::Io {
                        what: "store directory",
                        source,
                    }
                }
            })?;
        // The mode given to mkdir is reduced by the umask and, on some file
        // systems, altered by inherited ACLs. Set it outright.
        fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE)).map_err(|source| {
            KeyStoreError::Io {
                what: "store directory",
                source,
            }
        })?;

        for class in RootKeyClass::ALL {
            let key = SigningKey::generate(SignatureAlgorithm::Es256)
                .map_err(|_| KeyStoreError::Generate)?;
            let pkcs8 = key.to_pkcs8().map_err(|_| KeyStoreError::Generate)?;
            write_new_file(dir, &root_file(class), &pkcs8, "root key")?;
        }
        for master in DerivationMaster::ALL {
            let secret = Secret::<32>::random().map_err(|_| KeyStoreError::Generate)?;
            write_new_file(
                dir,
                &master_file(master),
                secret.expose_secret(),
                "derivation master",
            )?;
        }
        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            custody: KeyCustody::Evaluation,
            notice: NOTICE.to_owned(),
            access,
        };
        let manifest = serde_json::to_vec_pretty(&manifest)
            .map_err(|_| KeyStoreError::Manifest("could not be encoded"))?;
        write_new_file(dir, MANIFEST_FILE, &manifest, "manifest")?;
        // Make the new directory entries durable before reporting success.
        File::open(dir)
            .and_then(|handle| handle.sync_all())
            .map_err(|source| KeyStoreError::Io {
                what: "store directory",
                source,
            })?;

        Self::open_with(dir, policy)
    }

    /// Opens an existing store under the default [`OpenPolicy`]: not as
    /// root, and only files the process's own user owns.
    ///
    /// # Errors
    /// Returns [`KeyStoreError::RunningAsRoot`] when the process runs as
    /// root; [`KeyStoreError::UnknownUser`] when its user cannot be
    /// determined; [`KeyStoreError::WrongOwner`] when the directory or any
    /// file in use belongs to another user; [`KeyStoreError::InsecurePermissions`]
    /// when one of them is readable, writable or executable by group or
    /// others; [`KeyStoreError::NotPlain`] when one of them is a symbolic
    /// link or of the wrong kind; [`KeyStoreError::Manifest`] when the
    /// manifest is of another version or does not declare evaluation
    /// custody; and other [`KeyStoreError`] values when a file is missing,
    /// oversized or does not hold a valid key.
    pub fn open(dir: &Path) -> Result<Self, KeyStoreError> {
        Self::open_with(dir, OpenPolicy::default())
    }

    /// Opens an existing store under `policy`.
    ///
    /// # Errors
    /// Those of [`open`](Self::open), except that
    /// [`KeyStoreError::RunningAsRoot`] is not returned when the policy
    /// allows root.
    pub fn open_with(dir: &Path, policy: OpenPolicy) -> Result<Self, KeyStoreError> {
        let uid = process_uid().ok_or(KeyStoreError::UnknownUser)?;
        if uid == 0 && !policy.allow_root {
            return Err(KeyStoreError::RunningAsRoot);
        }
        let owner = Owner(uid);
        // `symlink_metadata` does not follow a link in the last component,
        // so a link placed where the store should be is seen as a link. The
        // kernel does follow it when the path ends in a separator or a `.`
        // component (`link/`, `link/.`), so those are removed first: a path
        // spelling must not turn the symbolic-link refusal off.
        let dir: PathBuf = dir.components().collect();
        let dir = dir.as_path();
        let meta = fs::symlink_metadata(dir).map_err(|source| KeyStoreError::Io {
            what: "store directory",
            source,
        })?;
        if !meta.file_type().is_dir() {
            return Err(KeyStoreError::NotPlain {
                what: "store directory",
            });
        }
        check_mode(&meta, "store directory")?;
        owner.check(&meta, "store directory")?;

        let manifest = read_private_file(dir, MANIFEST_FILE, MAX_MANIFEST_LEN, "manifest", owner)?;
        let manifest: Manifest = serde_json::from_slice(&manifest)
            .map_err(|_| KeyStoreError::Manifest("not a manifest of this format"))?;
        if manifest.format_version != FORMAT_VERSION {
            return Err(KeyStoreError::Manifest("unsupported format version"));
        }
        // A software store is evaluation custody by definition. A manifest
        // that says otherwise was edited to hide that, or belongs to
        // something else; either way it is not used.
        match manifest.custody {
            KeyCustody::Evaluation => {}
            KeyCustody::Hardware => {
                return Err(KeyStoreError::Manifest(
                    "a software key store cannot declare hardware custody",
                ));
            }
        }

        let root = |class| load_root(dir, class, owner);
        let roots = Roots {
            issuer: root(RootKeyClass::Issuer)?,
            revocation: root(RootKeyClass::Revocation)?,
            freshness: root(RootKeyClass::Freshness)?,
            enrolment: root(RootKeyClass::Enrolment)?,
            ledger_checkpoint: root(RootKeyClass::LedgerCheckpoint)?,
            agent_card: root(RootKeyClass::AgentCard)?,
        };
        let master = |master| load_master(dir, master, owner);
        let masters = Masters {
            argument_hash: master(DerivationMaster::ArgumentHash)?,
            session_seal: master(DerivationMaster::SessionSeal)?,
            approval_code: master(DerivationMaster::ApprovalCode)?,
            subject_map: master(DerivationMaster::SubjectMap)?,
        };
        Ok(Self {
            dir: dir.to_path_buf(),
            access: manifest.access,
            roots,
            masters,
        })
    }

    /// The directory the store was opened from.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// The access policy read from the manifest.
    #[must_use]
    pub fn access_policy(&self) -> &AccessPolicy {
        &self.access
    }
}

impl KeyManager for SoftwareKeyStore {
    fn custody(&self) -> KeyCustody {
        // Not read from the manifest: there is no input that makes a
        // software store claim hardware custody.
        KeyCustody::Evaluation
    }

    fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
        Ok(self.roots.get(class).public_key())
    }

    fn sign_with_root(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        message: &[u8],
    ) -> Result<Vec<u8>, KeyManagerError> {
        if !self.access.permits_root(class, caller) {
            return Err(KeyManagerError::AccessDenied);
        }
        self.roots
            .get(class)
            .sign(message)
            .map_err(|_| KeyManagerError::Failed)
    }

    fn derive(
        &self,
        master: DerivationMaster,
        caller: &SpiffeId,
        info: &[&[u8]],
    ) -> Result<Secret<32>, KeyManagerError> {
        if !self.access.permits_master(master, caller) {
            return Err(KeyManagerError::AccessDenied);
        }
        // HKDF-SHA-256: the master is the input key material, the fixed
        // per-master label is the salt, and the caller's fields are the
        // info. The fields are length-framed first, because HKDF's info is
        // one byte string and plain concatenation would let ("ab", "c") and
        // ("a", "bc") name the same key.
        let framed = frame_fields(info);
        hkdf_sha256_secret::<32>(
            self.masters.get(master).expose_secret(),
            derivation_label(master),
            &[&framed],
        )
        .map_err(|_| KeyManagerError::Failed)
    }

    fn attest_custody(
        &self,
        class: RootKeyClass,
        caller: &SpiffeId,
        not_after: UnixMillis,
    ) -> Result<CustodyAttestation, KeyManagerError> {
        // The custody is written here, not read from `custody()`, so that no
        // wrapper that overrides `custody()` and delegates the signing to
        // this store gets a hardware attestation out of it: the store signs
        // the evaluation message or nothing.
        attest_with_root(self, class, caller, KeyCustody::Evaluation, not_after)
    }
}

impl fmt::Debug for SoftwareKeyStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SoftwareKeyStore")
            .field("dir", &self.dir)
            .field("custody", &KeyCustody::Evaluation.as_str())
            .finish_non_exhaustive()
    }
}

fn load_root(dir: &Path, class: RootKeyClass, owner: Owner) -> Result<SigningKey, KeyStoreError> {
    let pkcs8 = read_private_file(dir, &root_file(class), MAX_ROOT_KEY_LEN, "root key", owner)?;
    SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &pkcs8)
        .map_err(|_| KeyStoreError::InvalidKey { what: "root key" })
}

fn load_master(
    dir: &Path,
    master: DerivationMaster,
    owner: Owner,
) -> Result<Secret<32>, KeyStoreError> {
    let what = "derivation master";
    let bytes = read_private_file(dir, &master_file(master), MASTER_LEN, what, owner)?;
    Secret::from_slice(&bytes).ok_or(KeyStoreError::InvalidKey { what })
}

/// Refuses a mode that gives group or others any access.
fn check_mode(meta: &fs::Metadata, what: &'static str) -> Result<(), KeyStoreError> {
    let mode = meta.mode() & PERMISSION_BITS;
    if mode & GROUP_AND_OTHERS != 0 {
        return Err(KeyStoreError::InsecurePermissions { what, mode });
    }
    Ok(())
}

/// The user every file of the store must belong to: the process's own.
#[derive(Clone, Copy)]
struct Owner(u32);

impl Owner {
    /// Refuses a file or directory owned by anyone else.
    fn check(self, meta: &fs::Metadata, what: &'static str) -> Result<(), KeyStoreError> {
        let owner = meta.uid();
        if owner != self.0 {
            return Err(KeyStoreError::WrongOwner {
                what,
                owner,
                process: self.0,
            });
        }
        Ok(())
    }
}

/// The user the process runs as, found without a `libc` binding.
///
/// On Linux the effective user is the second field of the `Uid:` line of
/// `/proc/self/status`, which the kernel writes for the reading process and
/// no file system permission can alter. Where that file is absent (other
/// Unix systems, or a Linux without `/proc` mounted) the fallback creates a
/// file in the temporary directory, reads its owner through
/// [`MetadataExt::uid`] and removes it: a file a process creates is owned by
/// the user the kernel charges that process's file operations to, which is
/// exactly the user whose ownership of the store matters. `None` only when
/// both ways fail, which the caller treats as a refusal.
#[must_use]
pub fn process_uid() -> Option<u32> {
    proc_self_uid().or_else(probe_uid)
}

/// The effective uid from `/proc/self/status`.
fn proc_self_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    let line = status.lines().find(|line| line.starts_with("Uid:"))?;
    // "Uid:\treal\teffective\tsaved\tfilesystem"
    line.split_whitespace().nth(2)?.parse().ok()
}

/// The uid that owns a file this process creates in the temporary directory.
fn probe_uid() -> Option<u32> {
    let suffix: [u8; 16] = random::random_array().ok()?;
    let name: String = suffix.iter().map(|byte| format!("{byte:02x}")).collect();
    let path = std::env::temp_dir().join(format!(".tatarus-uid-probe-{name}"));
    let file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&path)
        .ok()?;
    let uid = file.metadata().ok().map(|meta| meta.uid());
    drop(file);
    // Removal failing leaves an empty, owner-only file behind; the answer
    // is still right.
    if fs::remove_file(&path).is_err() {
        return uid;
    }
    uid
}

/// Whether two sets of metadata describe one file on one device.
fn is_same_file(a: &fs::Metadata, b: &fs::Metadata) -> bool {
    a.dev() == b.dev() && a.ino() == b.ino()
}

/// Reads a file of the store after checking that it is a regular file that
/// only its owner can access, and that `owner` is that owner. The result is
/// erased when dropped.
fn read_private_file(
    dir: &Path,
    name: &str,
    max_len: u64,
    what: &'static str,
    owner: Owner,
) -> Result<Zeroizing<Vec<u8>>, KeyStoreError> {
    let io_error = |source| KeyStoreError::Io { what, source };
    let path = dir.join(name);
    let before = fs::symlink_metadata(&path).map_err(io_error)?;
    if !before.file_type().is_file() {
        return Err(KeyStoreError::NotPlain { what });
    }
    check_mode(&before, what)?;
    owner.check(&before, what)?;

    let file = File::open(&path).map_err(io_error)?;
    // The checks above were on a name; the read is on an open file. Check
    // the open file too, and that it is the file that was examined, so that
    // swapping the name for a link in between gains nothing.
    let meta = file.metadata().map_err(io_error)?;
    if !meta.file_type().is_file() || !is_same_file(&before, &meta) {
        return Err(KeyStoreError::NotPlain { what });
    }
    check_mode(&meta, what)?;
    owner.check(&meta, what)?;
    if meta.len() > max_len {
        return Err(KeyStoreError::TooLarge { what });
    }

    // One allocation of the final size, so the secret is not left behind in
    // buffers that grew. The limit is enforced on the bytes actually read,
    // not only on the reported size.
    let limit = max_len.saturating_add(1);
    let capacity = usize::try_from(limit).map_err(|_| KeyStoreError::TooLarge { what })?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(capacity));
    file.take(limit).read_to_end(&mut bytes).map_err(io_error)?;
    if bytes.len() >= capacity {
        return Err(KeyStoreError::TooLarge { what });
    }
    Ok(bytes)
}

/// Writes a new file of the store: to a temporary name, flushed to disk,
/// then renamed into place, so the final name never holds part of a file.
fn write_new_file(
    dir: &Path,
    name: &str,
    contents: &[u8],
    what: &'static str,
) -> Result<(), KeyStoreError> {
    let io_error = |source| KeyStoreError::Io { what, source };
    let temporary = dir.join(format!(".{name}.tmp"));
    let target = dir.join(name);
    // `create_new` fails if the name exists and does not follow a link, and
    // the mode applies from the moment the file exists: there is no window
    // in which the key is readable by others.
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(FILE_MODE)
        .open(&temporary)
        .map_err(io_error)?;
    file.set_permissions(fs::Permissions::from_mode(FILE_MODE))
        .map_err(io_error)?;
    file.write_all(contents).map_err(io_error)?;
    file.sync_all().map_err(io_error)?;
    drop(file);
    fs::rename(&temporary, &target).map_err(io_error)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;

    use super::*;
    use crate::b64::{b64_encode, b64url_encode};
    use crate::keymanager::RootSigner;
    use crate::keymanager::tests::{policy, spiffe};
    use crate::sig::{SignatureError, Signer};

    /// The policy the tests open stores under: strict, except that a test
    /// process running as root is allowed through, so that the suite runs
    /// in a container without a user as well as on a workstation.
    fn test_policy() -> OpenPolicy {
        if process_uid() == Some(0) {
            OpenPolicy::default().allow_root()
        } else {
            OpenPolicy::default()
        }
    }

    /// Opens a store under the test policy.
    fn open(dir: &Path) -> Result<SoftwareKeyStore, KeyStoreError> {
        SoftwareKeyStore::open_with(dir, test_policy())
    }

    /// A new store in a fresh temporary directory.
    fn new_store() -> (tempfile::TempDir, PathBuf, SoftwareKeyStore) {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("keys");
        let store = SoftwareKeyStore::create(&dir, policy()).unwrap();
        (parent, dir, store)
    }

    fn mode_of(path: &Path) -> u32 {
        fs::symlink_metadata(path).unwrap().mode() & PERMISSION_BITS
    }

    fn chmod(path: &Path, mode: u32) {
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
    }

    fn all_files() -> Vec<String> {
        let mut files = vec![MANIFEST_FILE.to_owned()];
        files.extend(RootKeyClass::ALL.into_iter().map(root_file));
        files.extend(DerivationMaster::ALL.into_iter().map(master_file));
        files
    }

    #[test]
    fn create_then_open_gives_the_same_keys() {
        let (_parent, dir, created) = new_store();
        let opened = open(&dir).unwrap();
        assert_eq!(opened.access_policy(), &policy());
        assert_eq!(opened.dir(), dir.as_path());
        for class in RootKeyClass::ALL {
            assert_eq!(
                opened.root_public_key(class).unwrap(),
                created.root_public_key(class).unwrap()
            );
        }
        for master in DerivationMaster::ALL {
            let caller = policy().master_user(master).clone();
            assert_eq!(
                opened.derive(master, &caller, &[b"info"]).unwrap(),
                created.derive(master, &caller, &[b"info"]).unwrap()
            );
        }
    }

    #[test]
    fn the_directory_is_0700_and_every_file_is_0600_with_nothing_else_in_it() {
        let (_parent, dir, _store) = new_store();
        assert_eq!(mode_of(&dir), 0o700);
        let mut found: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        found.sort();
        let mut expected = all_files();
        expected.sort();
        assert_eq!(found, expected, "no temporary files are left behind");
        for name in all_files() {
            assert_eq!(mode_of(&dir.join(&name)), 0o600, "{name}");
        }
    }

    #[test]
    fn each_key_has_its_own_file_and_the_roots_are_distinct_es256_keys() {
        let (_parent, dir, store) = new_store();
        let mut key_ids = Vec::new();
        for class in RootKeyClass::ALL {
            let pkcs8 = fs::read(dir.join(root_file(class))).unwrap();
            let key = SigningKey::from_pkcs8(SignatureAlgorithm::Es256, &pkcs8).unwrap();
            let public = store.root_public_key(class).unwrap();
            assert_eq!(key.public_key(), public);
            assert_eq!(public.algorithm(), SignatureAlgorithm::Es256);
            key_ids.push(public.key_id());
        }
        key_ids.sort();
        key_ids.dedup();
        assert_eq!(key_ids.len(), 6);

        let mut masters = Vec::new();
        for master in DerivationMaster::ALL {
            let bytes = fs::read(dir.join(master_file(master))).unwrap();
            assert_eq!(bytes.len(), 32);
            assert_ne!(bytes, vec![0u8; 32]);
            masters.push(bytes);
        }
        masters.sort();
        masters.dedup();
        assert_eq!(masters.len(), 4);
    }

    #[test]
    fn the_manifest_declares_the_version_the_policy_and_evaluation_custody() {
        let (_parent, dir, _store) = new_store();
        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join(MANIFEST_FILE)).unwrap()).unwrap();
        assert_eq!(manifest["format_version"], 1);
        assert_eq!(manifest["custody"], "evaluation");
        assert!(
            manifest["notice"]
                .as_str()
                .unwrap()
                .contains("NOT FOR PRODUCTION")
        );
        assert_eq!(manifest["access"], serde_json::to_value(policy()).unwrap());
        assert_eq!(manifest.as_object().unwrap().len(), 4);
    }

    #[test]
    fn a_file_swapped_between_the_check_and_the_open_is_a_different_file() {
        let (_guard, dir, _store) = new_store();
        let a = fs::metadata(dir.join("manifest.json")).unwrap();
        let b = fs::metadata(dir.join("root.issuer.p8")).unwrap();
        assert!(is_same_file(&a, &a));
        assert!(!is_same_file(&a, &b));
    }

    #[test]
    fn custody_is_evaluation() {
        let (_parent, _dir, store) = new_store();
        assert_eq!(store.custody(), KeyCustody::Evaluation);
        assert!(!store.custody().permits_high_impact());
    }

    #[test]
    fn a_manifest_edited_to_claim_hardware_custody_is_refused() {
        let (_parent, dir, _store) = new_store();
        let path = dir.join(MANIFEST_FILE);
        let text = fs::read_to_string(&path).unwrap();
        assert!(text.contains(r#""custody": "evaluation""#));
        fs::write(
            &path,
            text.replace(r#""custody": "evaluation""#, r#""custody": "hardware""#),
        )
        .unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::Manifest(reason)) if reason.contains("hardware")
        ));
    }

    #[test]
    fn a_manifest_of_another_version_or_shape_is_refused() {
        let (_parent, dir, _store) = new_store();
        let path = dir.join(MANIFEST_FILE);
        let text = fs::read_to_string(&path).unwrap();
        for (from, to) in [
            (r#""format_version": 1"#, r#""format_version": 2"#),
            (
                r#""format_version": 1"#,
                r#""format_version": 1, "extra": true"#,
            ),
            (r#""custody": "evaluation""#, r#""custody": "production""#),
            (r#""notice""#, r#""notice_renamed""#),
        ] {
            assert!(text.contains(from), "{from}");
            fs::write(&path, text.replace(from, to)).unwrap();
            assert!(
                matches!(open(&dir), Err(KeyStoreError::Manifest(_))),
                "{to}"
            );
        }
        fs::write(&path, b"not json").unwrap();
        assert!(matches!(open(&dir), Err(KeyStoreError::Manifest(_))));
        fs::write(&path, text).unwrap();
        open(&dir).unwrap();
    }

    #[test]
    fn open_refuses_a_key_file_with_mode_0644() {
        for name in all_files() {
            let (_parent, dir, _store) = new_store();
            chmod(&dir.join(&name), 0o644);
            assert!(
                matches!(
                    open(&dir),
                    Err(KeyStoreError::InsecurePermissions { mode: 0o644, .. })
                ),
                "{name}"
            );
        }
    }

    #[test]
    fn open_refuses_any_group_or_other_permission_bit_on_a_key_file() {
        let (_parent, dir, _store) = new_store();
        let file = dir.join(root_file(RootKeyClass::Issuer));
        for bits in [0o040, 0o020, 0o010, 0o004, 0o002, 0o001, 0o077] {
            chmod(&file, 0o600 | bits);
            assert!(
                matches!(
                    open(&dir),
                    Err(KeyStoreError::InsecurePermissions { what: "root key", mode })
                        if mode == 0o600 | bits
                ),
                "{bits:o}"
            );
        }
        chmod(&file, 0o400);
        open(&dir).unwrap();
    }

    #[test]
    fn open_refuses_a_directory_with_mode_0755() {
        let (_parent, dir, _store) = new_store();
        chmod(&dir, 0o755);
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::InsecurePermissions {
                what: "store directory",
                mode: 0o755
            })
        ));
        for mode in [0o750, 0o710, 0o705, 0o701, 0o770, 0o777] {
            chmod(&dir, mode);
            assert!(
                matches!(open(&dir), Err(KeyStoreError::InsecurePermissions { .. })),
                "{mode:o}"
            );
        }
        chmod(&dir, 0o700);
        open(&dir).unwrap();
    }

    #[test]
    fn open_refuses_a_symlink_in_place_of_a_key_file() {
        let (parent, dir, _store) = new_store();
        for name in all_files() {
            let original = dir.join(&name);
            let moved = parent.path().join(format!("moved-{name}"));
            fs::rename(&original, &moved).unwrap();
            symlink(&moved, &original).unwrap();
            assert!(
                matches!(open(&dir), Err(KeyStoreError::NotPlain { .. })),
                "{name}"
            );
            fs::remove_file(&original).unwrap();
            fs::rename(&moved, &original).unwrap();
        }
        open(&dir).unwrap();
    }

    #[test]
    fn open_refuses_a_symlink_in_place_of_the_directory() {
        let (parent, dir, _store) = new_store();
        let link = parent.path().join("link-to-keys");
        symlink(&dir, &link).unwrap();
        assert!(matches!(
            open(&link),
            Err(KeyStoreError::NotPlain {
                what: "store directory"
            })
        ));
    }

    #[test]
    fn open_refuses_a_symlink_to_the_directory_even_with_a_trailing_separator() {
        // The kernel follows a link when the path ends in a separator or a
        // dot component, so a check on the raw path would see the target.
        let (parent, dir, _store) = new_store();
        let link = parent.path().join("link-to-keys");
        symlink(&dir, &link).unwrap();
        for spelling in ["link-to-keys/", "link-to-keys//", "link-to-keys/."] {
            let path = parent.path().join(spelling);
            assert!(
                matches!(
                    open(&path),
                    Err(KeyStoreError::NotPlain {
                        what: "store directory"
                    })
                ),
                "{spelling}"
            );
        }
        // The real directory still opens with a trailing separator.
        open(&parent.path().join("keys/")).unwrap();
    }

    #[test]
    fn open_refuses_a_directory_or_missing_file_where_a_key_file_belongs() {
        let (_parent, dir, _store) = new_store();
        let file = dir.join(master_file(DerivationMaster::SessionSeal));
        fs::remove_file(&file).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::Io {
                what: "derivation master",
                ..
            })
        ));
        DirBuilder::new().mode(0o700).create(&file).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::NotPlain {
                what: "derivation master"
            })
        ));
    }

    #[test]
    fn open_refuses_a_missing_directory_and_a_file_in_its_place() {
        let parent = tempfile::tempdir().unwrap();
        assert!(matches!(
            open(&parent.path().join("absent")),
            Err(KeyStoreError::Io {
                what: "store directory",
                ..
            })
        ));
        let file = parent.path().join("file");
        fs::write(&file, b"x").unwrap();
        chmod(&file, 0o600);
        assert!(matches!(
            open(&file),
            Err(KeyStoreError::NotPlain {
                what: "store directory"
            })
        ));
    }

    #[test]
    fn open_refuses_key_files_of_the_wrong_size_or_content() {
        let (_parent, dir, _store) = new_store();
        let master = dir.join(master_file(DerivationMaster::ApprovalCode));
        let original = fs::read(&master).unwrap();
        fs::write(&master, &original[..31]).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::InvalidKey {
                what: "derivation master"
            })
        ));
        fs::write(&master, [original.as_slice(), &[0]].concat()).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::TooLarge {
                what: "derivation master"
            })
        ));
        fs::write(&master, &original).unwrap();

        let root = dir.join(root_file(RootKeyClass::Freshness));
        fs::write(&root, vec![0x30; 600]).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::TooLarge { what: "root key" })
        ));
        fs::write(&root, b"not a key").unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::InvalidKey { what: "root key" })
        ));
        // An Ed25519 key is not an ES256 root.
        let ed = SigningKey::generate(SignatureAlgorithm::Ed25519).unwrap();
        fs::write(&root, ed.to_pkcs8().unwrap().as_slice()).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::InvalidKey { what: "root key" })
        ));
    }

    #[test]
    fn create_refuses_an_existing_store_and_leaves_it_untouched() {
        let (_parent, dir, store) = new_store();
        let before = store.root_public_key(RootKeyClass::Issuer).unwrap();
        assert!(matches!(
            SoftwareKeyStore::create(&dir, policy()),
            Err(KeyStoreError::AlreadyExists)
        ));
        let after = open(&dir).unwrap();
        assert_eq!(after.root_public_key(RootKeyClass::Issuer).unwrap(), before);
    }

    #[test]
    fn create_refuses_any_existing_path_and_a_missing_parent() {
        let parent = tempfile::tempdir().unwrap();
        // An empty directory is still an existing path.
        assert!(matches!(
            SoftwareKeyStore::create(parent.path(), policy()),
            Err(KeyStoreError::AlreadyExists)
        ));
        let file = parent.path().join("file");
        fs::write(&file, b"x").unwrap();
        assert!(matches!(
            SoftwareKeyStore::create(&file, policy()),
            Err(KeyStoreError::AlreadyExists)
        ));
        let dangling = parent.path().join("dangling");
        symlink(parent.path().join("nowhere"), &dangling).unwrap();
        assert!(matches!(
            SoftwareKeyStore::create(&dangling, policy()),
            Err(KeyStoreError::AlreadyExists)
        ));
        assert!(!parent.path().join("nowhere").exists());
        assert!(matches!(
            SoftwareKeyStore::create(&parent.path().join("a").join("b"), policy()),
            Err(KeyStoreError::Io {
                what: "store directory",
                ..
            })
        ));
    }

    #[test]
    fn two_stores_have_different_keys() {
        let (_p1, _d1, first) = new_store();
        let (_p2, _d2, second) = new_store();
        for class in RootKeyClass::ALL {
            assert_ne!(
                first.root_public_key(class).unwrap(),
                second.root_public_key(class).unwrap()
            );
        }
        let caller = spiffe("approvals");
        assert_ne!(
            first
                .derive(DerivationMaster::ApprovalCode, &caller, &[b"i"])
                .unwrap(),
            second
                .derive(DerivationMaster::ApprovalCode, &caller, &[b"i"])
                .unwrap()
        );
    }

    #[test]
    fn signatures_verify_under_the_root_public_key() {
        let (_parent, _dir, store) = new_store();
        for class in RootKeyClass::ALL {
            let caller = policy().root_user(class).clone();
            let signature = store.sign_with_root(class, &caller, b"message").unwrap();
            assert_eq!(signature.len(), 64);
            let public = store.root_public_key(class).unwrap();
            public.verify(b"message", &signature).unwrap();
            assert_eq!(
                public.verify(b"another message", &signature),
                Err(SignatureError::Invalid)
            );
            // Not under any other root.
            for other in RootKeyClass::ALL {
                if other != class {
                    assert!(
                        store
                            .root_public_key(other)
                            .unwrap()
                            .verify(b"message", &signature)
                            .is_err()
                    );
                }
            }
        }
    }

    #[test]
    fn sign_with_root_refuses_the_wrong_caller() {
        let (_parent, _dir, store) = new_store();
        for class in RootKeyClass::ALL {
            for other in RootKeyClass::ALL {
                let caller = policy().root_user(other).clone();
                let result = store.sign_with_root(class, &caller, b"message");
                if other == class {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err(), KeyManagerError::AccessDenied);
                }
            }
            for stranger in [spiffe("stranger"), spiffe("gateway-hash")] {
                assert_eq!(
                    store
                        .sign_with_root(class, &stranger, b"message")
                        .unwrap_err(),
                    KeyManagerError::AccessDenied
                );
            }
        }
        // A look-alike identity in another trust domain is another caller.
        let lookalike =
            SpiffeId::parse("spiffe://evil.example/ns/tatarus-system/sa/issuer").unwrap();
        assert_eq!(
            store
                .sign_with_root(RootKeyClass::Issuer, &lookalike, b"message")
                .unwrap_err(),
            KeyManagerError::AccessDenied
        );
    }

    #[test]
    fn derive_refuses_the_wrong_caller() {
        let (_parent, _dir, store) = new_store();
        for master in DerivationMaster::ALL {
            for other in DerivationMaster::ALL {
                let caller = policy().master_user(other).clone();
                let result = store.derive(master, &caller, &[b"info"]);
                if other == master {
                    result.unwrap();
                } else {
                    assert_eq!(result.unwrap_err(), KeyManagerError::AccessDenied);
                }
            }
            for stranger in [spiffe("stranger"), spiffe("issuer")] {
                assert_eq!(
                    store.derive(master, &stranger, &[b"info"]).unwrap_err(),
                    KeyManagerError::AccessDenied
                );
            }
        }
    }

    #[test]
    fn the_same_info_gives_the_same_key_and_different_info_a_different_one() {
        let (_parent, _dir, store) = new_store();
        let caller = spiffe("gateway-hash");
        let derive = |info: &[&[u8]]| {
            store
                .derive(DerivationMaster::ArgumentHash, &caller, info)
                .unwrap()
        };
        let base = derive(&[b"pool-a", b"epoch-19700"]);
        assert_eq!(base, derive(&[b"pool-a", b"epoch-19700"]));
        assert_ne!(base, derive(&[b"pool-a", b"epoch-19701"]));
        assert_ne!(base, derive(&[b"pool-b", b"epoch-19700"]));
        assert_ne!(base, derive(&[b"epoch-19700", b"pool-a"]));
        assert_ne!(base, derive(&[b"pool-a"]));
        assert_ne!(base, derive(&[]));
        assert_ne!(base, derive(&[b"pool-a", b"epoch-19700", b""]));
        // Field boundaries are part of the derivation.
        assert_ne!(base, derive(&[b"pool-aepoch-19700"]));
        assert_ne!(base, derive(&[b"pool-", b"aepoch-19700"]));
        assert_ne!(derive(&[]), derive(&[b""]));
    }

    #[test]
    fn the_same_info_under_different_masters_gives_different_keys() {
        let (_parent, _dir, store) = new_store();
        let mut keys = Vec::new();
        for master in DerivationMaster::ALL {
            let caller = policy().master_user(master).clone();
            let key = store.derive(master, &caller, &[b"same info"]).unwrap();
            keys.push(*key.expose_secret());
        }
        keys.sort_unstable();
        keys.dedup();
        assert_eq!(keys.len(), 4);
    }

    #[test]
    fn derive_is_hkdf_of_the_master_with_the_label_as_salt_and_framed_info() {
        let (_parent, dir, store) = new_store();
        let master = fs::read(dir.join(master_file(DerivationMaster::SessionSeal))).unwrap();
        let framed = frame_fields(&[b"tenant", b"epoch"]);
        let expected =
            hkdf_sha256_secret::<32>(&master, b"tatarusgate/v1/derive/session_seal", &[&framed])
                .unwrap();
        let derived = store
            .derive(
                DerivationMaster::SessionSeal,
                &spiffe("gateway-session"),
                &[b"tenant", b"epoch"],
            )
            .unwrap();
        assert_eq!(derived, expected);
        assert_ne!(derived.expose_secret().as_slice(), master.as_slice());
    }

    #[test]
    fn the_derivation_labels_are_distinct_and_name_their_master() {
        let mut labels: Vec<&[u8]> = DerivationMaster::ALL
            .into_iter()
            .map(derivation_label)
            .collect();
        for (master, label) in DerivationMaster::ALL.into_iter().zip(&labels) {
            assert!(label.ends_with(master.as_str().as_bytes()));
        }
        labels.sort_unstable();
        labels.dedup();
        assert_eq!(labels.len(), 4);
    }

    #[test]
    fn a_root_signer_signs_through_the_access_check() {
        let (_parent, _dir, store) = new_store();
        let caller = spiffe("ledger");
        let signer = RootSigner::new(&store, RootKeyClass::LedgerCheckpoint, &caller).unwrap();
        assert_eq!(signer.class(), RootKeyClass::LedgerCheckpoint);
        assert_eq!(signer.algorithm(), SignatureAlgorithm::Es256);
        let public = store
            .root_public_key(RootKeyClass::LedgerCheckpoint)
            .unwrap();
        assert_eq!(signer.public_key(), public);
        assert_eq!(signer.key_id(), public.key_id());

        let envelope =
            crate::dsse::sign("application/vnd.test", b"checkpoint", &[&signer]).unwrap();
        let verified = crate::dsse::verify(
            &envelope,
            &|id| (*id == public.key_id()).then(|| public.clone()),
            64,
        )
        .unwrap();
        assert!(verified.is_signed_by(&public.key_id()));

        let stranger = spiffe("stranger");
        let denied = RootSigner::new(&store, RootKeyClass::LedgerCheckpoint, &stranger).unwrap();
        assert_eq!(
            denied.sign(b"message").unwrap_err(),
            crate::SignError::Denied
        );
        assert_eq!(
            crate::dsse::sign("application/vnd.test", b"checkpoint", &[&denied]).unwrap_err(),
            crate::dsse::DsseError::Sign(crate::SignError::Denied)
        );
        assert!(format!("{signer:?}").contains("ledger_checkpoint"));
    }

    #[test]
    fn the_store_is_usable_as_a_shared_trait_object() {
        fn assert_send_sync<T: Send + Sync>(_: &T) {}
        let (_parent, _dir, store) = new_store();
        assert_send_sync(&store);
        let manager: &dyn KeyManager = &store;
        assert_eq!(manager.custody(), KeyCustody::Evaluation);
    }

    #[test]
    fn debug_shows_no_key_bytes() {
        let (_parent, dir, store) = new_store();
        let shown = format!("{store:?} {store:#?}");
        assert!(shown.contains("evaluation"));
        let mut secrets = Vec::new();
        for class in RootKeyClass::ALL {
            let pkcs8 = fs::read(dir.join(root_file(class))).unwrap();
            // The private scalar inside the PKCS#8, and the whole document.
            secrets.push(pkcs8[36..68].to_vec());
            secrets.push(pkcs8);
        }
        for master in DerivationMaster::ALL {
            secrets.push(fs::read(dir.join(master_file(master))).unwrap());
        }
        for secret in secrets {
            for spelling in [
                hex::encode(&secret),
                hex::encode(&secret[..6]),
                b64_encode(&secret),
                b64url_encode(&secret),
                format!("{secret:?}"),
            ] {
                assert!(!shown.contains(&spelling));
            }
        }
    }

    // ---- Who runs the process, and who owns the files -------------------

    #[test]
    fn the_process_uid_is_found_and_both_ways_of_finding_it_agree() {
        let uid = process_uid().unwrap();
        assert_eq!(
            proc_self_uid(),
            Some(uid),
            "/proc/self/status is read on Linux"
        );
        assert_eq!(
            probe_uid(),
            Some(uid),
            "a created file is owned by the process"
        );
        // The probe leaves nothing behind.
        let left: Vec<_> = fs::read_dir(std::env::temp_dir())
            .unwrap()
            .filter_map(|entry| entry.ok())
            .filter(|entry| {
                entry
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".tatarus-uid-probe-")
            })
            .collect();
        assert!(left.is_empty(), "{left:?}");
    }

    #[test]
    fn a_store_is_refused_to_root_unless_the_policy_allows_it() {
        let (_parent, dir, _store) = new_store();
        let strict = SoftwareKeyStore::open(&dir);
        let allowed = SoftwareKeyStore::open_with(&dir, OpenPolicy::default().allow_root());
        assert!(allowed.is_ok());
        if process_uid() == Some(0) {
            assert!(matches!(strict, Err(KeyStoreError::RunningAsRoot)));
            assert_eq!(
                strict.unwrap_err().to_string(),
                "refusing to open a key store as root; see OpenPolicy::allow_root"
            );
        } else {
            assert!(
                strict.is_ok(),
                "a non-root process opens under the default policy"
            );
        }
        assert!(!OpenPolicy::default().permits_root());
        assert!(OpenPolicy::default().allow_root().permits_root());
    }

    #[test]
    fn create_with_the_default_policy_writes_the_store_and_then_applies_the_root_refusal() {
        let parent = tempfile::tempdir().unwrap();
        let dir = parent.path().join("keys");
        let created = SoftwareKeyStore::create_with(&dir, policy(), OpenPolicy::default());
        let mut found: Vec<String> = fs::read_dir(&dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        found.sort();
        let mut expected = all_files();
        expected.sort();
        assert_eq!(
            found, expected,
            "the files are written whatever the policy says"
        );
        if process_uid() == Some(0) {
            assert!(matches!(created, Err(KeyStoreError::RunningAsRoot)));
            // A later open that allows root finds a complete store.
            assert!(open(&dir).is_ok());
        } else {
            assert!(created.is_ok());
        }
    }

    #[test]
    fn open_refuses_a_file_or_directory_owned_by_another_user() {
        // Only root can give a file away; elsewhere the check is exercised
        // by the unit test on `Owner` below.
        if process_uid() != Some(0) {
            return;
        }
        let other = 65_534;
        for name in all_files() {
            let (_parent, dir, _store) = new_store();
            std::os::unix::fs::chown(dir.join(&name), Some(other), None).unwrap();
            assert!(
                matches!(
                    open(&dir),
                    Err(KeyStoreError::WrongOwner { owner, process: 0, .. }) if owner == other
                ),
                "{name}"
            );
        }
        let (_parent, dir, _store) = new_store();
        std::os::unix::fs::chown(&dir, Some(other), None).unwrap();
        assert!(matches!(
            open(&dir),
            Err(KeyStoreError::WrongOwner {
                what: "store directory",
                owner: 65_534,
                process: 0
            })
        ));
    }

    #[test]
    fn the_owner_check_accepts_only_the_process_user() {
        let (_parent, dir, _store) = new_store();
        let meta = fs::metadata(dir.join(MANIFEST_FILE)).unwrap();
        let uid = process_uid().unwrap();
        assert!(Owner(uid).check(&meta, "manifest").is_ok());
        let refused = Owner(uid.wrapping_add(1)).check(&meta, "manifest");
        assert!(matches!(
            refused,
            Err(KeyStoreError::WrongOwner { what: "manifest", owner, process })
                if owner == uid && process == uid.wrapping_add(1)
        ));
        assert!(refused.unwrap_err().to_string().contains("owned by uid"));
        assert_eq!(
            KeyStoreError::UnknownUser.to_string(),
            "the user of the process could not be determined"
        );
    }

    // ---- Custody attestation --------------------------------------------

    const T: UnixMillis = UnixMillis(1_800_000_000_000);

    #[test]
    fn the_store_attests_evaluation_custody_and_the_attestation_verifies_under_its_root() {
        let (_parent, _dir, store) = new_store();
        let root = store.root_public_key(RootKeyClass::Enrolment).unwrap();
        let attestation = store
            .attest_custody(RootKeyClass::Enrolment, &spiffe("enrolment"), T)
            .unwrap();
        assert_eq!(attestation.custody, KeyCustody::Evaluation);
        assert_eq!(attestation.key_id, root.key_id());
        assert_eq!(attestation.attester, root.key_id());
        let verified = attestation
            .verify(&root, UnixMillis(T.as_millis() - 1))
            .unwrap();
        assert_eq!(verified.custody(), KeyCustody::Evaluation);
        assert!(!verified.permits_high_impact());

        // The wrong caller gets nothing, exactly as for a signature.
        assert_eq!(
            store.attest_custody(RootKeyClass::Enrolment, &spiffe("issuer"), T),
            Err(KeyManagerError::AccessDenied)
        );

        // Through a handle bound to the enrolment workload.
        let shared: std::sync::Arc<dyn KeyManager> =
            std::sync::Arc::new(open(_dir.as_path()).unwrap());
        let handle = crate::keymanager::KeyHandle::bind(shared, spiffe("enrolment"));
        let again = handle.attest_custody(RootKeyClass::Enrolment, T).unwrap();
        assert_eq!(again.custody, KeyCustody::Evaluation);
        assert!(again.verify(&root, UnixMillis(0)).is_ok());
    }

    #[test]
    fn a_wrapper_that_claims_hardware_cannot_get_a_hardware_attestation_out_of_the_store() {
        /// What the test suites of other crates do to simulate hardware: a
        /// wrapper that reports hardware and delegates everything else.
        struct Claims<'a>(&'a SoftwareKeyStore);
        impl KeyManager for Claims<'_> {
            fn custody(&self) -> KeyCustody {
                KeyCustody::Hardware
            }
            fn root_public_key(&self, class: RootKeyClass) -> Result<PublicKey, KeyManagerError> {
                self.0.root_public_key(class)
            }
            fn sign_with_root(
                &self,
                class: RootKeyClass,
                caller: &SpiffeId,
                message: &[u8],
            ) -> Result<Vec<u8>, KeyManagerError> {
                self.0.sign_with_root(class, caller, message)
            }
            fn attest_custody(
                &self,
                class: RootKeyClass,
                caller: &SpiffeId,
                not_after: UnixMillis,
            ) -> Result<CustodyAttestation, KeyManagerError> {
                self.0.attest_custody(class, caller, not_after)
            }
        }
        let (_parent, _dir, store) = new_store();
        let wrapper = Claims(&store);
        assert_eq!(wrapper.custody(), KeyCustody::Hardware);
        let attestation = wrapper
            .attest_custody(RootKeyClass::Enrolment, &spiffe("enrolment"), T)
            .unwrap();
        assert_eq!(attestation.custody, KeyCustody::Evaluation);

        // Editing the claim after the fact breaks the signature.
        let root = store.root_public_key(RootKeyClass::Enrolment).unwrap();
        let mut forged = attestation;
        forged.custody = KeyCustody::Hardware;
        assert_eq!(
            forged.verify(&root, UnixMillis(0)),
            Err(crate::keymanager::CustodyError::BadSignature)
        );
    }

    #[test]
    fn the_evaluation_attestation_is_the_only_custody_message_the_store_signs_for_itself() {
        // A wrapper that does not override `attest_custody` gets the trait
        // default, which signs the wrapper's own word with the store's key.
        // That is the wrapper's doing, and it is what the test suites of
        // other crates rely on; the store itself never signs it. This test
        // pins that the store's own method ignores `custody()`.
        let (_parent, _dir, store) = new_store();
        let root = store.root_public_key(RootKeyClass::Issuer).unwrap();
        let attestation = store
            .attest_custody(RootKeyClass::Issuer, &spiffe("issuer"), T)
            .unwrap();
        let hardware_message =
            CustodyAttestation::signed_message(KeyCustody::Hardware, &root.key_id(), T);
        let evaluation_message =
            CustodyAttestation::signed_message(KeyCustody::Evaluation, &root.key_id(), T);
        assert!(
            root.verify(&evaluation_message, &attestation.signature)
                .is_ok()
        );
        assert!(
            root.verify(&hardware_message, &attestation.signature)
                .is_err()
        );
    }
}
